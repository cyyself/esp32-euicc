#!/usr/bin/env python3
"""The board's APDU trace on its console (the "trace usb on" T: lines) as a pcapng
stream for Wireshark: each exchange is two packets, the command from the terminal to the
card and the card's answer back, decoded by Wireshark's "GSM SIM" dissector (and its
SGP.22 / SGP.32 ones for the eSIM commands), which also pairs each answer with its
command (gsm_sim.response_to).  The addresses say which way and which interface:

  10.0.0.1 -> 10.0.0.2   the phone (or reader) on the SIM contacts -> the card
  10.0.1.x  USB host,  10.0.2.x  BLE app,  10.0.3.x  the console     (x.1 terminal, x.2 card)
  10.0.4.x  another board's phone, which the card is lent to ("relay serve")

(names "phone", "usb-host", "ble-app", "console", "relay", "card" with View > Name Resolution >
Resolve Network Addresses).  The ATR and a PPS answer come from the card, a PPS request
goes to it.  Each packet's comment (frame.comment) gives the record's sequence number
(a gap: records the board dropped) and source, "cut" for a long answer whose middle was
left out, and "Le 00 added" where a command with data got 61xx / 9Fxx: on T=0 it goes
without Le, which Wireshark's decoders want.

  tools/trace_pcap.py /dev/ttyACM0 | wireshark -k -i -
  ssh mac python3 serial_pipe.py /dev/cu.usbmodem1101 | tools/trace_pcap.py - | wireshark -k -i -
  tools/trace_pcap.py /dev/ttyACM0 -o sim.pcapng

Reads the console from a serial port (opened without resetting the board) or from
standard input ("-"); the other console lines go to standard error (-q: dropped).
Standard library only.  The board's Wi-Fi TCP stream is the same pcapng.

A T: line is "T:<seq> <microseconds since boot> <source> <sub-type>[+] <to card>
<from card>": the bytes the terminal sent (a command's header and data, a PPS request)
and the bytes the card answered (data and status word, the ATR, a PPS answer), as hex,
"-" for none; the source 0 the SIM contacts, 1 USB, 2 BLE, 3 the console, 4 the relay; the sub-type
0 an APDU, 1 the ATR, 2 and 3 a PPS request and answer; "+" an answer cut in the middle.
A record is read also where it ends a line that other output had begun (the echo of a
command being typed on the console).  The packet times are the board's (when each
exchange ended), placed at the time the first line arrived.
"""
import argparse
import os
import re
import struct
import sys
import time

SIM_ATR, SIM_PPS_REQ, SIM_PPS_RSP = 1, 2, 3
SOURCES = {0: 'SIM contacts', 1: 'USB', 2: 'BLE', 3: 'console', 4: 'relay'}
# the terminal of each source, in the name resolution block
TERMINALS = {0: 'phone', 1: 'usb-host', 2: 'ble-app', 3: 'console', 4: 'relay'}
LINKTYPE_WIRESHARK_UPPER_PDU = 252


def terminal_ip(source):
    return bytes([10, 0, source, 1])


def card_ip(source):
    return bytes([10, 0, source, 2])


def pad4(n):
    return (4 - n % 4) % 4


def block(kind, body):
    """a pcapng block"""
    total = 12 + len(body)
    return struct.pack('<II', kind, total) + body + struct.pack('<I', total)


def name_resolution():
    """a name resolution block: the terminals' and the card's addresses"""
    records = b''
    for s, name in TERMINALS.items():
        for ip, n in ((terminal_ip(s), name), (card_ip(s), 'card')):
            v = ip + n.encode() + b'\0'
            records += struct.pack('<HH', 1, len(v)) + v + bytes(pad4(len(v)))
    return block(4, records + struct.pack('<HH', 0, 0))


# section header (version 1.0, section length unknown), interface (Wireshark's exported
# PDUs, no snap length; microseconds), the names
PCAPNG_HEADER = (block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
                 + block(1, struct.pack('<HHI', LINKTYPE_WIRESHARK_UPPER_PDU, 0, 0)) + name_resolution())


def exported_pdu(dissector, src, dst, payload, columns=None):
    """an exported PDU: the dissector to run, the addresses, maybe the Protocol and Info columns"""
    def tag(t, v):
        return struct.pack('>HH', t, len(v)) + v
    tags = tag(12, dissector.encode()) + tag(20, src) + tag(21, dst)
    if columns:
        tags += tag(33, columns[0].encode()) + tag(36, columns[1].encode())
    return tags + struct.pack('>HH', 0, 0) + payload


def pcapng_packet(t_us, packet, comment):
    """an enhanced packet block with a comment (opt_comment)"""
    c = comment.encode()[:65535]
    options = struct.pack('<HH', 1, len(c)) + c + bytes(pad4(len(c))) + bytes(4)
    return block(6, struct.pack('<IIIII', 0, t_us >> 32, t_us & 0xFFFFFFFF, len(packet), len(packet))
                 + packet + bytes(pad4(len(packet))) + options)


# a T: record, at the end of a line
RECORD = re.compile(r'T:(\d+) (\d+) (\d+) (\d+)(\+?) ([0-9A-Fa-f]+|-) ([0-9A-Fa-f]+|-)$')


def split(line):
    """(the text before its T: record, the record) of a console line; (the line, None) if it
    has no T: record.  The record: (seq, microseconds, source, sub-type, truncated, payload,
    the number of its bytes that went to the card)."""
    m = RECORD.search(line.rstrip())
    if not m:
        return line, None
    seq, us, source, kind, cut, to, frm = m.groups()
    try:
        to, frm = (b'' if d == '-' else bytes.fromhex(d) for d in (to, frm))
    except ValueError:  # an odd number of digits
        return line, None
    return line[:m.start()], (int(seq), int(us), int(source), int(kind), cut == '+', to + frm, len(to))


def parse(line):
    """the T: record of a console line (see split), None if it has none"""
    return split(line)[1]


def packets(kind, payload, to_card):
    """the record as packets [(from the card, dissector, bytes, columns)], and whether Le
    was added to the command"""
    to, frm = payload[:to_card], payload[to_card:]
    if kind == SIM_ATR:
        return [(True, 'iso7816.atr', frm, None)], False
    if kind == SIM_PPS_REQ:
        return [(False, 'data', to, ('ISO 7816', 'PPS request ' + to.hex().upper()))], False
    if kind == SIM_PPS_RSP:
        return [(True, 'data', frm, ('ISO 7816', 'PPS answer ' + frm.hex().upper()))], False
    # a command with data that got 61xx / 9Fxx was a case 4 one: T=0 sends it without Le
    le = len(to) > 5 and len(to) == 5 + to[4] and frm[-2:-1] in (b'\x61', b'\x9f')
    return [(False, 'gsm_sim.command', to + (b'\x00' if le else b''), None),
            (True, 'gsm_sim.response', frm, None)], le


def comment(seq, source, truncated, le_added):
    """the packets' comment: the record's sequence number and source, and what is not as it was"""
    c = '#%d %s' % (seq, SOURCES.get(source, 'source %d' % source))
    if truncated:
        c += ', cut (the middle of the answer left out)'
    if le_added:
        c += ', Le 00 added (T=0 sends none)'
    return c


class Converter:
    def __init__(self, out):
        self.out = out
        self.offset = None  # host time minus board time, microseconds
        out.write(PCAPNG_HEADER)
        out.flush()

    def record(self, rec):
        seq, us, source, kind, truncated, payload, to_card = rec
        if self.offset is None:
            self.offset = int(time.time() * 1e6) - us
        pkts, le = packets(kind, payload, to_card)
        note = comment(seq, source, truncated, le)
        for from_card, dissector, data, columns in pkts:
            src, dst = (card_ip(source), terminal_ip(source)) if from_card else (terminal_ip(source), card_ip(source))
            self.out.write(pcapng_packet(self.offset + us, exported_pdu(dissector, src, dst, data, columns), note))
        self.out.flush()


def lines_of(source):
    """the console's lines from a binary stream"""
    buf = b''
    while True:
        chunk = source.read1(4096) if hasattr(source, 'read1') else source.read(4096)
        if not chunk:
            return
        buf += chunk
        while b'\n' in buf:
            line, buf = buf.split(b'\n', 1)
            yield line.decode('utf-8', 'replace').strip('\r')


def port_reader(path):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from serial_pipe import open_port  # noqa: E402  (standard library only)
    import select
    fd = open_port(path, 115200, 5)

    class Reader:
        def read(self, n):
            while True:
                select.select([fd], [], [])
                try:
                    data = os.read(fd, n)
                except BlockingIOError:
                    continue
                if data:
                    return data
    return Reader()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('port', help="the console's serial port, or - for standard input")
    ap.add_argument('-o', '--output', help='write the pcapng here (default: standard output)')
    ap.add_argument('-q', '--quiet', action='store_true', help='drop the other console lines')
    a = ap.parse_args()
    out = open(a.output, 'wb') if a.output else sys.stdout.buffer
    conv = Converter(out)
    source = sys.stdin.buffer if a.port == '-' else port_reader(a.port)
    try:
        for line in lines_of(source):
            other, rec = split(line)
            if rec:
                conv.record(rec)
            if other and not a.quiet:
                sys.stderr.write(other + '\n')
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
