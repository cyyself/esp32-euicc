#!/usr/bin/env python3
"""The computer's end of a board's relay (CONFIG_EUICC_ISO7816_RELAY, a test and debug
feature): the board's phone uses this repository's eUICC core running here, to test it
without flashing the board, or a chip in a PC/SC reader (docs/trace.md, "Relay"):

  tools/iso7816_relay.py --virtual DIR --allow 192.168.1.20     # the core, its storage in DIR
  tools/iso7816_relay.py --list                                # the readers and their cards
  tools/iso7816_relay.py --reader AK9563 --allow 192.168.1.20   # this one's card, to this board

then on the board's console: relay <this computer's IPv4 address>

With -o it writes the trace for Wireshark itself (pcapng, with tools/trace_pcap.py), so
the board's trace is not needed:

  tools/iso7816_relay.py --reader AK9563 --allow 192.168.1.20 -o - | wireshark -k -i -
  tools/iso7816_relay.py --reader AK9563 --allow 192.168.1.20 -o sim.pcapng

This is what the card itself gets and answers, each at its time (the board's trace is
what the phone sees).

The board resets the card when the phone does, and sends each command of the phone's; the
card's answer goes back as it came.  A board that connects again finds the card as it
left it.  Standard library only; a reader needs pcsc-lite (Debian: pcscd, libpcsclite1),
the core its host library (cargo +stable build -p euicc-host --release).

The protocol is crates/euicc/src/transport/relay.rs: frames of a kind (1 byte), a length
(2 bytes, big-endian) and the payload; one answer to each request.
"""
import argparse
import ctypes
import ctypes.util
import os
import queue
import random
import select
import socket
import subprocess
import sys
import threading
import time

SHELL = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'host', 'euicc_shell.py')
PORT = 7816
VERSION = 1
PAYLOAD_MAX = 1024
# the board's requests, the answers to them, and an error as the answer to any
HELLO, RESET, APDU, PING = 0x01, 0x02, 0x03, 0x04
HELLO_ANSWER, ATR, RESPONSE, PONG, ERROR = 0x81, 0x82, 0x83, 0x84, 0xEE


class CardError(Exception):
    """The card or its reader failed."""


class Pcsc:
    """pcsc-lite, through ctypes: one reader's card, used exclusively, with T=0."""
    D = ctypes.c_ulong  # pcsc-lite's DWORD, LONG and handles
    SCOPE_SYSTEM, SHARE_EXCLUSIVE, SHARE_DIRECT, PROTOCOL_T0 = 2, 1, 3, 1
    LEAVE_CARD, RESET_CARD = 0, 1
    ERRORS = {0x8010000C: 'no card', 0x80100069: 'no card', 0x8010000F: 'the card does not take T=0',
              0x8010000B: 'another program uses the card', 0x8010001D: 'pcscd does not run',
              0x8010006A: 'pcscd refuses this user (use sudo)', 0x80100066: 'the card does not answer'}

    class IoRequest(ctypes.Structure):
        _fields_ = [('protocol', ctypes.c_ulong), ('length', ctypes.c_ulong)]

    def __init__(self):
        self.lib = ctypes.CDLL(ctypes.util.find_library('pcsclite') or 'libpcsclite.so.1')
        self.context, self.card, self.reader = self.D(), None, None
        self.establish()

    def establish(self):
        """A new PC/SC context (pcscd may have been started again since the last)."""
        self.lib.SCardReleaseContext(self.context)
        self.call('SCardEstablishContext', self.D(self.SCOPE_SYSTEM), None, None, ctypes.byref(self.context))

    def call(self, function, *args):
        error = getattr(self.lib, function)(*args) & 0xFFFFFFFF
        if error:
            raise CardError(self.ERRORS.get(error, '%s: %08X' % (function, error)))

    def readers(self):
        size = self.D(0)
        try:
            self.call('SCardListReaders', self.context, None, None, ctypes.byref(size))
            names = ctypes.create_string_buffer(size.value)
            self.call('SCardListReaders', self.context, None, names, ctypes.byref(size))
        except CardError as e:
            if '8010002E' in str(e):  # SCARD_E_NO_READERS_AVAILABLE
                return []
            raise
        return [n.decode() for n in names.raw[:size.value].split(b'\0') if n]

    def connect(self, share, protocol):
        card, active = self.D(), self.D()
        self.call('SCardConnect', self.context, self.reader.encode(), self.D(share), self.D(protocol),
                  ctypes.byref(card), ctypes.byref(active))
        self.card = card

    def close(self):
        if self.card is not None:
            self.lib.SCardDisconnect(self.card, self.D(self.LEAVE_CARD))
            self.card = None

    def atr(self):
        name, atr = ctypes.create_string_buffer(256), ctypes.create_string_buffer(64)
        name_len, state, protocol, atr_len = self.D(256), self.D(), self.D(), self.D(64)
        self.call('SCardStatus', self.card, name, ctypes.byref(name_len), ctypes.byref(state),
                  ctypes.byref(protocol), atr, ctypes.byref(atr_len))
        return atr.raw[:atr_len.value]

    def reset(self):
        """Reset the card (connecting to it first, if it is not): its ATR."""
        for again in (True, False):
            try:
                if self.card is None:
                    self.connect(self.SHARE_EXCLUSIVE, self.PROTOCOL_T0)
                self.call('SCardReconnect', self.card, self.D(self.SHARE_EXCLUSIVE), self.D(self.PROTOCOL_T0),
                          self.D(self.RESET_CARD), ctypes.byref(self.D()))
                return self.atr()
            except CardError:
                self.close()
                if not again:
                    raise
                self.establish()

    def check(self):
        """The card is there and as it was left."""
        if self.card is None:
            raise CardError('the card was not reset since it failed')
        self.atr()

    def transmit(self, tpdu):
        """A command TPDU: the card's answer (data, SW1 SW2).  After an error only a reset helps."""
        if self.card is None:
            raise CardError('the card was not reset since it failed')
        request = self.IoRequest(self.PROTOCOL_T0, ctypes.sizeof(self.IoRequest))
        answer, size = ctypes.create_string_buffer(PAYLOAD_MAX), self.D(PAYLOAD_MAX)
        try:
            self.call('SCardTransmit', self.card, ctypes.byref(request), tpdu, self.D(len(tpdu)), None,
                      answer, ctypes.byref(size))
        except CardError:
            self.close()
            raise
        return answer.raw[:size.value]


class VirtualCard:
    """The eUICC core on this computer (host/euicc_shell.py), its storage in `state`; its
    log goes to standard error (EUICC_LOG=0..3)."""

    def __init__(self, state):
        self.reader = 'virtual eUICC (%s)' % state
        self.env = dict(os.environ, EUICC_STATE_DIR=state)
        self.shell = None

    def command(self, line):
        if self.shell is None:
            raise CardError('the virtual card was not reset since it failed')
        try:
            self.shell.stdin.write(line + '\n')
            self.shell.stdin.flush()
            answer = self.shell.stdout.readline()
            if not answer:
                raise CardError('the virtual card exited')
            return bytes.fromhex(answer)
        except (OSError, ValueError, CardError) as e:
            self.close()
            raise CardError(str(e))

    def reset(self):
        """A card reset (a crashed card starts again, with its storage): the ATR."""
        if self.shell is None:
            self.shell = subprocess.Popen([sys.executable, SHELL], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          env=self.env, text=True)
        return self.command('RESET')

    def check(self):
        if self.shell is None or self.shell.poll() is not None:
            raise CardError('the virtual card does not run')

    def transmit(self, tpdu):
        return self.command(tpdu.hex())

    def close(self):
        if self.shell is not None:
            self.shell.stdin.close()  # (it writes its storage and exits)
            self.shell.wait()
            self.shell = None


class Trace:
    """The card's ATRs, commands and answers as a pcapng stream to `out`, as
    tools/trace_pcap.py makes it of the board's trace, but a command and its answer each
    have their own time."""

    def __init__(self, out):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import trace_pcap
        self.pcap, self.out, self.number, self.dropped = trace_pcap, out, 0, 0
        # written by a thread of its own: a Wireshark that does not read must not keep the
        # card's answer from the board
        self.queue = queue.Queue(10000)
        self.queue.put(trace_pcap.PCAPNG_HEADER)
        self.thread = threading.Thread(target=self.write, daemon=True)
        self.thread.start()

    def write(self):
        while True:
            data = self.queue.get()
            if data is None:
                return
            try:
                self.out.write(data)
                self.out.flush()
            except OSError:  # Wireshark was closed: the card goes on without it
                try:
                    self.out.close()
                except OSError:
                    pass  # (what it still held)
                self.out = None
                return

    def close(self):
        """Write what is left (a reader that does not read is not waited for long)."""
        try:
            self.queue.put(None, timeout=1)
        except queue.Full:
            return
        self.thread.join(2)

    def record(self, kind, command, answer, start):
        """An exchange that began at `start` (time.time()) and ends now."""
        if self.out is None:
            return
        p, end = self.pcap, time.time()
        packets, le_added = p.packets(kind, command + answer, len(command))
        comment = p.comment(self.number, 0, False, le_added)
        self.number += 1  # (a gap in the numbers: records dropped)
        phone, card = p.terminal_ip(0), p.card_ip(0)
        data = b''
        for from_card, dissector, payload, columns in packets:
            src, dst = (card, phone) if from_card else (phone, card)
            data += p.pcapng_packet(int((end if from_card else start) * 1e6),
                                    p.exported_pdu(dissector, src, dst, payload, columns), comment)
        try:
            self.queue.put_nowait(data)
        except queue.Full:
            self.dropped += 1


class Relay:
    """The answers to a board's frames, from `card` (reset, transmit, check)."""

    def __init__(self, card, name, verbose=False, trace=None, log=sys.stdout):
        self.card, self.name, self.verbose, self.trace, self.out = card, name, verbose, trace, log
        # changes with each reset and failure, and is another one after a restart: the
        # board sees by it whether the card is still in the session it started
        self.session = random.getrandbits(32)
        self.usable = False  # the card was reset, and has not failed since
        self.start = time.monotonic()

    def log(self, line):
        print('%9.3f  %s' % (time.monotonic() - self.start, line), file=self.out, flush=True)

    def new_session(self):
        self.session = (self.session + 1) & 0xFFFFFFFF

    def reset(self):
        self.new_session()
        self.usable = False
        atr = self.card.reset()
        self.usable = True
        self.log('reset: ATR %s' % atr.hex().upper())
        return atr

    def check(self):
        """The card can be used; an error ends its session."""
        if not self.usable:
            raise CardError('the card failed')
        try:
            self.card.check()
        except CardError:
            self.failed()
            raise

    def failed(self):
        self.new_session()
        self.usable = False

    def answer(self, kind, payload):
        try:
            kind, payload = self.request(kind, payload)
        except CardError as e:
            self.log('error: %s' % e)
            kind, payload = ERROR, str(e).encode()[:PAYLOAD_MAX]
        return bytes([kind]) + len(payload).to_bytes(2, 'big') + payload

    def request(self, kind, payload):
        if kind == HELLO:
            if payload != bytes([VERSION]):
                raise CardError('protocol version %s, not %d' % (payload.hex(), VERSION))
            # a board only gets a card that works: one that failed (one taken out) is tried
            # again here, not by a session of the phone's
            try:
                self.check()
            except CardError:
                self.reset()
            return HELLO_ANSWER, bytes([VERSION]) + self.session.to_bytes(4, 'big') + self.name.encode()
        if kind == PING:
            self.check()
            return PONG, self.session.to_bytes(4, 'big')
        if kind == RESET:
            atr = self.reset()
            if self.trace:
                self.trace.record(1, b'', atr, time.time())
            return ATR, self.session.to_bytes(4, 'big') + atr
        if kind != APDU or len(payload) < 5:
            raise CardError('not a request: %02X %s' % (kind, payload[:5].hex()))
        if not self.usable:
            raise CardError('the card failed')
        start, clock = time.monotonic(), time.time()
        try:
            answer = self.card.transmit(payload)
            if len(answer) < 2:
                raise CardError('an answer without a status word')
        except CardError:
            self.failed()
            raise
        ms = (time.monotonic() - start) * 1000
        if self.trace:
            self.trace.record(0, payload, answer, clock)
        data = (payload[5:].hex(), answer[:-2].hex()) if self.verbose else ('', '')
        self.log(('%s %s -> %s %s (%.0f ms)' % (payload[:5].hex(), data[0], data[1], answer[-2:].hex(), ms)).upper()
                 .replace(' MS)', ' ms)').replace('  ', ' '))
        return RESPONSE, answer


def serve(listener, relay, allow=None):
    """Answer the boards that connect (`allow`: their addresses; None: any), one at a
    time: a new connection, the board's after its link dropped, replaces the old one."""
    client, received, owner = None, b'', None
    while True:
        for s in select.select([listener] + [client] * (client is not None), [], [])[0]:
            if s is listener:
                new, peer = listener.accept()
                if allow is not None and peer[0] not in allow:
                    relay.log('%s refused (--allow)' % peer[0])
                    new.close()
                    continue
                if client is not None:
                    client.close()
                if owner not in (None, peer[0]):
                    relay.failed()  # another board: it starts with a reset, and the first finds its session gone
                client, received, owner = new, b'', peer[0]
                client.settimeout(5)
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                relay.log('%s connected' % peer[0])
            elif s is client:  # (not one replaced just now)
                try:
                    data = client.recv(4096)
                    received += data
                    while len(received) >= 3 and len(received) >= 3 + int.from_bytes(received[1:3], 'big'):
                        end = 3 + int.from_bytes(received[1:3], 'big')
                        frame, received = received[:end], received[end:]
                        client.sendall(relay.answer(frame[0], frame[3:]))
                except OSError as e:
                    relay.log('connection: %s' % e)
                    data = b''
                if not data:
                    relay.log('the board left')
                    client.close()
                    client = None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--list', action='store_true', help='list the readers and the ATRs of their cards')
    ap.add_argument('--reader', default='', help="a part of the reader's name (needed with several readers)")
    ap.add_argument('--virtual', metavar='DIR', help='no reader: the eUICC core on this computer, its storage in DIR')
    ap.add_argument('--allow', action='append', metavar='ADDRESS', help="the board's address (may be repeated)")
    ap.add_argument('--allow-any', action='store_true', help='any computer that reaches the port may use the card')
    ap.add_argument('--port', type=int, default=PORT, help='the TCP port (default %(default)s)')
    ap.add_argument('-o', '--output', metavar='FILE',
                    help='write the trace for Wireshark here (pcapng; "-": standard output, the log then to '
                         'standard error)')
    ap.add_argument('-v', '--verbose', action='store_true',
                    help='print the data of each command and answer too (PINs and authentication data with them)')
    a = ap.parse_args()
    if not (a.list or a.allow or a.allow_any):
        ap.error("give --allow <the board's address> (or --allow-any)")
    try:
        card = VirtualCard(a.virtual) if a.virtual and not a.list else Pcsc()
        readers = [card.reader] if a.virtual and not a.list else [r for r in card.readers() if a.reader.lower() in r.lower()]
        if a.list:
            for card.reader in readers:
                try:
                    card.connect(card.SHARE_DIRECT, 0)  # (the card is left as it is)
                    print('%s: %s' % (card.reader, card.atr().hex().upper() or 'no card'))
                except CardError as e:
                    print('%s: %s' % (card.reader, e))
                card.close()
            return
        if len(readers) != 1:
            raise CardError('%s: choose one with --reader (--list shows them)' % (', '.join(readers) or 'no such reader'))
        card.reader = readers[0]
        atr = card.reset()  # (it is there, and takes T=0)
        trace = a.output and Trace(sys.stdout.buffer if a.output == '-' else open(a.output, 'wb'))
    except (CardError, OSError) as e:
        sys.exit('iso7816_relay: %s' % e)
    log = sys.stderr if a.output == '-' else sys.stdout
    print('%s: ATR %s; port %d, for %s' % (card.reader, atr.hex().upper(), a.port,
                                           'any computer' if a.allow_any else ', '.join(a.allow)), file=log, flush=True)
    try:
        with socket.create_server(('', a.port)) as listener:
            serve(listener, Relay(card, card.reader, a.verbose, trace, log), None if a.allow_any else a.allow)
    except KeyboardInterrupt:
        pass
    except OSError as e:
        sys.exit('iso7816_relay: port %d: %s' % (a.port, e))
    finally:
        card.close()
        if trace:
            trace.close()


if __name__ == '__main__':
    main()
