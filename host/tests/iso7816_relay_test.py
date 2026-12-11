#!/usr/bin/env python3
"""tools/iso7816_relay.py against a board's frames (crates/euicc/src/transport/relay.rs),
with a fake card and with the virtual one (the eUICC core; needs its host library, as the
other tests): host/tests/iso7816_relay_test.py"""
import io
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'tools'))
import iso7816_relay as R  # noqa: E402

FAKE_ATR = bytes.fromhex('3B9F96801FC7')


class FakeCard:
    def __init__(self):
        self.resets = 0
        self.gone = False  # taken out of the reader
        self.script = []  # (TPDU, answer; None: the reader fails)

    def check(self):
        if self.gone:
            raise R.CardError('no card')

    def reset(self):
        self.check()
        self.resets += 1
        return FAKE_ATR

    def transmit(self, tpdu):
        want, answer = self.script.pop(0)
        assert tpdu.hex() == want, (tpdu.hex(), want)
        if answer is None:
            raise R.CardError('the reader failed')
        return bytes.fromhex(answer)


class Board:
    def __init__(self, address, source='127.0.0.1'):
        self.s = socket.create_connection(address, timeout=5, source_address=(source, 0))

    def read(self, n):
        data = b''
        while len(data) < n:
            more = self.s.recv(n - len(data))
            if not more:
                raise EOFError
            data += more
        return data

    def ask(self, kind, payload=b'', split=False):
        frame = bytes([kind]) + len(payload).to_bytes(2, 'big') + payload
        for part in ([bytes([b]) for b in frame] if split else [frame]):
            self.s.sendall(part)
        head = self.read(3)
        return head[0], self.read(int.from_bytes(head[1:], 'big'))

    def closed(self):
        try:
            self.ask(R.PING)
        except (EOFError, ConnectionError):
            return True
        return False


def start(allow=None, card=None, trace=None, host='127.0.0.1'):
    card = card or FakeCard()
    listener = socket.create_server((host, 0))
    threading.Thread(target=R.serve, args=(listener, R.Relay(card, 'Fake Reader', True, trace), allow), daemon=True).start()
    return card, listener.getsockname()


def number(hello, n):
    """the session `n` after the one in a HELLO's answer"""
    return ((int.from_bytes(hello[1:5], 'big') + n) & 0xFFFFFFFF).to_bytes(4, 'big')


def failures():
    """What a board must not take for a working card."""
    card, address = start()
    board = Board(address)
    hello = board.ask(R.HELLO, b'\x01')[1]
    assert card.resets == 1 and board.ask(R.RESET)[0] == R.ATR
    card.gone = True
    assert board.ask(R.PING)[0] == R.ERROR  # the card was taken out
    assert board.ask(R.APDU, bytes.fromhex('00b0000002'))[0] == R.ERROR  # (never sent)
    assert Board(address).ask(R.HELLO, b'\x01') == (R.ERROR, b'no card')  # not ready for a session
    card.gone = False
    board = Board(address)
    again = board.ask(R.HELLO, b'\x01')[1]
    assert again[1:5] not in (number(hello, 0), number(hello, 1)) and card.resets == 3
    # another board takes the card: it resets it first, and the first one's session is gone
    card, address = start(host='')
    first = Board(('127.0.0.1', address[1]))
    first.ask(R.HELLO, b'\x01')
    session = first.ask(R.RESET)[1][:4]
    second = Board(('127.0.0.2', address[1]), source='127.0.0.2')
    assert second.ask(R.APDU, bytes.fromhex('00b0000002'))[0] == R.ERROR
    assert second.ask(R.RESET)[0] == R.ATR
    assert Board(('127.0.0.1', address[1])).ask(R.HELLO, b'\x01')[1][1:5] != session
    # a Wireshark that does not read holds nobody up
    read, write = os.pipe()
    trace = R.Trace(os.fdopen(write, 'wb'))
    card, address = start(trace=trace)
    board = Board(address)
    board.ask(R.HELLO, b'\x01')
    card.script = [('00b0000000', 'ff' * 256 + '9000')] * 400
    for _ in range(400):
        assert board.ask(R.APDU, bytes.fromhex('00b0000000'))[0] == R.RESPONSE
    os.close(read)


def main():
    failures()
    card, address = start()
    board = Board(address)
    kind, hello = board.ask(R.HELLO, b'\x01')
    assert (kind, hello[0], hello[5:]) == (R.HELLO_ANSWER, 1, b'Fake Reader'), hello
    assert board.ask(R.RESET) == (R.ATR, number(hello, 1) + FAKE_ATR) and card.resets == 2
    card.script = [('00a40004027fff', '611a'), ('00b0000020', '6c0a'), ('00b0000002', '98109000')]
    assert board.ask(R.APDU, bytes.fromhex('00a40004027fff'), split=True) == (R.RESPONSE, b'\x61\x1a')
    assert board.ask(R.APDU, bytes.fromhex('00b0000020')) == (R.RESPONSE, b'\x6c\x0a')
    assert board.ask(R.APDU, bytes.fromhex('00b0000002')) == (R.RESPONSE, b'\x98\x10\x90\x00')
    # a new connection replaces the old one and finds the card as it was
    again = Board(address)
    assert again.ask(R.PING) == (R.PONG, number(hello, 1)) and card.resets == 2
    assert board.closed()
    # a failure ends the session; what is not a request is an error
    card.script = [('00b0000002', None)]
    assert again.ask(R.APDU, bytes.fromhex('00b0000002')) == (R.ERROR, b'the reader failed')
    assert again.ask(R.PING)[0] == R.ERROR
    assert again.ask(R.RESET)[0] == R.ATR and again.ask(R.PING) == (R.PONG, number(hello, 3))
    assert again.ask(R.HELLO, b'\x09')[0] == again.ask(R.APDU, b'\x00\xa4')[0] == again.ask(0x55)[0] == R.ERROR
    # a client not allowed
    card, address = start(['10.0.0.1'])
    assert Board(address).closed() and card.resets == 0
    # the eUICC core as the card: SELECT MF, its FCP, EF.ICCID with a wrong length; its
    # storage stays after it ends
    with tempfile.TemporaryDirectory() as state:
        pcap = io.BytesIO()
        trace = R.Trace(pcap)
        card, address = start(card=R.VirtualCard(state), trace=trace)
        board = Board(address)
        kind, atr = board.ask(R.RESET)
        assert kind == R.ATR and atr[4] == 0x3B, atr
        kind, sw = board.ask(R.APDU, bytes.fromhex('00a40004023f00'))
        assert kind == R.RESPONSE and sw[0] == 0x61, sw
        kind, fcp = board.ask(R.APDU, bytes([0, 0xC0, 0, 0, sw[1]]))
        assert fcp[0] == 0x62 and len(fcp) == sw[1] + 2 and fcp[-2:] == b'\x90\x00', fcp
        assert board.ask(R.APDU, bytes.fromhex('00a40004022fe2'))[1][0] == 0x61
        assert board.ask(R.APDU, bytes.fromhex('00b0000020')) == (R.RESPONSE, b'\x6c\x0a')
        assert len(board.ask(R.APDU, bytes.fromhex('00b000000a'))[1]) == 12
        card.close()
        assert os.listdir(state)
        assert board.ask(R.APDU, bytes.fromhex('00b000000a'))[0] == R.ERROR
        assert board.ask(R.RESET)[0] == R.ATR
        card.close()
        trace.close()
    # its trace, as Wireshark reads it: the ATR, then each command and its answer
    if shutil.which('tshark'):
        r = subprocess.run(['tshark', '-n', '-r', '-', '-T', 'fields', '-e', 'ip.src', '-e', 'gsm_sim.apdu.ins',
                            '-e', 'gsm_sim.apdu.sw', '-e', 'gsm_sim.response_to'], input=pcap.getvalue(),
                           capture_output=True)
        rows = [line.split('\t') for line in r.stdout.decode().splitlines()]
        assert r.returncode == 0 and len(rows) == 2 + 2 * 5, (r.stderr, rows)
        assert rows[0][0] == '10.0.0.2' and rows[1][:2] == ['10.0.0.1', '0xa4'], rows
        assert rows[2][0] == '10.0.0.2' and rows[2][2].startswith('0x61') and rows[2][3] == '2', rows
    else:
        print('(no tshark: the trace is not checked)')
    # Wireshark closed: the relay goes on without the trace
    read, write = os.pipe()
    trace = R.Trace(os.fdopen(write, 'wb'))
    os.close(read)
    card, address = start(trace=trace)
    card.script = [('00b0000002', '9000')] * 2
    board = Board(address)
    board.ask(R.RESET)
    assert board.ask(R.APDU, bytes.fromhex('00b0000002')) == board.ask(R.APDU, bytes.fromhex('00b0000002'))
    trace.thread.join(5)
    assert trace.out is None
    print('iso7816_relay: all tests passed', flush=True)
    os._exit(0)  # (the servers' threads print still)


main()
