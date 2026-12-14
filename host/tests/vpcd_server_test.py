#!/usr/bin/env python3
"""tools/vpcd_server.py against a board's vpcd messages (crates/euicc/src/transport/relay.rs),
with a fake card and with the virtual one (the eUICC core; needs its host library, as the
other tests): host/tests/vpcd_server_test.py"""
import io
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'tools'))
import vpcd_server as R  # noqa: E402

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
    """The board's end (the reader, vpcd's): its messages and the card's answers."""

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

    def tell(self, control):
        """A control byte without answer (power, reset)."""
        self.s.sendall(R.message(bytes([control])))

    def ask(self, payload, split=False):
        """A request with an answer (GET ATR, a command): the answer's payload."""
        msg = R.message(payload)
        for part in ([bytes([b]) for b in msg] if split else [msg]):
            self.s.sendall(part)
        return self.read(int.from_bytes(self.read(2), 'big'))

    def ask_atr(self):
        return self.ask(bytes([R.GET_ATR]))

    def apdu(self, hex_tpdu, split=False):
        return self.ask(bytes.fromhex(hex_tpdu), split)

    def closed_by(self, hex_tpdu):
        """The card's end closes the connection at this command."""
        try:
            self.apdu(hex_tpdu)
        except (EOFError, ConnectionError):
            return True
        return False

    def closed(self):
        try:
            self.ask_atr()
        except (EOFError, ConnectionError):
            return True
        return False


def start(allow=None, card=None, trace=None, host='127.0.0.1'):
    card = card or FakeCard()
    listener = socket.create_server((host, 0))
    threading.Thread(target=R.serve, args=(listener, R.Relay(card, 'Fake Reader', True, trace), allow), daemon=True).start()
    return card, listener.getsockname()


def failures():
    """What a board must not take for a working card."""
    card, address = start()
    board = Board(address)
    assert board.ask_atr() == FAKE_ATR and card.resets == 1  # reset for its ATR
    board.tell(R.RESET)
    assert board.ask_atr() == FAKE_ATR and card.resets == 2
    card.gone = True
    assert board.closed(), 'the card was taken out: the connection closed'
    assert Board(address).closed(), 'not ready for a session'
    card.gone = False
    board = Board(address)
    assert board.ask_atr() == FAKE_ATR and card.resets == 3
    # another board takes the card: the first one's session is gone (it starts with a reset)
    card, address = start(host='')
    first = Board(('127.0.0.1', address[1]))
    first.tell(R.RESET)
    first.ask_atr()
    second = Board(('127.0.0.2', address[1]), source='127.0.0.2')
    assert second.closed_by('00b0000002'), 'not reset for the second board'
    second = Board(('127.0.0.2', address[1]), source='127.0.0.2')
    second.tell(R.RESET)
    assert second.ask_atr() == FAKE_ATR
    # a Wireshark that does not read holds nobody up
    read, write = os.pipe()
    trace = R.Trace(os.fdopen(write, 'wb'))
    card, address = start(trace=trace)
    board = Board(address)
    board.tell(R.RESET)
    card.script = [('00b0000000', 'ff' * 256 + '9000')] * 400
    for _ in range(400):
        assert len(board.apdu('00b0000000')) == 258
    os.close(read)


def main():
    failures()
    card, address = start()
    board = Board(address)
    assert board.ask_atr() == FAKE_ATR and card.resets == 1
    board.tell(R.RESET)
    assert board.ask_atr() == FAKE_ATR and card.resets == 2
    card.script = [('00a40004027fff', '611a'), ('00b0000020', '6c0a'), ('00b0000002', '98109000')]
    assert board.apdu('00a40004027fff', split=True) == b'\x61\x1a'
    assert board.apdu('00b0000020') == b'\x6c\x0a'
    assert board.apdu('00b0000002') == b'\x98\x10\x90\x00'
    # a new connection replaces the old one and finds the card as it was
    again = Board(address)
    assert again.ask_atr() == FAKE_ATR and card.resets == 2
    assert board.closed()
    # a failure ends the session and the connection; what is not a request too
    # (the new connection's session starts with a reset)
    again.tell(R.RESET)
    assert again.ask_atr() == FAKE_ATR and card.resets == 3
    card.script = [('00b0000002', None)]
    assert again.closed_by('00b0000002')
    again = Board(address)
    assert again.closed_by('00b0000002'), 'not reset since it failed'
    again = Board(address)
    assert again.ask_atr() == FAKE_ATR and card.resets == 4  # (reset: it had failed)
    for bad in (b'\x55', b'\x00\xa4'):
        assert Board(address).closed_by(bad.hex())
    # a case 1 command (4 bytes), as a computer's vpcd sends them
    again = Board(address)
    again.tell(R.RESET)
    again.ask_atr()
    card.script = [('00708001', '9000')]
    assert again.apdu('00708001') == b'\x90\x00'
    # power off ends the session; a presence poll (GET ATR) then leaves the card off
    again = Board(address)
    again.tell(R.POWER_OFF)
    resets = card.resets
    assert again.ask_atr() == FAKE_ATR and card.resets == resets, 'no reset while off'
    assert again.closed_by('00b0000002')
    # a new connection: the card as it was, but a reset before a command
    again = Board(address)
    again.tell(R.RESET)
    again.ask_atr()
    again = Board(address)
    resets = card.resets
    assert again.ask_atr() == FAKE_ATR and card.resets == resets
    assert again.closed_by('00b0000002'), 'the session before is over'
    # powered off before any ATR: reset to learn it, and still off
    relay = R.Relay(FakeCard(), 'fake', log=io.StringIO())
    relay.answer(bytes([R.POWER_OFF]))
    assert relay.answer(bytes([R.GET_ATR]))[2:] == FAKE_ATR
    try:
        relay.answer(bytes.fromhex('00b0000002'))
        raise AssertionError('a command to a card that is off')
    except R.CardError:
        pass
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
        board.tell(R.RESET)
        atr = board.ask_atr()
        assert atr[0] == 0x3B, atr
        sw = board.apdu('00a40004023f00')
        assert sw[0] == 0x61, sw
        fcp = board.apdu(bytes([0, 0xC0, 0, 0, sw[1]]).hex())
        assert fcp[0] == 0x62 and len(fcp) == sw[1] + 2 and fcp[-2:] == b'\x90\x00', fcp
        assert board.apdu('00a40004022fe2')[0] == 0x61
        assert board.apdu('00b0000020') == b'\x6c\x0a'
        assert len(board.apdu('00b000000a')) == 12
        card.close()
        assert os.listdir(state)
        assert board.closed_by('00b000000a'), 'the card ended: the connection closed'
        board = Board(address)
        board.tell(R.RESET)
        assert board.ask_atr()[0] == 0x3B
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
    board.tell(R.RESET)
    assert board.apdu('00b0000002') == board.apdu('00b0000002') == b'\x90\x00'
    trace.thread.join(5)
    assert trace.out is None
    print('vpcd_server: all tests passed', flush=True)
    os._exit(0)  # (the servers' threads print still)


main()
