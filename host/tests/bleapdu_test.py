#!/usr/bin/env python3
# Portions ported from NekokoLPA2 (https://github.com/iebb/NekokoLPA2):
# Copyright (c) 2026 Nekoko, MIT License (third_party/NekokoLPA2.LICENSE).
"""Several BLE protocols at once, and the ESTKme / ESTKme RED / BeeSIM engines
(client logic ported from NekokoLPA2: tools/bleapdu_client.py).

usage: bleapdu_test.py host/nble_shell.py
"""
import os
import shutil
import struct
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'tools'))
from bleapdu_client import BeeCard, EstkCard, RedCard, ShellLink, get_eid, open_logical_channel, xmit  # noqa: E402

EID = '89049032123451234512345678901235'
EUICC_INFO2 = bytes.fromhex('80E2910003BF2200')


def settings(link):
    """the console's "ble" output as a dict"""
    return {l.split(' ', 1)[0]: l.split(' ', 1)[1] for l in link.console('ble') if ' ' in l}


def ok(link, line):
    out = link.console(line)
    assert not out[0].startswith('ERR'), (line, out)
    return out


def err(link, line):
    out = link.console(line)
    assert out[0].startswith('ERR'), (line, out)
    return out[0]


def test_settings(shell, state):
    link = ShellLink(shell, state)
    s = settings(link)
    assert s['protocol'] == '9esim (default)' and s['name'].startswith('9eSIM1A2B3C'), s
    # a protocol that is not advertised cannot be connected to
    try:
        link.connect('estk')
        raise AssertionError('estk connected without being advertised')
    except ConnectionRefusedError:
        pass
    assert 'at most 4' in err(link, 'ble protocol 9esim,linklan,estk,estkred,beesim')
    assert 'once' in err(link, 'ble protocol estk,estk')
    err(link, 'ble protocol nfc')
    err(link, 'ble protocol ,')
    ok(link, 'ble protocol linklan,estkred,beesim,9esim')
    s = settings(link)
    assert s['protocol'] == 'linklan,estkred,beesim,9esim', s
    assert s['name'].startswith('BLE-eSIM-freeEUICC-1A2B '), s          # the primary's
    assert s['estkred.name'].startswith('ESTKme RED freeEUICC-1A '), s
    assert s['beesim.name'].startswith('BeeSIM-freeEUICC-1A2B3C '), s
    assert s['estkred.password'].startswith('none'), s
    assert s['9esim.password'].startswith('C3B2A1'), s
    # the 9eSIM default password follows the name, as NekokoLPA2 derives it (last 6 reversed)
    ok(link, 'ble name 9esim 9eSIMab12cd')
    assert settings(link)['9esim.password'].startswith('DC21BA'), settings(link)
    ok(link, 'ble name 9esim -')
    assert settings(link)['9esim.password'].startswith('C3B2A1'), settings(link)
    # names and passwords per protocol; ESTKme has no password
    ok(link, 'ble name estkred ESTKme RED bench')
    assert 'no password' in err(link, 'ble password estkred abcd1234')
    ok(link, 'ble password 9esim 0A0B0C')
    assert 'hex' in err(link, 'ble name 9esim no-hex-suffix')
    ok(link, 'ble password linklan secret42')                        # the primary, by name
    ok(link, 'ble password secret43')                                # the primary, without it
    link.close()
    # stored: a new start has them
    link = ShellLink(shell, state)
    s = settings(link)
    assert s['protocol'] == 'linklan,estkred,beesim,9esim', s
    assert s['estkred.name'] == 'ESTKme RED bench' and s['password'] == 'secret43', s
    assert s['9esim.password'] == '0A0B0C', s
    ok(link, 'ble protocol -')
    assert settings(link)['protocol'] == '9esim (default)'
    assert settings(link)['password'] == '0A0B0C'                    # 9eSIM's own, kept
    link.close()
    print('ok: up to 4 protocols advertised, names and passwords per protocol, stored; '
          'not advertised: refused')


def test_migration(shell, state):
    """settings stored by the one-protocol firmware (BLC1) keep their meaning"""
    name, pw = b'9eSIMABCDEF', b'FEDCBA'
    blob = b'BLC1' + bytes([0x80 | 0]) + bytes([len(name)]) + name + bytes([len(pw)]) + pw
    with open(os.path.join(state, 'ble.bin'), 'wb') as f:
        f.write(blob)
    link = ShellLink(shell, state, env_extra={'NBLE_PROTO': 'linklan'})
    s = settings(link)
    assert s['protocol'] == '9esim' and s['name'] == '9eSIMABCDEF' and s['password'] == 'FEDCBA', s
    link.close()
    # no protocol stored: the name and password were the build default's (here BLE-eSIM)
    name, pw = b'BLE-eSIM-bench', b'longpass1'
    blob = b'BLC1' + bytes([0x40]) + bytes([len(name)]) + name + bytes([len(pw)]) + pw
    with open(os.path.join(state, 'ble.bin'), 'wb') as f:
        f.write(blob)
    link = ShellLink(shell, state, env_extra={'NBLE_PROTO': 'linklan'})
    s = settings(link)
    assert s['state'] == 'off' and s['protocol'] == 'linklan (default)', s
    assert s['name'] == 'BLE-eSIM-bench' and s['password'] == 'longpass1', s
    ok(link, 'ble on')
    ok(link, 'ble protocol 9esim,linklan')
    s = settings(link)
    assert s['linklan.name'] == 'BLE-eSIM-bench' and s['name'].startswith('9eSIM1A2B3C'), s
    link.close()
    print('ok: one-protocol settings (BLC1) migrated: protocol, name, password, off')


def test_estk(shell, state):
    link = ShellLink(shell, state)
    ok(link, 'ble protocol estk,estkred,beesim')
    atr_ref = None
    for mtu in (185, 23):
        link.connect('estk', mtu)
        card = EstkCard(link)
        assert card._transmit(0x02, b'ESTKme') == b'\x02\x00\x00'   # claim
        atr = card.connect()
        assert atr[0] == 0x3B and (atr_ref is None or atr == atr_ref), atr.hex()
        atr_ref = atr
        ch = open_logical_channel(card)
        assert get_eid(card, ch) == EID
        r = xmit(card, bytes([0x80 | ch]) + EUICC_INFO2[1:])                 # a long answer, split
        assert r[-2:] == b'\x90\x00' and r[:2] == b'\xBF\x22' and len(r) > 60, r.hex()
    # an unknown command is acknowledged; a stray byte is skipped
    assert card._transmit(0x07) == b'\x07\x00\x00'
    link.write(b'\xEE')
    assert not link.rx
    assert get_eid(card, ch) == EID
    # a message in pieces of any size
    req = b'\x04' + struct.pack('<H', 11) + bytes([0x80 | ch, 0xE2, 0x91, 0x00, 0x06]) + bytes.fromhex('BF3E035C015A')
    for b in req[:-1]:
        link.write(bytes([b]))
        assert not link.rx
    link.write(req[-1:])
    r = b''
    while link.rx:
        r += link.rx.popleft()
    assert r[0] == 0x04 and r[3:5] == b'\x61\x15', r.hex()
    # one write ending a long message and starting the next: both answered
    big = b'\x04' + struct.pack('<H', 261) + bytes([0x80 | ch, 0xCA, 0x00, 0x00, 255]) + bytes(255) + b'\x00'
    link.write(big[:250])
    link.write(big[250:] + req[:10])
    link.write(req[10:])
    r = b''
    while link.rx:
        r += link.rx.popleft()
    assert r[0] == 0x04 and r.count(b'\x61\x15') == 1 and len(r) >= 10, r.hex()
    link.close()
    print('ok: ESTKme: claim, power on (ATR), APDUs with GET RESPONSE at MTU 185 and 23, split messages, '
          'two messages in one write, unknown command, stray byte')


def test_red(shell, state):
    link = ShellLink(shell, state)
    ok(link, 'ble protocol estkred')
    link.connect('estkred', 23)
    card = RedCard(link)
    atr = card.connect()                                    # negotiation, then IccPowerOn
    assert atr[0] == 0x3B and card.last[0] == 0x80 and card.last[7] == 0, card.last.hex()
    ch = open_logical_channel(card)
    assert get_eid(card, ch) == EID
    r = xmit(card, bytes([0x80 | ch]) + EUICC_INFO2[1:])
    assert r[-2:] == b'\x90\x00' and r[:2] == b'\xBF\x22', r.hex()

    def msg(t, seq, data=b''):
        link.write(bytes([t]) + struct.pack('<I', len(data)) + bytes([0, seq, 0, 0, 0]) + data)
        out = b''
        while link.rx:
            out += link.rx.popleft()
        return out

    r = msg(0x65, 7)                                        # GetSlotStatus: present, active
    assert r[0] == 0x81 and r[6] == 7 and r[7] == 0x00, r.hex()
    r = msg(0x63, 8)                                        # IccPowerOff
    assert r[0] == 0x81 and r[7] == 0x01, r.hex()
    r = msg(0x6F, 9, bytes.fromhex('00A4040000'))           # no APDU while off: ICC_MUTE
    assert r[0] == 0x80 and r[6] == 9 and r[7] == 0x41 and r[8] == 0xFE, r.hex()
    r = msg(0x6A, 10)                                       # not supported
    assert r[0] == 0x81 and r[7] & 0x40, r.hex()
    r = msg(0x6C, 11)                                       # GetParameters: T=0
    assert r[0] == 0x82 and len(r) == 15, r.hex()
    r = msg(0x62, 12, b'\x01')                              # on again: the ATR, channels reset
    assert r[0] == 0x80 and r[10:] == atr and r[6] == 12, r.hex()
    r = card.transmit(bytes([0x80 | ch, 0xE2, 0x91, 0x00, 0x06]) + bytes.fromhex('BF3E035C015A'))
    assert r[-2:] != b'\x61\x15', r.hex()                   # that channel was closed by the reset
    ch = open_logical_channel(card)
    assert get_eid(card, ch) == EID
    # the ESTKme form works on the same service as well
    assert EstkCard(link)._transmit(0x02, b'ESTKme') == b'\x02\x00\x00'
    link.close()
    print('ok: ESTKme RED: CCID power on / off, slot status, parameters, XfrBlock with sequence numbers, '
          'ICC_MUTE while off, unsupported message')


def test_bee(shell, state):
    link = ShellLink(shell, state)
    ok(link, 'ble protocol beesim')
    for mtu in (185, 23):
        link.connect('beesim', mtu)
        card = BeeCard(link)
        assert card.connect() == b'\x90\x00'               # set power
        ch = open_logical_channel(card)
        assert get_eid(card, ch) == EID
        r = xmit(card, bytes([0x80 | ch]) + EUICC_INFO2[1:])
        assert r[-2:] == b'\x90\x00' and r[:2] == b'\xBF\x22', r.hex()
    # reset: a new card session (the logical channel is gone)
    assert card.reset() == b'\x90\x00'
    r = card.transmit(bytes([0x80 | ch, 0xE2, 0x91, 0x00, 0x06]) + bytes.fromhex('BF3E035C015A'))
    assert r[-2:] != b'\x61\x15', r.hex()
    # frames out of order: the message is dropped, the next one works
    link.write(bytes([3, 2]) + b'\x00' * 10)
    link.write(bytes([3, 1]) + b'\x00' * 10)
    link.write(bytes([3, 3]) + b'\x00' * 10)
    assert not link.rx
    link.write(b'\x01')                                     # too short: not a frame
    assert not link.rx
    ch = open_logical_channel(card)
    assert get_eid(card, ch) == EID
    link.close()
    print('ok: BeeSIM: power, frames at MTU 185 and 23, reset, frames out of order dropped')


def test_switch(shell, state):
    """one connection after another, each with its own protocol"""
    link = ShellLink(shell, state)
    ok(link, 'ble protocol beesim,estk,estkred')
    for p, cls in (('estk', EstkCard), ('beesim', BeeCard), ('estkred', RedCard), ('estk', EstkCard)):
        link.connect(p, 100)
        card = cls(link)
        card.connect()
        ch = open_logical_channel(card)
        assert ch == 1, ch                                  # a fresh card session each time
        assert get_eid(card, ch) == EID
    link.close()
    print('ok: connections of different protocols one after another')


def main():
    shell = sys.argv[1]
    for t in (test_settings, test_migration, test_estk, test_red, test_bee, test_switch):
        state = tempfile.mkdtemp(prefix='euicc_bleapdu_')
        try:
            t(shell, state)
        finally:
            shutil.rmtree(state, ignore_errors=True)
    print('BLE APDU PROTOCOLS PASSED')
    return 0


if __name__ == '__main__':
    sys.exit(main())
