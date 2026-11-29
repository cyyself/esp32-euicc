#!/usr/bin/env python3
# Portions ported from NekokoLPA2 (https://github.com/iebb/NekokoLPA2):
# Copyright (c) 2026 Nekoko, MIT License (third_party/NekokoLPA2.LICENSE).
"""9eSIM-compatible BLE protocol test (client logic ported from NekokoLPA2).

usage: nble_test.py host/nble_shell.py
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'tools'))
try:
    from nble_client import AuthError, NbleCard, calculate_password_hex, encode_frames
except ImportError as e:  # pragma: no cover
    print('SKIP: %s (pip install pycryptodomex)' % e)
    sys.exit(77)


def main():
    shell = sys.argv[1]
    state = tempfile.mkdtemp(prefix='euicc_nble_')
    try:
        c = NbleCard(shell, state)
        assert c.name == '9eSIM1A2B3C', c.name
        # wrong password -> 6A86 and a fresh challenge for the retry
        try:
            c.connect('000000')
            raise AssertionError('wrong password accepted')
        except AuthError:
            pass
        assert c.retry_challenge and c.retry_challenge[0] == 0xE0
        c.handshake(c.retry_challenge)                      # default password: suffix reversed
        print('ok: handshake (wrong password rejected, default password accepted)')
        assert c.transmit(bytes.fromhex('FE0D000001')) == b'\x02\x90\x00'
        assert c.transmit(bytes.fromhex('99980000FB0000'))[-2:] == b'\x90\x00'
        r = c.transmit(bytes.fromhex('80F2000000'))
        assert len(r) >= 2, r.hex()  # an answer with a status word (its value depends on the selection)
        # open the ISD-R on a logical channel and read the EID (61xx handled by the app)
        r = c.transmit(bytes.fromhex('0070000001'))
        assert r[1:] == b'\x90\x00', r.hex()
        ch = r[0]
        r = c.transmit(bytes([ch, 0xA4, 0x04, 0x00, 0x10]) + bytes.fromhex('A0000005591010FFFFFFFF8900000100'))
        assert r[-2] in (0x90, 0x61)
        r = c.transmit(bytes([0x80 | ch, 0xE2, 0x91, 0x00, 0x06]) + bytes.fromhex('BF3E035C015A'))
        assert r[-2] == 0x61, r.hex()
        r = c.transmit(bytes([0x80 | ch, 0xC0, 0x00, 0x00, r[-1]]))
        assert r[5:21] == bytes.fromhex('89049032123451234512345678901235'), r.hex()
        # a long APDU spans several frames
        assert len(encode_frames(0, bytes(200))) == 3
        r = c.transmit(bytes([0x80 | ch, 0xE2, 0x91, 0x01, 0xC8]) + bytes(200))
        assert r[-2:] in (b'\x6A\x86', b'\x6A\x80'), r.hex()  # wrong block number / bad data, but processed
        print('ok: APDUs over NBLE frames (ISD-R GetEID, multi-frame command)')
        # oversized request -> 6700, bad checksum -> 6A80 (answers instead of timeouts)
        assert c.transmit(bytes([0x80, 0xE2, 0x91, 0x00, 0xFF]) + bytes(300)) == b'\x67\x00'
        from nble_client import encode_frames as ef, decode_frames as df
        frames = ef(c.counter, bytes.fromhex('80F2000000'))
        bad = bytearray(frames[-1])
        bad[-1] ^= 0x55
        notes = c._notifications(c._cmd('W ' + bytes(bad).hex()))
        cnt, resp = df(notes)
        assert cnt == c.counter and resp == b'\x6A\x80', resp.hex()
        c.counter = (c.counter + 1) & 0xFF
        print('ok: oversized request (6700) and checksum error (6A80) answered')
        # rename + new password (NekokoLPA2 "customize" dialog)
        newpass = calculate_password_hex('my secret')
        r = c.transmit(bytes.fromhex('3027000009' + '111111' + 'ABCDEF' + newpass))
        assert r == b'\x90\x00', r.hex()
        c.disconnect()
        c.close()
        c = NbleCard(shell, state)
        assert c.name == '9eSIMABCDEF', c.name
        try:
            c.connect()        # old default password no longer valid
            raise AssertionError('old password accepted')
        except AuthError:
            pass
        c.handshake(c.retry_challenge, 'my secret')
        assert c.transmit(bytes.fromhex('FE0D000001')) == b'\x02\x90\x00'
        print('ok: rename to 9eSIMABCDEF with a new password (persisted)')
        # three wrong passwords per connection, then no more challenges
        c.disconnect()
        c.retry_challenge = None
        try:
            c.connect('000000')
            raise AssertionError('a wrong password was accepted')
        except AuthError:
            pass
        for i in range(2):
            ch = c.retry_challenge
            assert ch is not None
            c.retry_challenge = None
            try:
                c.handshake(ch, '111111')
                raise AssertionError('a wrong password was accepted')
            except AuthError:
                pass
        assert c.retry_challenge is None, 'a 4th challenge was issued'
        print('ok: at most 3 password attempts per connection')
        c.close()
        # configurable name (console "ble name"); the key and
        # the default password only depend on the 6-digit suffix
        shutil.rmtree(state, ignore_errors=True)
        c = NbleCard(shell, state)
        c._cmd('CONSOLE ble name 9eSIM0A1B2C')
        c.name = c._cmd('NAME')[0][1]
        assert c.name == '9eSIM0A1B2C', c.name
        c.connect()
        assert c.transmit(bytes.fromhex('FE0D000001')) == b'\x02\x90\x00'
        c.close()
        c = NbleCard(shell, state)
        assert c.name == '9eSIM0A1B2C', c.name    # persisted
        assert c._cmd('CONSOLE ble name A-very-long-prefix-1A2B3C')[0][0] == 'ERR'
        assert c._cmd('CONSOLE ble name no-hex-suffix')[0][0] == 'ERR'
        assert c._cmd('CONSOLE ble name ESP32-eUICC-1A2B3C')[0][0] == 'ERR'   # only 9eSIM + 6 hex digits
        c._cmd('CONSOLE ble name -')
        c.name = c._cmd('NAME')[0][1]
        assert c.name == '9eSIM1A2B3C', c.name
        c.connect()
        c.close()
        print('ok: name configurable (9eSIM compatibility), invalid names refused')
    finally:
        shutil.rmtree(state, ignore_errors=True)
    print('NBLE PASSED')
    return 0


if __name__ == '__main__':
    sys.exit(main())
