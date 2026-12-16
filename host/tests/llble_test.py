#!/usr/bin/env python3
# Portions ported from NekokoLPA2 (https://github.com/iebb/NekokoLPA2):
# Copyright (c) 2026 Nekoko, MIT License (third_party/NekokoLPA2.LICENSE).
"""BLE-eSIM (Linklan) protocol test: tools/linklan_client.py (ported from
NekokoLPA2) against host/nble_shell.py in Linklan mode."""
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'tools'))
try:
    import linklan_client as L
except ImportError as e:
    print('SKIP: %s (pip install cryptography)' % e)
    sys.exit(77)

PASSWORD = '482916'


def es10(card, ch, req):
    """STORE DATA in 255-byte blocks + GET RESPONSE, like the app"""
    out = b''
    blocks = [req[i:i + 255] for i in range(0, len(req), 255)] or [b'']
    for i, blk in enumerate(blocks):
        p1 = 0x91 if i == len(blocks) - 1 else 0x11
        r = card.transmit_parts(ch, 0x80, 0xE2, p1, i, blk)
        while r[-2] == 0x61:
            out += r[:-2]
            r = card.transmit_parts(ch, 0x00, 0xC0, 0x00, 0x00, b'', p3=r[-1])
        assert r[-2:] == b'\x90\x00' or i < len(blocks) - 1, r.hex()
        out += r[:-2]
    return out


def main():
    shell = sys.argv[1]
    state = tempfile.mkdtemp(prefix='euicc_llble_')
    try:
        for mtu in (185, 23):
            t = L.ShellTransport(shell, state, PASSWORD, mtu=mtu)
            c = L.LinklanCard(t)
            c.connect(PASSWORD)
            ch = c.open_channel()
            assert ch and 1 <= ch <= 19, ch
            r = es10(c, ch, bytes.fromhex('BF3E035C015A'))
            assert r.startswith(bytes.fromhex('BF3E125A10')) and r[5:21].hex() == '89049032123451234512345678901235'
            # a long ES10 command over several STORE DATA blocks and many BLE frames
            r = es10(c, ch, bytes.fromhex('BF2D') + bytes([0x81, 0xFF]) + bytes(255))
            assert r[:2] == bytes.fromhex('BF2D') or r == b'', r.hex()
            assert c.close_channel(ch) == 0
            r = c.transmit_parts(ch, 0x80, 0xE2, 0x91, 0x00, bytes.fromhex('BF3E035C015A'))
            assert r[-2:] in (b'\x68\x81', b'\x6A\x81', b'\x6E\x00', b'\x68\x82'), r.hex()
            t.close()
            print('ok: session, ES10 via the SCARD bridge (GET RESPONSE, multi-block), close (MTU %d)' % mtu)

        # wrong password, and at most three per connection
        t = L.ShellTransport(shell, state, PASSWORD)
        for i in range(3):
            try:
                L.LinklanCard(t).connect('000000')
                raise AssertionError('wrong password accepted')
            except L.AuthError as e:
                # a config whose proof fails: NekokoLPA2 reports a wrong password
                assert 'proof does not verify' in str(e), e
            # and no session exists: an encrypted request is answered with a challenge
            r = L.pb_decode(t.exchange(len(m := L.frame(L.CMD_SECURITY, L.pb_int(1, 1, always=True) +
                                                         L.pb_bytes(2, bytes(20)))).to_bytes(2, 'big') + m))
            assert 3 in r and 2 in L.pb_decode(r[3]), r
        try:
            L.LinklanCard(t).connect(PASSWORD)
            raise AssertionError('a 4th attempt was allowed')
        except L.ProtocolError:
            pass
        # the lockout spans connections: 10 s after the 3rd wrong password in a row
        t.reconnect()
        try:
            L.LinklanCard(t).connect(PASSWORD)
            raise AssertionError('a new connection was not locked')
        except L.AuthError as e:
            assert 'error 4' in str(e), e
        t.reconnect()
        t.wait(10000)
        c = L.LinklanCard(t)
        c.connect(PASSWORD)
        print('ok: wrong password refused, locked after 3 attempts, on a new connection for 10 s')

        # a replayed counter and a tampered ciphertext end the session (error 5)
        ch = c.open_channel()
        c.counter -= 1
        try:
            c.request(L.CMD_DEVICE, L.pb_int(1, 1, always=True))
            raise AssertionError('replayed counter accepted')
        except L.ProtocolError as e:
            assert 'error 5' in str(e), e
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM
        c.counter += 5
        nonce = L.nonce_for(c.nonce, c.counter)
        ct = bytearray(AESCCM(c.key, tag_length=4).encrypt(nonce, L.frame(L.CMD_DEVICE), c.aad))
        ct[0] ^= 1
        r = c._send(L.frame(L.CMD_SECURITY, L.pb_int(1, c.counter, always=True) + L.pb_bytes(2, bytes(ct))))
        assert r.get(5) == 5, r
        # a request in clear starts a new session; the old key is gone
        c2 = L.LinklanCard(t)
        c2.connect(PASSWORD)
        assert c2.key != c.key
        print('ok: replayed counter / tampered ciphertext rejected, plain request = new session')

        # an oversized frame is refused and the stream resynchronises
        r = L.pb_decode(t.exchange((5000).to_bytes(2, 'big') + bytes(30)))
        assert r.get(5) == 3, r
        t.reconnect()
        c = L.LinklanCard(t)
        c.connect(PASSWORD)
        assert c.open_channel()
        t.close()
        print('ok: oversized frame refused')

        # settings: the default password comes from the chip ID, 'ble password' applies at once
        shutil.rmtree(state, ignore_errors=True)
        os.makedirs(state)

        def default_pw(uid):
            t = L.ShellTransport(shell, state, None, env_extra={'EUICC_UID': uid})
            out = t.console('ble')
            line = [l for l in out if l.startswith('password ')][0]
            assert 'chip' in line and out[-1] == 'OK', out
            assert [l for l in out if l.startswith('name ')][0].startswith('name BLE-eSIM-freeEUICC-1A2B'), out
            return t, line.split()[1]
        t, pw = default_pw('00112233445566778899AABBCCDDEEFF')
        t2, pw2 = default_pw('FF112233445566778899AABBCCDDEEFF')
        t2.close()
        assert len(pw) == 6 and pw.isdigit() and pw != pw2, (pw, pw2)
        L.LinklanCard(t).connect(pw)
        assert t.console('ble password mysecret1')[-1] == 'OK'
        assert t.console('ble password x')[-1].startswith('ERR')
        t.reconnect()
        try:
            L.LinklanCard(t).connect(pw)
            raise AssertionError('old password still accepted')
        except L.AuthError:
            pass
        L.LinklanCard(t).connect('mysecret1')
        t.close()
        t = L.ShellTransport(shell, state, None)        # persisted
        L.LinklanCard(t).connect('mysecret1')
        assert t.console('ble password -')[-1] == 'OK'
        t.close()
        print('ok: default password from the chip ID (%s), ble password applies and persists' % pw)
    finally:
        shutil.rmtree(state, ignore_errors=True)
    print('LLBLE PASSED')
    return 0


if __name__ == '__main__':
    sys.exit(main())
