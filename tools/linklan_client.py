#!/usr/bin/env python3
# Portions ported from NekokoLPA2 (https://github.com/iebb/NekokoLPA2):
# Copyright (c) 2026 Nekoko, MIT License (third_party/NekokoLPA2.LICENSE).
"""Client side of the "BLE-eSIM" (Linklan) BLE protocol, ported from NekokoLPA2
(lib/adapter/ble/linklan_adapter.dart), to test the card's implementation the
way the app talks to it.  Transports: host/nble_shell.py with NBLE_PROTO=linklan,
or the real device over Bluetooth LE (needs `bleak`).

AES-CCM via `cryptography`.
"""
import hashlib
import hmac
import os
import subprocess

from cryptography.hazmat.primitives.ciphers.aead import AESCCM

CMD_DEVICE, CMD_SCARD, CMD_SECURITY = 0, 2, 3
SC_OPEN, SC_CLOSE, SC_TRANSMIT = 1, 2, 3
ISDR_AID = 'A0000005591010FFFFFFFF8900000100'
CHUNK = 180
LABEL = b'SecurePbChannel'


class AuthError(Exception):
    pass


class ProtocolError(Exception):
    pass


# --------------------------------------------------------------- protobuf --

def varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def pb_int(field, value, always=False):
    if value == 0 and not always:
        return b''
    return varint(field << 3) + varint(value)


def pb_bytes(field, value):
    if not value:
        return b''
    return varint(field << 3 | 2) + varint(len(value)) + bytes(value)


def pb_decode(data):
    out, i = {}, 0

    def rd():
        nonlocal i
        shift = r = 0
        while i < len(data):
            b = data[i]
            i += 1
            r |= (b & 0x7F) << shift
            if not b & 0x80:
                return r
            shift += 7
        raise ProtocolError('truncated varint')
    while i < len(data):
        key = rd()
        f, w = key >> 3, key & 7
        if w == 0:
            out[f] = rd()
        elif w == 2:
            n = rd()
            if n > len(data) - i:
                raise ProtocolError('truncated field')
            out[f] = bytes(data[i:i + n])
            i += n
        elif w in (1, 5):
            n = 8 if w == 1 else 4
            out[f] = bytes(data[i:i + n])
            i += n
        else:
            raise ProtocolError('wire type %d' % w)
    return out


def zz(v):
    return v << 1 if v >= 0 else ((-v) << 1) - 1


def unzz(v):
    return (v >> 1) ^ -(v & 1)


def frame(cmd, payload=b''):
    return pb_int(1, cmd, always=True) + pb_bytes(2, payload)


# ----------------------------------------------------------------- crypto --

def psk_from_password(password):
    return hmac.new(password.encode(), LABEL, hashlib.sha256).digest()


def session_mac(psk, dev_random, cli_random):
    return hmac.new(psk, LABEL + dev_random + cli_random, hashlib.sha256).digest()


def auth_proof(mac, data):
    return hmac.new(mac[:16], data + bytes(32), hashlib.sha256).digest()


def nonce_for(base, counter):
    n = bytearray(base)
    carry = counter
    for i in range(len(n) - 1, -1, -1):
        if not carry:
            break
        t = n[i] + (carry & 0xFF)
        n[i] = t & 0xFF
        carry = (carry >> 8) + (t >> 8)
    return bytes(n)


# ----------------------------------------------------------------- client --

class LinklanCard:
    """Speaks the protocol over a transport with exchange(frame) -> reply message."""

    def __init__(self, transport):
        self.t = transport
        self.authenticated = False
        self.channel = 0

    def _send(self, message):
        reply = self.t.exchange(len(message).to_bytes(2, 'big') + message)
        return pb_decode(reply)

    def connect(self, password):
        self.psk = psk_from_password(password)
        r = self._send(frame(CMD_DEVICE, pb_int(1, 1, always=True)))
        if 3 not in r:
            raise ProtocolError('no challenge: %r' % r)
        dev_random = pb_decode(pb_decode(r[3])[2])[1]
        assert len(dev_random) == 16
        cli = os.urandom(16)
        mac = session_mac(self.psk, dev_random, cli)
        auth = pb_bytes(1, cli) + pb_bytes(2, auth_proof(mac, cli))
        r = self._send(frame(CMD_SECURITY, pb_bytes(3, pb_bytes(2, auth))))
        if 3 not in r:
            raise AuthError('handshake refused (error %r)' % r.get(5))
        cfg = pb_decode(pb_decode(r[3])[3])
        nonce, aad, upd = cfg[1], cfg[2], cfg.get(3)
        assert len(nonce) == 12
        if upd is not None and not hmac.compare_digest(upd, auth_proof(mac, nonce + aad)):
            raise AuthError('card proof does not verify')
        self.key, self.nonce, self.aad, self.counter = mac[16:], nonce, aad, 0
        self.authenticated = True
        self.request(CMD_DEVICE, pb_int(1, 1, always=True))   # the replayed device request

    def request(self, cmd, payload=b''):
        if not self.authenticated:
            raise ProtocolError('not authenticated')
        self.counter += 1
        nonce = nonce_for(self.nonce, self.counter)
        ccm = AESCCM(self.key, tag_length=4)
        ct = ccm.encrypt(nonce, frame(cmd, payload), self.aad)
        r = self._send(frame(CMD_SECURITY, pb_int(1, self.counter, always=True) + pb_bytes(2, ct)))
        enc = r.get(2) if isinstance(r.get(2), bytes) and r.get(2) else r.get(4)
        if isinstance(enc, bytes) and enc:
            return pb_decode(ccm.decrypt(nonce, enc, self.aad))
        if 3 in r:
            self.authenticated = False
            raise ProtocolError('card asked for a new session')
        raise ProtocolError('error %r' % r.get(5))

    def open_channel(self, aid_hex=ISDR_AID):
        r = self.request(CMD_SCARD, pb_int(1, SC_OPEN, always=True) + pb_bytes(2, pb_bytes(1, aid_hex.encode())))
        if r.get(2, 0) != 0:
            return None
        packed = pb_decode(r[3])[1]
        raw = shift = 0
        for b in packed:
            raw |= (b & 0x7F) << shift
            if not b & 0x80:
                break
            shift += 7
        self.channel = unzz(raw)
        return self.channel

    def close_channel(self, ch):
        r = self.request(CMD_SCARD, pb_int(1, SC_CLOSE, always=True) + pb_int(3, ch))
        return r.get(2, 0)

    def transmit_parts(self, ch, cla, ins, p1, p2, data=b'', p3=None):
        t = (pb_int(1, zz(ch)) + pb_int(2, zz(cla)) + pb_int(3, zz(ins)) + pb_int(4, zz(p1)) +
             pb_int(5, zz(p2)) + pb_int(6, zz(len(data) if p3 is None else p3)) +
             pb_bytes(7, data.hex().upper().encode()))
        r = self.request(CMD_SCARD, pb_int(1, SC_TRANSMIT, always=True) + pb_bytes(4, t))
        if 4 not in r:
            return b'\x68\x81'
        inner = pb_decode(r[4])
        sw1, sw2 = unzz(inner.get(1, 0)) & 0xFF, unzz(inner.get(2, 0)) & 0xFF
        return inner.get(3, b'') + bytes([sw1, sw2])

    def transmit(self, apdu):
        """an APDU with the channel in CLA (as lpac sends them); case 4 is sent as case 3"""
        cla = apdu[0]
        ch = (cla & 0x03) if not cla & 0x40 else 4 + (cla & 0x0F)
        data = apdu[5:5 + apdu[4]] if len(apdu) > 5 else b''
        p3 = apdu[4] if len(apdu) == 5 else None
        return self.transmit_parts(ch, cla, apdu[1], apdu[2], apdu[3], data, p3)


# ------------------------------------------------------------- transports --

class _Assembler:
    def __init__(self):
        self.buf = b''

    def add(self, chunk):
        self.buf += chunk
        if len(self.buf) >= 2:
            n = int.from_bytes(self.buf[:2], 'big')
            if len(self.buf) >= 2 + n:
                m, self.buf = self.buf[2:2 + n], self.buf[2 + n:]
                return m
        return None


class ShellTransport:
    """host/nble_shell.py (NBLE_PROTO=linklan)"""

    def __init__(self, shell, state, password='123456', mtu=185, env_extra=None):
        env = dict(os.environ, EUICC_STATE_DIR=state, NBLE_PROTO='linklan', **(env_extra or {}))
        if password is not None:
            env['NBLE_PASSWORD'] = password
        self.p = subprocess.Popen([shell], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
        self.mtu = mtu
        self._cmd('CONNECT %d' % (mtu - 3))

    def _cmd(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        out = []
        while True:
            l = self.p.stdout.readline().strip()
            if not l:
                raise RuntimeError('nble_shell exited')
            if l == 'END':
                return out
            k, _, v = l.partition(' ')
            if k == 'N':
                out.append(bytes.fromhex(v))

    def console(self, line):
        """serial-console command; reply lines (the last is OK or ERR ...)"""
        self.p.stdin.write('CONSOLE %s\n' % line)
        self.p.stdin.flush()
        out = self.p.stdout.readline().strip().split('|')
        assert self.p.stdout.readline().strip() == 'END'
        return out

    def write_raw(self, data):
        return self._cmd('W ' + data.hex())

    def exchange(self, data):
        asm, msg = _Assembler(), None
        chunk = min(CHUNK, self.mtu - 3)
        for o in range(0, len(data), chunk):
            for n in self.write_raw(data[o:o + chunk]):
                m = asm.add(n)
                msg = m if m is not None else msg
        if msg is None:
            raise ProtocolError('no reply')
        return msg

    def reconnect(self):
        self._cmd('DISCONNECT')
        self._cmd('CONNECT %d' % (self.mtu - 3))

    def wait(self, ms):
        """let ms milliseconds pass on the card's clock"""
        self._cmd('WAIT %d' % ms)

    def close(self):
        try:
            self.p.stdin.write('QUIT\n')
            self.p.stdin.flush()
        except Exception:
            pass
        self.p.wait(timeout=10)


class BleTransport:
    """the card over Bluetooth LE (bleak); see nble_client.BleCard for the link setup"""

    def __init__(self, address, timeout=20.0):
        import sys
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from nble_client import BleCard, NUS_RX, NUS_TX
        self.b = BleCard(address, timeout)   # connects; the name is read over GATT
        self.rx, self.tx = NUS_RX, NUS_TX
        self.b._run(self.b.client.start_notify(NUS_TX, lambda _, d: self.b.notes.put(bytes(d))))
        self.name = self.b.name
        self.mtu = self.b.mtu if self.b.mtu > 23 else 185

    def exchange(self, data):
        chunk = min(CHUNK, self.mtu - 3)
        for o in range(0, len(data), chunk):
            self.b._run(self.b.client.write_gatt_char(self.rx, data[o:o + chunk], response=True))
        asm = _Assembler()
        while True:
            n = self.b._get(self.b.timeout)
            if n is None:
                raise ProtocolError('reply timeout')
            m = asm.add(n)
            if m is not None:
                return m

    def close(self):
        self.b.close()
