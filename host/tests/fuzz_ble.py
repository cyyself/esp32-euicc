#!/usr/bin/env python3
"""Fuzzer for the BLE protocol engines (the radio side anyone nearby can
reach):

  python3 host/tests/fuzz_ble.py host/nble_shell.py [--seed N] [--count N]

9eSIM: random writes, connects with odd frame sizes, wrong and right
handshakes, then mutated command frames (sequence, flags, checksum, length).
BLE-eSIM: random writes, the handshake, then encrypted requests with random
protobuf payloads (SCARD open/transmit/close included) and raw garbage.
ESTKme / ESTKme RED / BeeSIM: connections of each, mutated messages of either
ESTKme form (lengths, CCID types, split points) and BeeSIM frames (total,
index), random bytes, protocol and name changes in between.  A crash of the
shell (a panic of the library) fails the run.  The handshakes with the right
password come after the longest password lockout (WAIT), as the owner's would.
"""
import argparse
import collections
import os
import random
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'tools'))
import bleapdu_client as A  # noqa: E402
import linklan_client as L  # noqa: E402
import nble_client as N  # noqa: E402

PASSWORD = '123456'
LOCKOUT_MAX = 3600 * 1000   # the longest wait after wrong passwords (ms)


def rnd(r, n):
    return bytes(r.getrandbits(8) for _ in range(n))


def pb_random(r, depth=2):
    out = b''
    for _ in range(r.randint(0, 4)):
        f = r.randint(1, 8)
        if r.random() < 0.5:
            out += L.pb_int(f, r.choice([0, 1, 2, 3, 0x7F, 0xFFFF, -1 & 0xFFFFFFFF, r.getrandbits(32)]), always=True)
        elif depth and r.random() < 0.4:
            out += L.pb_bytes(f, pb_random(r, depth - 1))
        else:
            out += L.pb_bytes(f, rnd(r, r.randint(0, 40)))
    if r.random() < 0.1:
        out += rnd(r, r.randint(1, 8))   # trailing garbage
    return out


def mtu(r):
    return r.choice([0, 1, 2, 3, 4, 5, 17, 20, 23, 100, 101, 182, 244, 512, r.randint(0, 600)])


def apdu(r):
    k = r.random()
    if k < 0.3:
        return bytes.fromhex('80E2910006BF3E035C015A')
    if k < 0.5:
        return bytes([0x00, 0xA4, 0x04, 0x00, 16]) + bytes.fromhex(L.ISDR_AID)
    return rnd(r, r.randint(0, 300))


STATS = collections.Counter()


def fuzz_9esim(shell, state, r, n, last):
    c = N.NbleCard(shell, state)
    for i in range(n):
        k = r.random()
        if k < 0.04:
            last.append('CONNECT')
            c._cmd('CONNECT %d' % mtu(r))
        elif k < 0.06:
            last.append('DISCONNECT')
            c._cmd('DISCONNECT')
        elif k < 0.12:
            last.append('handshake')
            password = None if r.random() < 0.7 else rnd(r, 3).hex()
            if password is None:
                c._cmd('WAIT %d' % LOCKOUT_MAX)   # the owner, after any lockout of wrong passwords
            try:
                c.connect(password)
                STATS['9eSIM handshake ok'] += 1
            except (N.AuthError, AssertionError, IndexError):
                STATS['9eSIM handshake refused'] += 1
        elif k < 0.45:
            w = rnd(r, r.randint(0, 260))
            last.append('W ' + w.hex())
            c._cmd('W ' + w.hex())
        else:
            frames = N.encode_frames(r.getrandbits(8), apdu(r), max_write=r.choice([20, 60, 101, 182, 244]))
            if frames and r.random() < 0.7:
                j = r.randrange(len(frames))
                f = bytearray(frames[j])
                m = r.random()
                if m < 0.3 and f:
                    f[0] = r.getrandbits(8)   # sequence / flags
                elif m < 0.5 and len(f) > 1:
                    f[-1] ^= 1 << r.randint(0, 7)   # checksum
                elif m < 0.7:
                    f = f[:r.randint(0, len(f))]
                else:
                    f += rnd(r, r.randint(1, 40))
                frames[j] = bytes(f)
                if r.random() < 0.2:
                    frames = frames[::-1]
            notes = []
            for f in frames:
                last.append('W ' + f.hex())
                notes += c._notifications(c._cmd('W ' + f.hex()))
            STATS['9eSIM command answered' if notes else '9eSIM command silent'] += 1
    c.close()


def fuzz_linklan(shell, state, r, n, last):
    t = L.ShellTransport(shell, state, PASSWORD, mtu=r.choice([23, 185, 247]))
    c = L.LinklanCard(t)
    for i in range(n):
        k = r.random()
        try:
            if k < 0.04:
                last.append('reconnect')
                t.mtu = max(4, mtu(r))
                t.reconnect()
                c.authenticated = False
            elif k < 0.12:
                last.append('handshake')
                password = PASSWORD if r.random() < 0.8 else '654321'
                if password == PASSWORD:
                    t.wait(LOCKOUT_MAX)   # the owner, after any lockout of wrong passwords
                c.connect(password)
                STATS['BLE-eSIM handshake ok'] += 1
            elif k < 0.35:
                w = rnd(r, r.randint(0, 260)) if r.random() < 0.5 else \
                    (lambda m: len(m).to_bytes(2, 'big') + m)(L.frame(r.randint(0, 6), pb_random(r)))
                last.append('W ' + w.hex())
                t.write_raw(w)
            elif c.authenticated:
                cmd = r.choice([L.CMD_SCARD, L.CMD_SCARD, L.CMD_DEVICE, L.CMD_SECURITY, r.randint(0, 9)])
                if cmd == L.CMD_SCARD and r.random() < 0.6:
                    sc = r.choice([L.SC_OPEN, L.SC_TRANSMIT, L.SC_CLOSE, r.randint(0, 9)])
                    if sc == L.SC_TRANSMIT:
                        a = apdu(r)
                        last.append('transmit ' + a.hex())
                        if len(a) >= 4:
                            c.transmit(a + (b'\x00' if len(a) == 4 else b''))
                            STATS['BLE-eSIM transmit ok'] += 1
                        continue
                    payload = L.pb_int(1, sc, always=True) + pb_random(r)
                else:
                    payload = pb_random(r)
                last.append('request %d %s' % (cmd, payload.hex()))
                c.request(cmd, payload)
                STATS['BLE-eSIM request ok'] += 1
        except (L.ProtocolError, L.AuthError, AssertionError, KeyError, IndexError, TypeError, ValueError,
                AttributeError) as ex:
            if 'exited' in str(ex):
                raise
            if type(ex).__name__ == 'InvalidTag':
                c.authenticated = False
            continue
        except Exception as ex:   # cryptography's InvalidTag and the like: a refused session
            if 'exited' in str(ex):
                raise
            c.authenticated = False
    t.close()


def apdu_msg(r, kind):
    """a request of one of the three APDU protocols, often mutated"""
    a = apdu(r)
    if kind == 'beesim':
        if r.random() < 0.15:
            a = bytes([0xA0, r.choice([0x3E, 0x3F]), 0, 0, 0])
        part = r.choice([18, 30, 100, 240])
        total = max(1, -(-len(a) // part))
        frames = [bytes([total, i + 1]) + a[i * part:(i + 1) * part] for i in range(total)]
        if r.random() < 0.3:
            j = r.randrange(len(frames))
            f = bytearray(frames[j])
            f[r.randrange(2)] = r.getrandbits(8)
            frames[j] = bytes(f)
        return frames
    if r.random() < 0.5:   # ESTKme: cmd | LE16 | data
        cmd = r.choice([0x02, 0x03, 0x04, 0x04, r.randint(1, 15)])
        n = len(a) if r.random() < 0.8 else r.randint(0, 0xFFFF)
        m = bytes([cmd]) + struct.pack('<H', n) + a
    else:                  # ESTKme RED: CCID
        t = r.choice([0x62, 0x63, 0x65, 0x6F, 0x6F, 0x6F, r.randint(0x61, 0x73)])
        n = len(a) if r.random() < 0.8 else r.getrandbits(32)
        m = bytes([t]) + struct.pack('<I', n) + rnd(r, 5) + a
    if r.random() < 0.2:
        m = m[:r.randint(0, len(m))]
    step = r.choice([20, 60, 182, 244])
    return [m[i:i + step] for i in range(0, len(m), step)] or [b'']


def fuzz_apdu_protos(shell, state, r, n, last):
    link = A.ShellLink(shell, state)
    link.console('ble protocol estk,estkred,beesim')
    kind = None
    for i in range(n):
        k = r.random()
        if k < 0.05 or kind is None:
            kind = r.choice(['estk', 'estkred', 'beesim'])
            last.append('CONNECT ' + kind)
            link.connect(kind, mtu(r) or 23)
        elif k < 0.07:
            line = r.choice(['ble protocol beesim,estkred,estk', 'ble name estkred ESTKme RED x',
                             'ble name beesim -', 'ble protocol estk,beesim,estkred,linklan'])
            last.append('CONSOLE ' + line)
            link.console(line)
        elif k < 0.25:
            w = rnd(r, r.randint(0, 260))
            last.append('W ' + w.hex())
            link.write(w)
        else:
            for f in apdu_msg(r, kind):
                last.append('W ' + f.hex())
                link.write(f)
            STATS['%s answered' % kind if link.rx else '%s silent' % kind] += 1
        link.rx.clear()
    link.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('shell')
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--count', type=int, default=3000)
    args = ap.parse_args()
    r = random.Random(args.seed)
    last = collections.deque(maxlen=40)
    for name, fn in (('9eSIM', fuzz_9esim), ('BLE-eSIM', fuzz_linklan), ('ESTKme/RED/BeeSIM', fuzz_apdu_protos)):
        state = tempfile.mkdtemp(prefix='euicc_bfuzz_')
        try:
            fn(args.shell, state, r, args.count, last)
        except Exception as ex:
            print('BLE FUZZ FAILED (%s, seed %d): %r' % (name, args.seed, ex))
            for x in last:
                print('  ' + x[:200])
            return 1
        print('ok: %s: %d actions' % (name, args.count))
    print('outcomes:', dict(STATS))
    print('BLE FUZZ PASSED (seed %d)' % args.seed)
    return 0


if __name__ == '__main__':
    sys.exit(main())
