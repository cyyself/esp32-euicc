#!/usr/bin/env python3
"""Check the enabled profile before putting the card in a phone: reads the
ICCID, EF.IMSI and the ISIM identity, and runs a USIM (and ISIM) AUTHENTICATE
with your Ki/OPc, comparing RES/CK/IK with MILENAGE computed here.

  check_usim.py -p /dev/ttyUSB0 --ki <32 hex> --opc <32 hex> [--imsi <expected>]
  check_usim.py --shell host/euicc_shell.py --state DIR --ki ... --opc ...
  check_usim.py ... --suci-key curve25519-1.key --suci-key secp256r1-2.key
  check_usim.py ... --pin 1234        (PIN1 enabled: READ / AUTHENTICATE need it)

With services 124 and 125 the USIM calculates the SUCI (GET IDENTITY); the
SUCI is shown, and with the home network private keys (PEM, as in Open5GS
udm.yaml "hnet") it is decrypted and compared with the IMSI.

Over the serial console the card answers as a terminal would see it, which
only works while no phone or reader drives the SIM contacts.  The test uses
SQN index 31, so it does not consume the sequence numbers of a network that
starts at index 0.  Needs `cryptography` (and `pyserial` for -p).
"""
import argparse
import os
import subprocess
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

USIM_AID_PREFIX = bytes.fromhex('A0000000871002')
ISIM_AID_PREFIX = bytes.fromhex('A0000000871004')


def milenage(k, opc, rand, sqn, amf):
    def E(x):
        e = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
        return e.update(x) + e.finalize()

    def xor(a, b):
        return bytes(x ^ y for x, y in zip(a, b))

    def rot(x, r):
        return x[r // 8:] + x[:r // 8]
    temp = E(xor(rand, opc))
    out1 = xor(E(xor(temp, rot(xor(sqn + amf + sqn + amf, opc), 64))), opc)

    def c(n):
        return bytes(15) + bytes([n])
    out2 = xor(E(xor(rot(xor(temp, opc), 0), c(1))), opc)
    out3 = xor(E(xor(rot(xor(temp, opc), 32), c(2))), opc)
    out4 = xor(E(xor(rot(xor(temp, opc), 64), c(4))), opc)
    out5 = xor(E(xor(rot(xor(temp, opc), 96), c(8))), opc)
    return {'mac_a': out1[:8], 'mac_s': out1[8:], 'res': out2[8:], 'ak': out2[:6], 'ck': out3, 'ik': out4,
            'ak_s': out5[:6]}


class ShellLink:
    def __init__(self, shell, state):
        env = dict(os.environ, EUICC_STATE_DIR=state)
        self.p = subprocess.Popen([shell], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)

    def _cmd(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        return self.p.stdout.readline().strip()

    def reset(self):
        return bytes.fromhex(self._cmd('RESET'))

    def raw(self, apdu):
        return bytes.fromhex(self._cmd(apdu.hex()))

    def close(self):
        self._cmd('QUIT')


class SerialLink:
    """the board's console: 'cardreset' / 'apdu <hex>' answer 'R:<hex>'"""

    def __init__(self, port):
        import serial
        self.s = serial.Serial()
        self.s.port, self.s.baudrate, self.s.timeout = port, 115200, 10
        self.s.dtr = self.s.rts = True   # no reset on open
        self.s.open()
        self.s.rts = False
        self.s.dtr = False
        self.s.reset_input_buffer()

    def _cmd(self, line):
        self.s.write(line.encode() + b'\r')
        while True:
            l = self.s.readline()
            if not l:
                raise SystemExit('no answer from the console')
            l = l.decode('utf-8', 'replace').strip()
            if l.startswith('R:'):
                if l == 'R:BUSY' or l == 'R:':
                    raise SystemExit('the card is busy: disconnect the phone / reader from the SIM contacts')
                return bytes.fromhex(l[2:])

    def reset(self):
        return self._cmd('cardreset')

    def raw(self, apdu):
        return self._cmd('apdu ' + apdu.hex())

    def close(self):
        self.s.close()


def transmit(link, apdu):
    """like a T=0 reader + host: follow 61xx and 6Cxx (6Cxx corrects the Le of the
    command it answers: the GET RESPONSE after a 61xx, not the original)"""
    r = link.raw(apdu)
    data = b''
    cur = apdu
    for _ in range(64):
        if len(r) < 2:
            raise IOError('no status word from the card')
        sw1, sw2 = r[-2], r[-1]
        data += r[:-2]
        if sw1 == 0x61:
            cla = apdu[0]
            cur = bytes([cla & 0x4F if cla & 0x40 else cla & 0x03, 0xC0, 0, 0, sw2])
        elif sw1 == 0x6C:
            cur = cur[:4] + bytes([sw2]) if len(cur) <= 5 else cur[:5 + cur[4]] + bytes([sw2])
        else:
            return data, sw1 << 8 | sw2
        r = link.raw(cur)
    raise IOError('61xx / 6Cxx without end')


def tlv_find(data, tag):
    i = 0
    while i + 2 <= len(data):
        t, n = data[i], data[i + 1]
        if t == tag:
            return data[i + 2:i + 2 + n]
        i += 2 + n
    return None


def select_aid(link, prefix):
    d, sw = transmit(link, bytes.fromhex('00A40004022F00'))
    for rec in range(1, 9):
        d, sw = transmit(link, bytes([0x00, 0xB2, rec, 0x04, 0x00]))
        if sw != 0x9000:
            break
        if d and d[0] == 0x61:
            aid = tlv_find(d[2:2 + d[1]], 0x4F)
            if aid and aid.startswith(prefix):
                d, sw = transmit(link, bytes([0x00, 0xA4, 0x04, 0x04, len(aid)]) + aid)
                return aid if sw == 0x9000 else None
    return None


def read_ef(link, fid, n=0):
    d, sw = transmit(link, bytes([0x00, 0xA4, 0x00, 0x04, 0x02]) + fid.to_bytes(2, 'big'))
    if sw != 0x9000:
        return None
    d, sw = transmit(link, bytes([0x00, 0xB0, 0x00, 0x00, n]))
    return d if sw == 0x9000 else None


def dec_imsi(b):
    digits = ''.join('%x%x' % (x & 0xF, x >> 4) for x in b[1:1 + b[0]])
    return digits[1:].rstrip('f')


def suci_decrypt(scheme, sk, so):
    """TS 33.501 C.3 ECIES profile A / B -> scheme input (MSIN BCD); None if the MAC is wrong"""
    from cryptography.hazmat.primitives import hashes, hmac
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
    el = 32 if scheme == 1 else 33
    eph, ct, tag = so[:el], so[el:-8], so[-8:]
    if scheme == 1:
        z = sk.exchange(X25519PublicKey.from_public_bytes(eph))
    else:
        z = sk.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), eph))
    kd = X963KDF(hashes.SHA256(), 64, eph).derive(z)
    h = hmac.HMAC(kd[32:], hashes.SHA256())
    h.update(ct)
    if h.finalize()[:8] != tag:
        return None
    d = Cipher(algorithms.AES(kd[:16]), modes.CTR(kd[16:32])).decryptor()
    return d.update(ct) + d.finalize()


def check_suci(link, imsi, key_files):
    """GET IDENTITY (SUCI context); returns False on a mismatch"""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, x25519
    d, sw = transmit(link, bytes.fromhex('8078000100'))
    if sw != 0x9000 or len(d) < 10 or d[0] != 0xA1:
        print('     SUCI      not calculated by the USIM (%04X)' % sw)
        return not key_files
    s = d[2:2 + d[1]]
    bcd = lambda b: ''.join('%x%x' % (x & 0xF, x >> 4) for x in b)
    plmn = bcd(s[1:4])
    mcc, mnc = plmn[:3], (plmn[4:6] + plmn[3]).rstrip('f')
    ri = bcd(s[4:6]).rstrip('f') or '0'
    scheme, kid, out = s[6], s[7], s[8:]
    text = 'suci-0-%s-%s-%s-%d-%d-%s' % (mcc, mnc, ri, scheme, kid, out.hex() if scheme else bcd(out).rstrip('f'))
    if scheme == 0:
        good = imsi == mcc + mnc + bcd(out).rstrip('f') and not key_files
        print('%s SUCI      %s (null scheme%s)' % ('ok  ' if good else 'FAIL', text,
                                                   ', but keys were given' if key_files else ''))
        return good
    keys = []
    for f in key_files:
        sk = serialization.load_pem_private_key(open(f, 'rb').read(), None)
        if (scheme == 1) == isinstance(sk, x25519.X25519PrivateKey) and (scheme == 1 or isinstance(sk, ec.EllipticCurvePrivateKey)):
            keys.append(sk)
    print('     SUCI      %s' % text)
    for sk in keys:
        msin = suci_decrypt(scheme, sk, out)
        if msin is not None:
            got = mcc + mnc + bcd(msin).rstrip('f')
            good = got == imsi
            print('%s SUCI      profile %s, key %d: decrypts to %s' % ('ok  ' if good else 'FAIL', 'AB'[scheme - 1], kid, got))
            return good
    print('%s SUCI      profile %s, key %d: %s' % ('FAIL' if key_files else '    ', 'AB'[scheme - 1], kid,
                                                 'no given key decrypts it' if key_files else 'give --suci-key to check'))
    return not key_files


def auth(link, k, opc, sqn_int, label, retry=True):
    rand, amf = os.urandom(16), b'\x80\x00'
    sqn = sqn_int.to_bytes(6, 'big')
    m = milenage(k, opc, rand, sqn, amf)
    autn = bytes(a ^ b for a, b in zip(sqn, m['ak'])) + amf + m['mac_a']
    d, sw = transmit(link, bytes.fromhex('0088008122') + b'\x10' + rand + b'\x10' + autn)
    if sw != 0x9000 or not d:
        print('FAIL %s AUTHENTICATE: SW %04X (wrong Ki/OPc, or not MILENAGE)' % (label, sw))
        return False
    if d[0] == 0xDC:
        # synchronisation failure: AUTS = SQN_MS ^ AK* || MAC-S, MAC-S over (SQN_MS, RAND, AMF 0000)
        if len(d) < 16 or d[1] != 14:
            print('FAIL %s AUTHENTICATE: malformed AUTS %s' % (label, d.hex()))
            return False
        sqn_ms = bytes(a ^ b for a, b in zip(d[2:8], m['ak_s']))
        if milenage(k, opc, rand, sqn_ms, b'\x00\x00')['mac_s'] != d[8:16]:
            print('FAIL %s AUTHENTICATE: AUTS MAC-S does not verify (wrong Ki/OPc)' % label)
            return False
        if not retry:
            print('FAIL %s AUTHENTICATE: still out of sync' % label)
            return False
        # a fresh SQN in the same IND slot, above the card's
        nxt = ((int.from_bytes(sqn_ms, 'big') >> 5) + 1) << 5 | (sqn_int & 0x1F)
        return auth(link, k, opc, nxt, label, retry=False)
    res = d[2:2 + d[1]]
    o = 2 + d[1]
    ck = d[o + 1:o + 1 + d[o]]
    o += 1 + d[o]
    ik = d[o + 1:o + 1 + d[o]]
    ok = d[0] == 0xDB and res == m['res'] and ck == m['ck'] and ik == m['ik']
    print('%s %s AUTHENTICATE: RES %s, CK/IK %s' % ('ok  ' if ok else 'FAIL', label, res.hex(),
                                                   'match' if ok else 'differ'))
    return ok


def verify_pin(link, pin, label):
    """VERIFY PIN1 (key reference 01), the value padded with FF to 8 bytes"""
    v = pin.encode()
    if not 4 <= len(v) <= 8:
        raise SystemExit('--pin: 4 to 8 digits')
    d, sw = transmit(link, bytes.fromhex('0020000108') + v + b'\xff' * (8 - len(v)))
    if sw != 0x9000:
        print('FAIL %s VERIFY PIN1: SW %04X%s' % (label, sw, ' (wrong PIN: %d tries left)' % (sw & 0xF)
                                                    if sw >> 4 == 0x63C else ''))
        return False
    print('ok   %s PIN1 verified' % label)
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('-p', '--port', help='serial console of the board')
    ap.add_argument('--shell', help='host/euicc_shell.py (host simulator)')
    ap.add_argument('--state', default='euicc_state')
    ap.add_argument('--ki', required=True)
    ap.add_argument('--opc', required=True)
    ap.add_argument('--imsi', help='expected IMSI')
    ap.add_argument('--suci-key', action='append', default=[], metavar='PEM',
                    help='home network private key (X25519 for profile A, P-256 for B) to check the SUCI')
    ap.add_argument('--pin', help='PIN1, if it is enabled (one attempt is used if it is wrong)')
    a = ap.parse_args()
    k, opc = bytes.fromhex(a.ki), bytes.fromhex(a.opc)
    link = SerialLink(a.port) if a.port else ShellLink(a.shell, a.state)
    ok = True
    try:
        link.reset()
        iccid = read_ef(link, 0x2FE2, 10)
        print('%s ICCID     %s' % ('ok  ' if iccid else 'FAIL',
                                  ''.join('%x%x' % (x & 0xF, x >> 4) for x in iccid).rstrip('f') if iccid else '?'))
        ok &= bool(iccid)
        if not select_aid(link, USIM_AID_PREFIX):
            print('FAIL no USIM: is the profile enabled?')
            return 1
        if a.pin and not verify_pin(link, a.pin, 'USIM'):
            return 1
        b = read_ef(link, 0x6F07, 9)
        imsi = dec_imsi(b) if b else '?'
        # an unreadable EF.IMSI is a failure, with or without an expected IMSI
        good = imsi != '?' and (a.imsi is None or imsi == a.imsi)
        print('%s IMSI      %s' % ('ok  ' if good else 'FAIL', imsi))
        if imsi == '?' and not a.pin:
            print('     (PIN1 enabled? give it with --pin)')
        ok &= good
        ok &= auth(link, k, opc, (1 << 5) | 31, 'USIM')
        ok &= check_suci(link, imsi, a.suci_key)
        link.reset()
        if select_aid(link, ISIM_AID_PREFIX):
            if a.pin and not verify_pin(link, a.pin, 'ISIM'):
                return 1
            impi = read_ef(link, 0x6F02)
            print('     IMPI      %s' % (impi[2:2 + impi[1]].decode() if impi else '?'))
            ok &= auth(link, k, opc, (2 << 5) | 31, 'ISIM')
    finally:
        link.close()
    print('PROFILE OK' if ok else 'PROFILE CHECK FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
