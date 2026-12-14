#!/usr/bin/env python3
"""Structure-aware APDU fuzzer for the eUICC core:

  python3 host/tests/fuzz_apdu.py host/euicc_shell.py host/testdata [--seed N] [--count N]

A TS.48 profile with the EventToolkit applet (without the Java Card runtime,
freeEUICC's rjcvm/ submodule: without it) is downloaded and enabled first;
then random commands (file system, PINs, AUTHENTICATE, BER-TLV, toolkit,
ENVELOPEs, ES10 over STORE DATA, OTA SMS-PP, channels, card resets) go to the
card.  A crash of the card process stops the run;
the seed and the last commands are printed to reproduce it.
"""
import argparse
import collections
import os
import random
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rsp_e2e as e2e  # noqa: E402

FIDS = [0x3F00, 0x2FE2, 0x2F00, 0x2F05, 0x2F06, 0x7F10, 0x7FFF, 0x6F07, 0x6F38, 0x6F7E, 0x6F06, 0x6FAD, 0x6F3A,
        0x6F3C, 0x6F40, 0x5FC0, 0x5FD0, 0x4F01, 0x4F0A, 0x6FD6, 0x6FDA, 0x6F42, 0x6F46, 0x7F20, 0x5F3E, 0x4F02,
        0x6F05, 0x6F09, 0x6F02, 0x6F03, 0x6F04, 0x6FB7, 0x6FE3, 0x6FE4]
INS = [0xA4, 0xB0, 0xB2, 0xD6, 0xDC, 0xA2, 0x32, 0x20, 0x24, 0x26, 0x28, 0x2C, 0x88, 0x89, 0x78, 0xCB, 0xDB,
       0xF2, 0x70, 0x10, 0x12, 0x14, 0xC2, 0xC0, 0xAA, 0xE2, 0xCA, 0x44, 0x04, 0xE6, 0xE8, 0xE4, 0x84, 0x76,
       0x73, 0x75, 0x7E, 0x01, 0x02, 0x40, 0x41, 0x42, 0x43]
CLAS = [0x00, 0x80, 0x01, 0x81, 0x02, 0x82, 0x03, 0x83, 0x40, 0xC0, 0x41, 0xC1, 0x4F, 0xA0, 0x84, 0xFF, 0x0C, 0x20]
ENV_TAGS = [0xD1, 0xD2, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDB, 0xE1, 0xE4]
STK_TAGS = [0x01, 0x02, 0x03, 0x05, 0x06, 0x0B, 0x0D, 0x0F, 0x10, 0x13, 0x19, 0x24, 0x25, 0x2F, 0x35, 0x36, 0x37,
            0x38, 0x39, 0x3C, 0x3E, 0x47, 0x82, 0x83, 0x85, 0x86, 0x8B, 0x92, 0x99, 0xA4, 0xAF, 0xB8, 0xBB]
ES10_TAGS = [0xBF20, 0xBF22, 0xBF2D, 0xBF2E, 0xBF28, 0xBF29, 0xBF2B, 0xBF2F, 0xBF30, 0xBF31, 0xBF32, 0xBF33,
             0xBF34, 0xBF35, 0xBF36, 0xBF37, 0xBF38, 0xBF3C, 0xBF3E, 0xBF41, 0xBF43, 0xBF55, 0xBF56, 0xBF57]


def ber_len(n):
    return bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])


def tlv(tag, val):
    t = tag.to_bytes(2, 'big') if tag > 0xFF else bytes([tag])
    return t + ber_len(len(val)) + val


class Gen:
    def __init__(self, r, aids):
        self.r = r
        self.aids = aids
        self.ota = e2e.Ota(True)

    def blob(self, maxlen=64):
        return self._blob(maxlen)[:255]

    def _blob(self, maxlen):
        r = self.r
        k = r.random()
        n = r.randint(0, maxlen)
        if k < 0.3:
            return bytes(r.getrandbits(8) for _ in range(n))
        if k < 0.5:
            return bytes([r.choice([0x00, 0xFF, 0x80, 0x7F, 0x81, 0x01])]) * n
        if k < 0.8:
            return self.tlvs(2)
        return r.choice([b'', b'\x00', b'\xff', b'\x81', b'\x82\xff\xff', b'\x30\x80', b'\x5c\x00', b'\x4f\x00'])

    def tlvs(self, depth):
        r = self.r
        out = b''
        for _ in range(r.randint(1, 4)):
            tag = r.choice(STK_TAGS + [0x80, 0x81, 0x82, 0xA0, 0xA1, 0x30, 0x04, 0x02, 0x4F, 0x5A, 0xC9, 0xEA, 0x84])
            if depth and r.random() < 0.3:
                v = self.tlvs(depth - 1)
            else:
                v = bytes(r.getrandbits(8) for _ in range(r.randint(0, 20)))
            t = tlv(tag, v)
            if r.random() < 0.05:   # a wrong length
                t = t[:1] + bytes([r.getrandbits(8)]) + t[2:]
            out += t
        return out

    def fid(self):
        return self.r.choice(FIDS) if self.r.random() < 0.9 else self.r.getrandbits(16)

    def apdu_plain(self):
        """a command for a script: no OTA packet inside"""
        ota, self.ota = self.ota, None
        try:
            c = self.apdu()
        finally:
            self.ota = ota
        if self.r.random() < 0.4:   # card content management
            r = self.r
            lv = lambda b: bytes([len(b)]) + b
            c = r.choice([
                bytes([0x80, 0xE6, 0x02, 0x00, 7]) + lv(bytes.fromhex('F000000004')) + b'',
                bytes([0x80, 0xE8, r.choice([0x00, 0x80]), r.randint(0, 3), 6]) + b'\xc4\x82\x00\x10' + b'\x01\x00',
                bytes([0x80, 0xE4, 0x00, r.choice([0x00, 0x80]), 7]) + tlv(0x4F, r.choice(self.aids)[:5]),
                bytes([0x80, 0xF2, r.choice([0x80, 0x40, 0x20, 0x10]), r.choice([0x02, 0x03, 0x00]), 2]) + b'\x4f\x00',
                bytes([0x80, 0xCA, 0xFF, 0x21, 0x00]),
                bytes([0x80, 0xE6, r.choice([0x0C, 0x04, 0x08]), 0x00]) + lv(self.blob(40)),
            ])
        return c[:260]

    def apdu(self):
        r = self.r
        k = r.random()
        if k < 0.15:   # SELECT
            p1 = r.choice([0x00, 0x00, 0x04, 0x08, 0x09, 0x03, 0x01, 0x02])
            p2 = r.choice([0x04, 0x0C, 0x00, 0x44, 0x40, 0x42, 0x14])
            if p1 == 0x04:
                aid = r.choice(self.aids)
                if r.random() < 0.3:
                    aid = aid[:r.randint(0, len(aid))]
                data = aid
            elif p1 in (0x08, 0x09):
                data = b''.join(self.fid().to_bytes(2, 'big') for _ in range(r.randint(0, 5)))
            else:
                data = self.fid().to_bytes(2, 'big')
            return bytes([r.choice(CLAS[:4]), 0xA4, p1, p2, len(data)]) + data + (b'\x00' if r.random() < .3 else b'')
        if k < 0.20 and self.ota:   # a correctly secured OTA packet with a random RFM / RAM script
            script = b''
            for _ in range(r.randint(1, 4)):
                c = self.apdu_plain()
                if c[1] in (0x70, 0xC2, 0x12, 0x14, 0x10):
                    continue
                if len(c) == 4:
                    c += b'\x00'
                script += c
            if r.random() < 0.2:
                script = tlv(0xAA, b''.join(tlv(0x22, self.apdu_plain()) for _ in range(r.randint(1, 3))))
            tar = r.choice([b'\x00\x00\x00', b'\xb0\x01\x40', b'\xb0\x01\x20', b'\xb0\x00\x01'])
            pkt = self.ota.command(tar, script[:140], spi1=r.choice([0x16, 0x16, 0x12, 0x06, 0x02]),
                                   spi2=r.choice([0x19, 0x39, 0x01, 0x00, 0x21]))
            return e2e.Ota.envelope(pkt)
        if k < 0.25:   # ENVELOPE
            tag = r.choice(ENV_TAGS)
            if tag == 0xD1 and r.random() < 0.5:
                env = self.sms()
            elif tag == 0xD2 and r.random() < 0.7:   # a cell broadcast page, random page parameter
                pg = bytes([r.getrandbits(8), r.choice([0x12, 0x34]), 0x10, r.getrandbits(8), 0x0F,
                            r.choice([0x11, 0x12, 0x22, 0x21, 0x13, 0x00, 0xFF, r.getrandbits(8)])]) + \
                    bytes(r.getrandbits(8) for _ in range(82))
                env = tlv(0xD2, bytes.fromhex('82028381') + tlv(0x8C, pg[:r.choice([88, 88, 88, 87, 40])]))
            else:
                env = tlv(tag, self.tlvs(2))
            return bytes([0x80, 0xC2, 0x00, 0x00, len(env) & 0xFF]) + env[:255]
        if k < 0.32:   # TERMINAL RESPONSE / FETCH / TERMINAL PROFILE
            c = r.random()
            if c < 0.4:
                d = tlv(0x81, bytes([r.randint(0, 3), r.choice([0x01, 0x05, 0x03, 0x21, 0x24, 0x25, 0x23, 0x13, 0x40,
                                                                    0x41, 0x27, 0x26]), r.getrandbits(8)])) + \
                    bytes.fromhex('82028281') + tlv(0x83, bytes([r.choice([0, 0, 0x10, 0x11, 0x12, 0x20, 0x30, 0x32,
                                                                            0x3A])])) + self.tlvs(1)
                return bytes([0x80, 0x14, 0x00, 0x00, len(d) & 0xFF]) + d[:255]
            if c < 0.7:
                return bytes([0x80, 0x12, 0x00, 0x00, r.getrandbits(8)])
            tp = bytes(r.getrandbits(8) for _ in range(r.randint(0, 40)))
            return bytes([0x80, 0x10, 0x00, 0x00, len(tp)]) + tp
        if k < 0.40:   # ES10 over STORE DATA
            req = tlv(r.choice(ES10_TAGS), self.blob(80))
            p1 = r.choice([0x91, 0x91, 0x11, 0x01, 0x81])
            return bytes([r.choice([0x80, 0x81, 0x82, 0x83]), 0xE2, p1, r.randint(0, 2), len(req) & 0xFF]) + req[:255]
        if k < 0.47:   # AUTHENTICATE / GET IDENTITY
            p2 = r.choice([0x80, 0x81, 0x84, 0x85, 0x82, 0x00, 0x01])
            d = r.choice([b'\x10' + bytes(16), b'\x10' + bytes(16) + b'\x10' + bytes(16),
                          b'\xdd\x10' + bytes(16) + b'\x10' + bytes(16), b'\xde\x05hello\x03abc', self.blob(60)])
            if r.random() < 0.3:
                return bytes([0x80, 0x78, 0x00, r.choice([0x01, 0x02, 0x00]), r.choice([0x00, 0x01])])
            return bytes([0x00, 0x88, 0x00, p2, len(d)]) + d
        if k < 0.55:   # BER-TLV / records / binary
            ins = r.choice([0xCB, 0xDB, 0xB0, 0xB2, 0xD6, 0xDC, 0xA2, 0x32])
            d = self.blob(40)
            cla = 0x80 if ins in (0xCB, 0xDB, 0x32) else 0x00
            if r.random() < 0.5 and ins in (0xB0, 0xB2):
                return bytes([cla, ins, r.getrandbits(8), r.getrandbits(8), r.getrandbits(8)])
            return bytes([cla, ins, r.choice([0x00, 0x01, 0x02, 0x80, r.getrandbits(8)]),
                          r.choice([0x00, 0x04, 0x02, 0x03, 0x80, r.getrandbits(8)]), len(d)]) + d
        if k < 0.60:   # MANAGE CHANNEL
            return bytes([r.choice([0x00, 0x01, 0x02, 0x03, 0x40]), 0x70, r.choice([0x00, 0x80, 0x01]),
                          r.randint(0, 20), r.choice([0x00, 0x01])])
        if k < 0.66:   # PINs
            ins = r.choice([0x20, 0x24, 0x26, 0x28, 0x2C])
            d = r.choice([b'', b'1234\xff\xff\xff\xff', b'1234\xff\xff\xff\xff' * 2, self.blob(16)])
            return bytes([0x00, ins, r.choice([0x00, 0x01]), r.choice([0x01, 0x81, 0x0A, 0x11, 0x02]), len(d)]) + d
        # anything
        d = self.blob(100) if r.random() < 0.6 else b''
        apdu = bytes([r.choice(CLAS), r.choice(INS), r.getrandbits(8), r.getrandbits(8)])
        if d or r.random() < 0.5:
            apdu += bytes([len(d) if r.random() < 0.9 else r.getrandbits(8)]) + d
        return apdu

    def sms(self):
        """an SMS-PP download: formatted (CPI), unformatted, or a concatenated segment"""
        r = self.r
        udh = b''
        if r.random() < 0.6:
            udh += b'\x70\x00'
        if r.random() < 0.3:
            udh += bytes([0x00, 0x03, r.getrandbits(8), r.randint(0, 9), r.randint(0, 9)])
        pkt = bytes(r.getrandbits(8) for _ in range(r.randint(0, 100)))
        if r.random() < 0.5:
            pkt = (len(pkt) + 13).to_bytes(2, 'big') + bytes([r.randint(0, 20), r.getrandbits(8), r.getrandbits(8),
                                                             0x12, 0x12]) + r.choice([b'\x00\x00\x00', b'\xb0\x00\x10',
                                                                                     b'\xb0\x01\x40']) + pkt
        ud = (bytes([len(udh)]) + udh if udh else b'') + pkt
        fo = 0x44 if udh else 0x04
        dcs = r.choice([0xF6, 0x16, 0x00, 0x04, 0xC0, 0xF2])
        tpdu = bytes([fo, 0x04, 0x81, 0x21, 0x43, 0x7F, dcs]) + bytes(7) + bytes([len(ud) & 0xFF]) + ud
        return tlv(0xD1, bytes.fromhex('82028381') + tlv(0x8B, tpdu[:200]))


def mutate(r, upp):
    """a damaged profile package: the header PE (ICCID) intact, the rest mutated"""
    _, _, hdr_raw, o = e2e.parse(upp, 0)
    body = bytearray(upp[o:])
    for _ in range(r.randint(1, 4)):
        k = r.random()
        if not body:
            break
        i = r.randrange(len(body))
        if k < 0.4:
            body[i] = r.getrandbits(8)
        elif k < 0.6:
            body[i] = r.choice([0x00, 0x7F, 0x80, 0x81, 0x82, 0xFF])
        elif k < 0.75:
            del body[i:i + r.randint(1, 8)]
        elif k < 0.9:
            body[i:i] = bytes(r.getrandbits(8) for _ in range(r.randint(1, 8)))
        else:
            del body[i:]
    return upp[:o] + bytes(body)


def saip_fuzz(card, dp, r, bases, n, g):
    """n damaged packages through the SM-DP+; an installed one is enabled and used"""
    installed = 0
    stats = collections.Counter()
    for i in range(n):
        base = e2e.make_aka_variant(r.choice(bases), tlv(0x80, b'\x01') + tlv(0x81, b'\x00') + tlv(0x82, bytes(16)) +
                                    tlv(0x83, bytes(16)), 0x40 + i % 150)   # its own ICCID
        upp = mutate(r, base)
        try:
            (rt, rv), _ = e2e.download(card, dp, upp)
        except (AssertionError, RuntimeError, ValueError, IndexError, TypeError) as ex:
            if 'euicc_shell died' in str(ex):
                raise
            stats['harness: %s' % type(ex).__name__] += 1
            card.reset()
            continue
        if rt != 0xA0:
            res = e2e.find(rv, 0x81)[0] if isinstance(rv, (bytes, bytearray)) else None
            stats['refused %s' % (res.hex() if res else '?')] += 1
            e2e.handle_notifications(card, dp)
            continue
        installed += 1
        card.open_isdr()
        if e2e.es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, dp.iccid)) + tlv(0x81, b'\x00'))) == b'\x00':
            card.reset()
            for _ in range(200):
                card.cmd(g.apdu().hex())
            card.reset()
            card.open_isdr()
            e2e.es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, dp.iccid)) + tlv(0x81, b'\x00')))
        e2e.es10_result(card, tlv(0xBF33, tlv(0x5A, dp.iccid)))
        e2e.handle_notifications(card, dp)
    print('SAIP results:', dict(stats))
    return installed


def jcvm_fuzz(card, dp, r, n, g, upp, testdata):
    """damaged load files (byte changes, same length: the components stay in place)
    installed in a profile, then run: select, process() commands, toolkit events"""
    apps = [('EventToolkit.ijc', e2e.EV_PKG, e2e.EV_AID, bytes.fromhex('02011000' '01' '00' '00' '00')),
            ('FileTest.ijc', e2e.FV_PKG, e2e.FV_AID, None),
            ('UsatTest.ijc', bytes.fromhex('F000000005'), bytes.fromhex('F00000000501'),
             bytes.fromhex('01001000' '00' '00' '00' '00'))]
    stats = collections.Counter()
    for i in range(n):
        name, pkg, aid, tk = r.choice(apps)
        lf = bytearray(e2e.jc_applet(name))
        for _ in range(r.randint(1, 3)):
            j = r.randrange(len(lf))
            lf[j] = r.getrandbits(8) if r.random() < 0.7 else lf[j] ^ (1 << r.randint(0, 7))
        base = e2e.make_aka_variant(upp, tlv(0x80, b'\x01') + tlv(0x81, b'\x00') + tlv(0x82, bytes(16)) +
                                    tlv(0x83, bytes(16)), 0x40 + i % 150)
        try:
            (rt, rv), _ = e2e.download(card, dp, e2e.with_applet(base, bytes(lf), pkg, aid, aid, mandated=True,
                                                                 toolkit=tk))
        except (AssertionError, RuntimeError, ValueError, IndexError, TypeError) as ex:
            if 'euicc_shell died' in str(ex):
                raise
            stats['harness'] += 1
            card.reset()
            continue
        if rt != 0xA0:
            stats['refused'] += 1
            e2e.handle_notifications(card, dp)
            continue
        stats['installed'] += 1
        card.open_isdr()
        e2e.es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, dp.iccid)) + tlv(0x81, b'\x00')))
        card.reset()
        card.transmit(bytes([0x80, 0x10, 0x00, 0x00, 10]) + bytes.fromhex('FFFFFFFF7F9F00DFFF00'))
        d, sw = card.transmit(bytes.fromhex('0070000001'))
        ch = d[0] if sw == 0x9000 and d else 1
        card.cmd(bytes([ch, 0xA4, 0x04, 0x00, len(aid)]).hex() + aid.hex())
        for _ in range(60):
            k = r.random()
            if k < 0.5:
                data = g.blob(40)
                c = bytes([0x80 | ch, r.choice([0x01, 0x02, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
                                                r.getrandbits(8)]), r.getrandbits(8), 0x00, len(data)]) + data
            else:
                c = g.apdu()
            card.cmd(c.hex())
        card.reset()
        card.open_isdr()
        e2e.es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, dp.iccid)) + tlv(0x81, b'\x00')))
        e2e.es10_result(card, tlv(0xBF33, tlv(0x5A, dp.iccid)))
        e2e.handle_notifications(card, dp)
    print('JCVM results:', dict(stats))
    return stats['installed']


def ccid_fuzz(r, n, g):
    """the USB CCID message parser, in process: random and well-formed PC_to_RDR messages"""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    import pyeuicc
    card = pyeuicc.Euicc(state_dir=tempfile.mkdtemp(prefix='euicc_cfuzz_'))
    types = [0x62, 0x63, 0x65, 0x6F, 0x61, 0x6C, 0x6D, 0x6B, 0x6E, 0x6A, 0x69, 0x71, 0x72, 0x73]
    for i in range(n):
        k = r.random()
        if k < 0.2:
            msg = bytes(r.getrandbits(8) for _ in range(r.randint(0, 40)))
        else:
            t = r.choice(types)
            data = g.apdu() if t == 0x6F and r.random() < 0.7 else g.blob(80)
            ln = len(data) if r.random() < 0.85 else r.choice([0, 1, 0xFFFF, 0x10000, 0xFFFFFFFF, r.getrandbits(32)])
            msg = bytes([t]) + ln.to_bytes(4, 'little') + bytes([r.choice([0, 0, 1]), r.getrandbits(8)]) + \
                bytes(r.getrandbits(8) for _ in range(3)) + data
            if r.random() < 0.1:
                msg = msg[:r.randint(0, len(msg))]
        card.ccid(msg)
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('shell')
    ap.add_argument('testdata')
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--count', type=int, default=20000)
    ap.add_argument('--curve', default='NIST')
    ap.add_argument('--saip', type=int, default=0, help='damaged profile packages to download first')
    ap.add_argument('--ccid', type=int, default=0, help='CCID messages (in process) first')
    ap.add_argument('--jcvm', type=int, default=0, help='damaged applet load files to install and run first')
    args = ap.parse_args()
    state = tempfile.mkdtemp(prefix='euicc_fuzz_')
    card = e2e.Card(args.shell, state)
    card.reset()
    dp = e2e.SmDp(args.testdata, args.curve)
    upp = open(os.path.join(args.testdata, 'TS48v5_SAIP2.3_NoBERTLV.der'), 'rb').read()
    jc = card.javacard()
    params = bytes.fromhex('02011000' '01' '00' '00' '00')  # as toolkit_event_tests
    upp_app = upp
    if jc:
        lf = e2e.jc_applet('EventToolkit.ijc')
        upp_app = e2e.with_applet(upp, lf, e2e.EV_PKG, e2e.EV_AID, e2e.EV_AID, toolkit=params)
    else:
        print("no Java Card runtime (freeEUICC's rjcvm/ submodule): no applets, no JCVM fuzzing")
    (rt, rv), _ = e2e.download(card, dp, upp_app)
    assert rt == 0xA0, rv.hex()
    card.open_isdr()
    e2e.es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, dp.iccid)) + tlv(0x81, b'\x00')))
    e2e.handle_notifications(card, dp)
    card.reset()
    aids = [e2e.ISDR_AID, bytes.fromhex('A0000005591010FFFFFFFF8900000200'), bytes.fromhex('A0000001510000'),
            bytes.fromhex('A00000015141434C00'), e2e.EV_AID, bytes.fromhex('A0000000871002'),
            bytes.fromhex('A0000000871004'), bytes.fromhex('A0000000090001')]
    r = random.Random(args.seed)
    g = Gen(r, aids)
    if args.ccid:
        print('CCID FUZZ PASSED: %d messages' % ccid_fuzz(r, args.ccid, g))
    if args.jcvm and jc:
        try:
            k = jcvm_fuzz(card, dp, r, args.jcvm, g, upp, args.testdata)
        except Exception as ex:
            print('JCVM FUZZ FAILED (seed %d): %s' % (args.seed, ex))
            return 1
        print('JCVM FUZZ PASSED: %d load files, %d installed and run' % (args.jcvm, k))
        card.reset()
    if args.saip:
        bases = [upp, upp_app] if jc else [upp]
        try:
            k = saip_fuzz(card, dp, r, bases, args.saip, g)
        except Exception as ex:
            print('SAIP FUZZ FAILED (seed %d): %s' % (args.seed, ex))
            return 1
        print('SAIP FUZZ PASSED: %d packages, %d installed and used' % (args.saip, k))
        card.reset()
    last = collections.deque(maxlen=50)
    n = 0
    try:
        for n in range(args.count):
            if r.random() < 0.01:
                last.append('RESET')
                card.reset()
                if r.random() < 0.5:
                    card.transmit(bytes([0x80, 0x10, 0x00, 0x00, 10]) + bytes.fromhex('FFFFFFFF7F9F00DFFF00'))
                continue
            a = g.apdu()
            last.append(a.hex())
            card.cmd('!' + a.hex() if r.random() < 0.3 else a.hex())
    except Exception as ex:  # the card process died
        print('FUZZ FAILED after %d commands (seed %d): %s' % (n, args.seed, ex))
        for x in last:
            print('  ' + x)
        return 1
    card.close()
    print('FUZZ PASSED: %d commands, seed %d' % (args.count, args.seed))
    return 0


if __name__ == '__main__':
    sys.exit(main())
