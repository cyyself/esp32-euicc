#!/usr/bin/env python3
"""Java Card differential test: the same applets and APDUs on two cards, to
compare this card's Java Card runtime with a commercial eUICC's.

  jc_diff.py profile -o JCDIFF.der [--iccid 8900190000000000011]
      a TS.48 profile carrying the test applets (host/testdata/javacard:
      JcShare, JcDiff x2, JcPeer, HelloToolkit), load files declaring the
      Java Card 2.2.2 / TS 102 241 Rel-9 API versions
  jc_diff.py run --pcsc N -o card.json        the battery on PC/SC reader N
                                              (the test profile enabled)
  jc_diff.py run --sim -o sim.json            the battery on this card in the
                                              host simulator (downloads the profile);
                                              --iface usb: through the USB host
                                              interface, as PC/SC on the board
  jc_diff.py diff ref.json other.json         byte differences per step

The battery never makes an applet receive data on a command without Lc, so
it is safe on T=0 (a card waiting for data the reader does not send goes
mute).  Card dependent values (versions, free memory) are masked in the diff.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, '..')
# the Java Card test applets; cap2ijc.py of the Java Card runtime (freeEUICC's rjcvm/ submodule)
JC = os.path.join(ROOT, 'host', 'testdata', 'javacard')
JC_TOOLS = os.path.join(ROOT, 'freeEUICC', 'rjcvm', 'tools')
TEMPLATE = os.path.join(ROOT, 'host', 'testdata', 'TS48v5_SAIP2.3_NoBERTLV.der')

# API packages: the versions the load files declare (Java Card 2.2.2, TS 102 241 9.2.0)
TARGET_VERSIONS = {
    'a0000000620001': (1, 0),                      # java.lang
    'a0000000620101': (1, 3),                      # javacard.framework
    'a0000000620102': (1, 3),                      # javacard.security
    'a0000000620201': (1, 3),                      # javacardx.crypto
    'a0000000090005ffffffff8912000000': (1, 6),    # uicc.toolkit
    'a0000000090005ffffffff8911000000': (1, 2),    # uicc.access
}

SHARE_PKG = bytes.fromhex('F000000010')
DIFF_PKG = bytes.fromhex('F000000011')
DIFF_CLS = bytes.fromhex('F00000001101')
DIFF1 = bytes.fromhex('F00000001101')
DIFF2 = bytes.fromhex('F00000001102')
PEER_PKG = bytes.fromhex('F000000012')
PEER = bytes.fromhex('F00000001201')
TK_PKG = bytes.fromhex('F000000002')
TK = bytes.fromhex('F00000000201')
# priority 1, no timers, entry text <= 16, 2 entries (position last / id by the runtime,
# position 1 / id 0x11), no channels, MSL, TAR or services (as host/tests/rsp_e2e.py)
TK_PARAMS = bytes.fromhex('01001002' '0000' '0111' '00' '00' '00' '00')

# --------------------------------------------------------------- TLV


def enc_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    if n < 0x10000:
        return bytes([0x82, n >> 8, n & 0xFF])
    return bytes([0x83, n >> 16, (n >> 8) & 0xFF, n & 0xFF])


def tlv(tag, val):
    tb = tag.to_bytes((tag.bit_length() + 7) // 8 or 1, 'big')
    return tb + enc_len(len(val)) + val


def parse(b, o=0):
    """(tag, value, raw, next offset)"""
    s = o
    t = b[o]
    o += 1
    if t & 0x1F == 0x1F:
        while True:
            t = (t << 8) | b[o]
            o += 1
            if not b[o - 1] & 0x80:
                break
    n = b[o]
    o += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[o:o + k], 'big')
        o += k
    return t, b[o:o + n], b[s:o + n], o + n


def find(b, tag):
    o = 0
    while o < len(b):
        t, v, raw, o = parse(b, o)
        if t == tag:
            return v
    raise KeyError(hex(tag))

# --------------------------------------------------------------- load files


def load_file(cap_path):
    """CAP components in load order (no Descriptor), imports set to TARGET_VERSIONS"""
    sys.path.insert(0, JC_TOOLS)
    import cap2ijc
    lf = bytearray(cap2ijc.load_file(cap_path, descriptor=False))
    o = 0
    while o + 3 <= len(lf):
        tag, size = lf[o], int.from_bytes(lf[o + 1:o + 3], 'big')
        if tag == 4:                                   # Import component
            q = o + 4
            for _ in range(lf[o + 3]):
                al = lf[q + 2]
                aid = bytes(lf[q + 3:q + 3 + al]).hex()
                if aid in TARGET_VERSIONS:
                    ma, mi = TARGET_VERSIONS[aid]
                    assert lf[q + 1] == ma, (aid, lf[q + 1])
                    lf[q] = min(lf[q], mi)
                q += 3 + al
        o += 3 + size
    return bytes(lf)


def application_pe(ident, pkg, lf, instances):
    """SAIP PE-Application (not mandated): the load block and its instances
    [(class AID, instance AID, UICC toolkit parameters or None)]"""
    hdr = tlv(0x81, bytes([ident]))
    body = tlv(0xA0, hdr) + tlv(0xA1, tlv(0x4F, pkg) + tlv(0xC4, lf))
    if instances:
        lst = b''
        for cls, inst, tk in instances:
            lst += tlv(0x30, tlv(0x4F, pkg) + tlv(0x4F, cls) + tlv(0x4F, inst) + tlv(0x82, b'\x00\x00\x00') +
                       tlv(0x83, b'\x07') + tlv(0xC9, b'') + (tlv(0xEA, tlv(0x80, tk)) if tk else b''))
        body += tlv(0xA2, lst)
    return tlv(0xA8, body)


def luhn(digits):
    s = 0
    for i, c in enumerate(reversed(digits)):
        d = int(c)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        s += d
    return str((10 - s % 10) % 10)


def make_profile(iccid, caps):
    upp = open(TEMPLATE, 'rb').read()
    hdr = parse(upp)[1]
    old_plain = find(hdr, 0x83)
    digits = iccid + 'F' * (20 - len(iccid))
    swapped = bytes.fromhex(''.join(digits[i + 1] + digits[i] for i in range(0, 20, 2)))
    plain = bytes.fromhex(digits)
    swap = lambda b: bytes(((x << 4) | (x >> 4)) & 0xFF for x in b)
    assert swap(plain) == swapped
    pes = []
    o = 0
    while o < len(upp):
        t, v, raw, o = parse(upp, o)
        pes.append((t, raw))
    apps = b''
    ident = 0x60
    for pkg, cap, instances in caps:
        apps += application_pe(ident, pkg, load_file(cap), instances)
        ident += 1
    out = b''
    for t, raw in pes:
        if t == 0xAA:
            out += apps
        out += raw
    n = out.count(old_plain) + out.count(swap(old_plain))
    assert n >= 2, n
    return out.replace(old_plain, plain).replace(swap(old_plain), swapped)


def default_caps(jc_dir):
    p = lambda n: os.path.join(jc_dir, n)
    return [
        (SHARE_PKG, p('JcShare.cap'), []),
        (DIFF_PKG, p('JcDiff.cap'), [(DIFF_CLS, DIFF1, None), (DIFF_CLS, DIFF2, None)]),
        (PEER_PKG, p('JcPeer.cap'), [(PEER, PEER, None)]),
        (TK_PKG, p('HelloToolkit.cap'), [(TK, TK, TK_PARAMS)]),
    ]

# --------------------------------------------------------------- links


class SimLink:
    """this card in the host simulator, the profile downloaded and enabled"""

    def __init__(self, upp, iface=0):
        import tempfile
        sys.path.insert(0, os.path.join(ROOT, 'host', 'tests'))
        import rsp_e2e as E
        self.E = E
        os.environ.setdefault('EUICC_LOG', '0')
        self.card = E.Card(os.path.join(ROOT, 'host', 'euicc_shell.py'), tempfile.mkdtemp())
        self.card.reset()
        dp = E.SmDp(os.path.join(ROOT, 'host', 'testdata'), 'NIST')
        (rt, rv), _ = E.download(self.card, dp, upp)
        assert rt == 0xA0, 'install failed: %s' % rv.hex()
        E.handle_notifications(self.card, dp)
        self.card.open_isdr()
        r = E.es10_result(self.card, E.tlv(0xBF31, E.tlv(0xA0, E.tlv(0x5A, dp.iccid)) + E.tlv(0x81, b'\x00')))
        assert r == b'\x00', r
        E.handle_notifications(self.card, dp)
        if iface:   # the battery through a host interface (as PC/SC reaches the board over USB)
            assert self.card.cmd('IF %d' % iface) == 'OK'

    def reset(self):
        return self.card.reset()

    def raw(self, apdu):
        return bytes.fromhex(self.card.cmd(apdu.hex()))

    def close(self):
        self.card.p.stdin.close()


def pcsc_link(reader):
    """reader: index, or a substring of the reader name"""
    sys.path.insert(0, HERE)
    import euicc_probe
    if reader.isdigit():
        return euicc_probe.PcscLink(int(reader))
    for i in range(8):
        try:
            link = euicc_probe.PcscLink(i)
        except IndexError:
            break
        except RuntimeError:     # no card in this reader
            continue
        if reader.encode() in link.reader:
            return link
        link.close()
    raise SystemExit('no reader matching %r' % reader)

# --------------------------------------------------------------- battery


def h(s):
    return bytes.fromhex(s.replace(' ', ''))


def sel(aid, cla=0):
    return bytes([cla, 0xA4, 0x04, 0x00, len(aid)]) + aid


def case3(cla, ins, p1, p2, data):
    return bytes([cla, ins, p1, p2, len(data)]) + data


AES_PT = h('00112233445566778899aabbccddeeff')
AES_CT = h('69c4e0d86a7b0430d8cdb78070b4c55a')
SW_KEYS = h('FFFF 0000 0001 0002 0003 0004 FFFE FC18 0007 012C 7FFF 8000 0008 0080 007F')

# (label, apdu | 'RESET', mask): mask = list of (start, length) byte ranges of the data
# to ignore; a negative start counts from the end
BATTERY = [
    ('reset', 'RESET', None),
    ('select JcDiff#1', sel(DIFF1), None),
    ('arith', h('8034000000'), None),
    ('switch', case3(0x80, 0x35, 0, 0, SW_KEYS), None),
    ('objects', h('8036000000'), None),
    ('exceptions', h('8037000000'), None),
    ('util', h('8038000000'), None),
    ('jcsystem', h('8039000000'), [(0, 2), (-10, 10)]),
    ('transactions', h('803A000000'), None),
    ('transaction left open', h('803B000000'), None),
    ('after the open transaction', h('803C000000'), None),
    ('OwnerPIN', h('803D000000'), None),
    ('algorithms', h('803E000000'), None),
    ('SHA-256 abc', case3(0x80, 0x3F, 0, 0, b'abc'), None),
    ('SHA-256 in 7-byte pieces', case3(0x80, 0x3F, 1, 7, bytes(range(100))), None),
    ('SHA-256 reset', case3(0x80, 0x3F, 2, 0, h('01020304')), None),
    ('AES-128 ECB enc', case3(0x80, 0x3F, 3, 0, AES_PT), None),
    ('AES-128 ECB dec', case3(0x80, 0x3F, 4, 0, AES_CT), None),
    ('AES-256 ECB enc', case3(0x80, 0x3F, 5, 0, AES_PT), None),
    ('AES-128 CBC IV', case3(0x80, 0x3F, 6, 0, bytes(range(48))), None),
    ('AES-128 CBC zero IV twice', case3(0x80, 0x3F, 7, 0, bytes(range(48))), None),
    ('AES not a block multiple', case3(0x80, 0x3F, 8, 0, bytes(20)), None),
    ('AES key states', case3(0x80, 0x3F, 9, 0, b'\x00'), None),
    ('AES update(20)+doFinal(12)', case3(0x80, 0x3F, 10, 0, bytes(range(32))), None),
    ('random 32', case3(0x80, 0x3F, 11, 32, b'\x00'), None),
    ('random 65 into 64', case3(0x80, 0x3F, 11, 65, b'\x00'), None),
    ('Cipher without init', case3(0x80, 0x3F, 12, 0, bytes(16)), None),
    ('APDU incoming 5', case3(0x80, 0x40, 0, 0, h('0102030405')), None),
    ('APDU incoming 200', case3(0x80, 0x40, 0, 0, bytes(range(200))), None),
    ('APDU out 8, Le 256', h('8040010800'), None),
    ('APDU out 8, Le 8', h('8040010808'), None),
    ('APDU out 8, Le 4', h('8040010804'), None),
    ('APDU properties', h('8040020000'), [(-2, 2)]),          # the APDU buffer's length
    ('APDU two sendBytes', h('8040030000'), None),
    ('APDU sendBytesLong 32', h('8040042000'), None),
    ('APDU waitExtension', h('8040050000'), None),
    ('APDU no chaining 256', h('8040060000'), None),
    ('APDU no chaining 16', h('8040061000'), None),
    ('APDU receive, send nothing', case3(0x80, 0x40, 7, 0, h('AABBCC')), None),
    ('APDU send 4, Le 2', h('8040080402'), None),
    ('APDU send 0', h('8040080000'), None),
    ('APDU incoming length', case3(0x80, 0x40, 9, 0, h('01020304')), None),
    ('APDU setOutgoing twice', h('80400A0000'), None),
    ('APDU receive twice', case3(0x80, 0x40, 11, 0, h('0102')), None),
] + [('uncaught %d' % i, bytes([0x80, 0x41, i, 0, 0]), None) for i in range(0, 19)
       if i != 10] + [   # 10: SW 0000 is no T=0 status, the reader waits forever
    ('transient write', h('8042005A00'), None),
    ('transient read', h('8042010000'), None),
    ('reselect JcDiff#1', sel(DIFF1), None),
    ('transient after reselect', h('8042010000'), None),
    ('reset', 'RESET', None),
    ('select JcDiff#1 after reset', sel(DIFF1), None),
    ('transient after reset', h('8042010000'), None),
    ('next select fails', h('80430000'), None),
    ('select (fails)', sel(DIFF1), None),
    ('command after the failed select', h('8045000000'), None),
    ('select (works)', sel(DIFF1), None),
    ('counters', h('8045000000'), None),
    ('counters again', h('8045000000'), None),
    ('select JcDiff#2', sel(DIFF2), None),
    ('counters #2', h('8045000000'), None),
    ('temporary objects', h('8046000000'), None),
    ('80 10 (TERMINAL PROFILE INS) to the applet', h('8010000000'), None),
    ('80 12 (FETCH INS) to the applet', h('8012000000'), None),
    ('open channel', h('0070000001'), None),
    ('select JcDiff#1 on 1', sel(DIFF1, 1), None),
    ('jcsystem on 1', h('8139000000'), [(0, 2), (-10, 10)]),
    ('select JcDiff#2 on 1 (active on 0)', sel(DIFF2, 1), None),
    ('counters on 1', h('8145000000'), None),
    ('close channel', h('0070800100'), None),
    ('counters #2 on 0', h('8045000000'), None),
    ('select JcPeer', sel(PEER), None),
    ('JcPeer -> JcDiff#1', case3(0x80, 0x30, 0, 0, DIFF1), None),
    ('JcPeer -> JcDiff#2', case3(0x80, 0x30, 0, 0, DIFF2), None),
    ('JcPeer -> unknown', case3(0x80, 0x30, 0, 0, h('F00000001199')), None),
    ('select JcDiff#1 (pings)', sel(DIFF1), None),
    ('counters #1 (pings)', h('8045000000'), None),
    ('select HelloToolkit', sel(TK), None),
    ('HelloToolkit state', h('8001000000'), None),
    ('select unknown AID', sel(h('F00000001199')), None),
    ('select JcDiff by partial AID', sel(h('F000000011')), None),
]


def get_response_cla(cla):
    ch = cla & 0x03 if not cla & 0x40 else 4 + (cla & 0x0F)
    return ch if ch < 4 else 0x40 | (ch - 4)


def xmit(link, apdu):
    """(data, final SW, first SW): GET RESPONSE on 61xx, the command again with Le on 6Cxx"""
    r = link.raw(apdu)
    first = r[-2] << 8 | r[-1]
    data = b''
    for _ in range(20):
        data += r[:-2]
        sw1, sw2 = r[-2], r[-1]
        if sw1 == 0x61:
            r = link.raw(bytes([get_response_cla(apdu[0]), 0xC0, 0, 0, sw2]))
        elif sw1 == 0x6C and len(apdu) == 5 and apdu[4] != sw2:
            r = link.raw(apdu[:4] + bytes([sw2]))
        else:
            break
    return data, r[-2] << 8 | r[-1], first


def run(link, out):
    res = []
    for label, apdu, mask in BATTERY:
        if apdu == 'RESET':
            atr = link.reset()
            res.append({'label': label, 'apdu': 'RESET', 'data': atr.hex(), 'sw': '', 'first': '', 'mask': None})
            print('%-38s ATR %s' % (label, atr.hex()), flush=True)
            continue
        try:
            d, sw, first = xmit(link, apdu)
        except Exception as e:
            res.append({'label': label, 'apdu': apdu.hex(), 'data': str(e), 'sw': 'ERR', 'first': '', 'mask': mask})
            print('%-38s ERR %s' % (label, e), flush=True)
            try:
                link.reset()
            except Exception:
                pass
            continue
        res.append({'label': label, 'apdu': apdu.hex(), 'data': d.hex(), 'sw': '%04X' % sw, 'first': '%04X' % first,
                    'mask': mask})
        print('%-38s %04X (%04X) %s' % (label[:38], sw, first, d.hex()), flush=True)
    json.dump(res, open(out, 'w'), indent=1)


def masked(e):
    d = bytes.fromhex(e['data']) if e['sw'] not in ('', 'ERR') else e['data']
    if not e.get('mask') or isinstance(d, str):
        return d
    d = bytearray(d)
    for s, n in e['mask']:
        s = len(d) + s if s < 0 else s
        for i in range(max(s, 0), min(s + n, len(d))):
            d[i] = 0xEE
    return bytes(d)


def diff(a, b):
    A = json.load(open(a))
    B = json.load(open(b))
    nd = 0
    if len(A) != len(B):
        # an empty or cut run must not pass as "no differences"
        print('DIFF the runs have %d and %d steps' % (len(A), len(B)))
        nd += abs(len(A) - len(B))
    for x, y in zip(A, B):
        assert x['label'] == y['label'], (x['label'], y['label'])
        assert x['apdu'] == y['apdu'] or 'RESET' in (x['apdu'], y['apdu']), (x['label'], x['apdu'], y['apdu'])
        if x['apdu'] == 'RESET':
            continue
        same = x['sw'] == y['sw'] and masked(x) == masked(y)
        proto = x['first'] != y['first']
        if not same:
            nd += 1
            print('DIFF %-34s %s' % (x['label'], x['apdu'][:24]))
            print('   ref   %s %s' % (x['sw'], x['data']))
            print('   other %s %s' % (y['sw'], y['data']))
        elif proto:
            print('note %-34s first SW %s / %s' % (x['label'], x['first'], y['first']))
    print('%d of %d steps differ' % (nd, sum(1 for x in A if x['apdu'] != 'RESET')))
    return nd


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('profile')
    p.add_argument('-o', '--output', required=True)
    p.add_argument('--iccid', default='890019000000000001')
    p.add_argument('--jc', default=JC, help='directory with the CAP files')
    r = sub.add_parser('run')
    r.add_argument('--pcsc', metavar='READER', help='reader index or name substring')
    r.add_argument('--sim', action='store_true')
    r.add_argument('--profile', help='profile package for --sim (default: built now)')
    r.add_argument('--iface', choices=('terminal', 'usb', 'ble'), default='terminal',
                   help='--sim: the interface the battery uses (usb, ble: no terminal session active)')
    r.add_argument('--jc', default=JC)
    r.add_argument('-o', '--output', required=True)
    d = sub.add_parser('diff')
    d.add_argument('ref')
    d.add_argument('other')
    a = ap.parse_args()
    if a.cmd == 'profile':
        iccid = a.iccid if len(a.iccid) > 18 else a.iccid + luhn(a.iccid)
        der = make_profile(iccid, default_caps(a.jc))
        open(a.output, 'wb').write(der)
        print('wrote %s (%d bytes), ICCID %s' % (a.output, len(der), iccid))
    elif a.cmd == 'run':
        if a.sim:
            upp = open(a.profile, 'rb').read() if a.profile else make_profile('890019000000000001' + luhn('890019000000000001'),
                                                                              default_caps(a.jc))
            link = SimLink(upp, {'terminal': 0, 'usb': 1, 'ble': 2}[a.iface])
        elif a.pcsc is not None:
            link = pcsc_link(a.pcsc)
        else:
            ap.error('--pcsc N or --sim')
        try:
            run(link, a.output)
        finally:
            link.close()
    else:
        return 1 if diff(a.ref, a.other) else 0
    return 0


if __name__ == '__main__':
    sys.exit(main())
