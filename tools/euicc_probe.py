#!/usr/bin/env python3
"""Differential probe: send the same read-only APDU battery to an eUICC and
record every answer, to compare this card with a commercial one.

  euicc_probe.py --pcsc [--reader N] -o commercial.json      (PC/SC reader, e.g. a commercial SGP.26 eUICC)
  euicc_probe.py --shell host/euicc_shell.py -o ours.json   (this card in the host simulator)
  euicc_probe.py --diff commercial.json ours.json

The battery only reads (SELECT, READ, STATUS, GET DATA, ES10 queries); nothing
on the card is changed.  The steps that may change something are left out
unless --intrusive is given (for this card or a disposable one, never a
reference card): an empty LoadCRL; TERMINAL PROFILE (its profile download
event runs the toolkit applets) with FETCH and TERMINAL RESPONSE "performed" to
the fetched proactive commands; MENU SELECTION and event download envelopes;
INCREASE.
T=0 reader semantics: 61xx and 6Cxx are followed like a host would.
"""
import argparse
import ctypes
import ctypes.util
import json
import os
import subprocess
import sys

# ------------------------------------------------------------------ links


class PcscLink:
    """minimal PC/SC client (libpcsclite via ctypes, no pyscard needed)"""
    SCARD_S_SUCCESS = 0
    SCARD_SCOPE_SYSTEM = 2
    SCARD_SHARE_SHARED = 2
    SCARD_PROTOCOL_T0 = 1
    SCARD_PROTOCOL_T1 = 2
    SCARD_LEAVE_CARD = 0
    SCARD_RESET_CARD = 1

    def __init__(self, reader_index=0):
        lib = ctypes.util.find_library('pcsclite') or 'libpcsclite.so.1'
        self.l = ctypes.CDLL(lib)
        D = ctypes.c_ulong  # DWORD / LONG / SCARDCONTEXT / SCARDHANDLE are unsigned long in pcsc-lite
        self.D = D
        self.ctx = D()
        self._ok(self.l.SCardEstablishContext(D(self.SCARD_SCOPE_SYSTEM), None, None, ctypes.byref(self.ctx)),
                 'SCardEstablishContext')
        n = D(0)
        self._ok(self.l.SCardListReaders(self.ctx, None, None, ctypes.byref(n)), 'SCardListReaders')
        buf = ctypes.create_string_buffer(n.value)
        self._ok(self.l.SCardListReaders(self.ctx, None, buf, ctypes.byref(n)), 'SCardListReaders')
        readers = [r for r in buf.raw[:n.value].split(b'\0') if r]
        self.reader = readers[reader_index]
        self.h = D()
        self.proto = D()
        self._ok(self.l.SCardConnect(self.ctx, self.reader, D(self.SCARD_SHARE_SHARED),
                                     D(self.SCARD_PROTOCOL_T0 | self.SCARD_PROTOCOL_T1), ctypes.byref(self.h),
                                     ctypes.byref(self.proto)), 'SCardConnect')

    def _ok(self, rv, what):
        if rv & 0xFFFFFFFF:
            raise RuntimeError('%s failed: %08X' % (what, rv & 0xFFFFFFFF))

    def atr(self):
        D = self.D
        rl, st, pr, al = D(256), D(), D(), D(64)
        name = ctypes.create_string_buffer(256)
        atr = ctypes.create_string_buffer(64)
        self._ok(self.l.SCardStatus(self.h, name, ctypes.byref(rl), ctypes.byref(st), ctypes.byref(pr), atr,
                                    ctypes.byref(al)), 'SCardStatus')
        return atr.raw[:al.value]

    def reset(self):
        D = self.D
        self._ok(self.l.SCardReconnect(self.h, D(self.SCARD_SHARE_SHARED),
                                       D(self.SCARD_PROTOCOL_T0 | self.SCARD_PROTOCOL_T1), D(self.SCARD_RESET_CARD),
                                       ctypes.byref(self.proto)), 'SCardReconnect')
        return self.atr()

    def raw(self, apdu):
        D = self.D

        class IoReq(ctypes.Structure):
            _fields_ = [('dwProtocol', D), ('cbPciLength', D)]
        pci = IoReq(self.proto.value, ctypes.sizeof(IoReq))
        rbuf = ctypes.create_string_buffer(300)
        rl = D(300)
        self._ok(self.l.SCardTransmit(self.h, ctypes.byref(pci), apdu, D(len(apdu)), None, rbuf, ctypes.byref(rl)),
                 'SCardTransmit')
        return rbuf.raw[:rl.value]

    def close(self):
        self.l.SCardDisconnect(self.h, self.D(self.SCARD_LEAVE_CARD))
        self.l.SCardReleaseContext(self.ctx)


class ShellLink:
    """this card in the host simulator (host/euicc_shell.py)"""

    def __init__(self, shell, state):
        env = dict(os.environ, EUICC_STATE_DIR=state, EUICC_LOG=os.environ.get('EUICC_LOG', '0'))
        self.p = subprocess.Popen([shell], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)

    def _cmd(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        return self.p.stdout.readline().strip()

    def atr(self):
        return self.reset()

    def reset(self):
        return bytes.fromhex(self._cmd('RESET'))

    def raw(self, apdu):
        return bytes.fromhex(self._cmd(apdu.hex()))

    def close(self):
        self._cmd('QUIT')


# ------------------------------------------------------------------ probe


class Probe:
    def __init__(self, link):
        self.link = link
        self.log = []

    def tx(self, apdu, label=None):
        """T=0 host semantics: GET RESPONSE on 61xx, resend with Le on 6Cxx"""
        if isinstance(apdu, str):
            apdu = bytes.fromhex(apdu.replace(' ', ''))
        try:
            r = self.link.raw(apdu)
        except Exception as e:  # the card went mute: note it, reset, carry on
            self.log.append({'label': label or '', 'apdu': apdu.hex(), 'sw': 'ERR', 'data': str(e)})
            print('%-42s ERR    %s' % ((label or '')[:42], e), flush=True)
            try:
                self.reset('reset after error')
            except Exception:
                pass
            return b'', -1
        data = b''
        cur = apdu  # the command the status word answers (GET RESPONSE after a 61xx)
        for _ in range(64):
            if len(r) < 2:
                break
            sw1, sw2 = r[-2], r[-1]
            data += r[:-2]
            if sw1 == 0x61:
                cur = bytes([gr_cla(apdu[0]), 0xC0, 0, 0, sw2])
            elif sw1 == 0x6C:
                cur = with_le(cur, sw2)
            else:
                break
            r = self.link.raw(cur)
        sw = (r[-2] << 8 | r[-1]) if len(r) >= 2 else -1
        self.log.append({'label': label or '', 'apdu': apdu.hex(), 'sw': '%04X' % sw, 'data': data.hex()})
        if label:
            print('%-42s %-6s %s' % (label[:42], '%04X' % sw, data.hex()[:96]), flush=True)
        return data, sw

    def reset(self, label='reset'):
        atr = self.link.reset()
        self.log.append({'label': label, 'apdu': 'RESET', 'sw': '', 'data': atr.hex()})
        return atr


ISDR = 'A0000005591010FFFFFFFF8900000100'
ECASD = 'A0000005591010FFFFFFFF8900000200'
ARAM = 'A00000015141434C00'
ISD_GP = ['A000000151000000', 'A000000003000000']


def tlv(tag, val):
    t = tag.to_bytes(2 if tag > 0xFF else 1, 'big')
    n = len(val)
    ln = bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])
    return t + ln + val


def es10(p, ch, req, label):
    """STORE DATA (single block) on the ISD-R channel"""
    return p.tx(bytes([0x80 | ch, 0xE2, 0x91, 0x00, len(req)]) + req, label)


INTRUSIVE = False


def gr_cla(cla):
    """GET RESPONSE (interindustry) on the channel of CLA (channels 4..19 too)"""
    return cla & 0x4F if cla & 0x40 else cla & 0x03


def with_le(cmd, le):
    """the same command with Le corrected (6Cxx): case 2 header, or header + data"""
    if len(cmd) <= 5:
        return cmd[:4] + bytes([le])
    return cmd[:5 + cmd[4]] + bytes([le])


def battery(p):
    p.reset('ATR')
    # --- MF / EF.DIR / common files
    p.tx('00A4000C023F00', 'SELECT MF no FCP')
    p.tx('00A40004023F00', 'SELECT MF FCP')
    p.tx('00A40004022F00', 'SELECT EF.DIR')
    for rec in range(1, 6):
        d, sw = p.tx(bytes([0x00, 0xB2, rec, 0x04, 0x00]), 'READ RECORD EF.DIR %d' % rec)
        if sw != 0x9000:
            break
    for fid, name in ((0x2FE2, 'EF.ICCID'), (0x2F05, 'EF.PL'), (0x2F06, 'EF.ARR'), (0x2F08, 'EF.UMPC'),
                      (0x2F00, 'EF.DIR')):
        p.tx('00A40004023F00')
        d, sw = p.tx(bytes([0x00, 0xA4, 0x00, 0x04, 0x02]) + fid.to_bytes(2, 'big'), 'SELECT %s' % name)
        if sw == 0x9000 and fid != 0x2F00:
            p.tx('00B0000000', 'READ BINARY %s' % name)
    p.tx('00A40004027F10', 'SELECT DF.TELECOM')
    p.tx('80F2000000', 'STATUS P1=00 P2=00')
    p.tx('80F2000100', 'STATUS P2=01 (DF name)')
    p.tx('80F2000C00', 'STATUS P2=0C (no data)')
    p.tx('0084000008', 'GET CHALLENGE')
    p.tx('80AA00000AA9088100820101830107', 'TERMINAL CAPABILITY')
    p.tx('00CA9F7F00', 'GET DATA CPLC (MF)')
    # --- logical channels: how many
    opened = []
    for i in range(20):
        d, sw = p.tx('0070000001', 'MANAGE CHANNEL open %d' % (i + 1))
        if sw != 0x9000:
            break
        opened.append(d[0])
    for ch in opened:
        p.tx(bytes([0x00, 0x70, 0x80, ch, 0x00]), 'MANAGE CHANNEL close %d' % ch)
    p.tx('0070000201', 'MANAGE CHANNEL open specific 2')
    p.tx('0070800200', 'MANAGE CHANNEL close 2')
    # --- ISD-R and ES10 on channel 1
    d, sw = p.tx('0070000001', 'open channel for ISD-R')
    ch = d[0] if sw == 0x9000 and d else 1
    p.tx(bytes([ch, 0xA4, 0x04, 0x00, 16]) + bytes.fromhex(ISDR), 'SELECT ISD-R')
    p.tx(bytes([ch, 0xA4, 0x04, 0x00, 8]) + bytes.fromhex(ISDR[:16]), 'SELECT ISD-R partial AID')
    p.tx(bytes([ch, 0xA4, 0x04, 0x00, 16]) + bytes.fromhex(ISDR), 'SELECT ISD-R again')
    for tag, name, val in ((0xBF20, 'GetEuiccInfo1', b''), (0xBF22, 'GetEuiccInfo2', b''),
                           (0xBF2E, 'GetEuiccChallenge', b''), (0xBF3C, 'EuiccConfiguredAddresses', b''),
                           (0xBF3E, 'GetEID', tlv(0x5C, b'\x5A')), (0xBF43, 'GetRAT', b''),
                           (0xBF2D, 'GetProfilesInfo', b''),
                           (0xBF2D, 'GetProfilesInfo taglist', tlv(0x5C, bytes.fromhex('5A4F9F709091929593B6B7B899'))),
                           (0xBF28, 'ListNotification', b''), (0xBF2B, 'RetrieveNotificationsList', b''),
                           (0xBF56, 'GetCerts (v3)', b''), (0xBF55, 'GetEimConfigurationData (SGP.32)', b''),
                           (0xBF35, 'LoadCRL (empty)', tlv(0xA0, b'')), (0xBF7F, 'unknown tag BF7F', b'')):
        if tag == 0xBF35 and not INTRUSIVE:
            continue
        es10(p, ch, tlv(tag, val), 'ES10 %s' % name)
    p.tx(bytes([0x80 | ch, 0xE2, 0x91, 0x00, 0x00]), 'STORE DATA empty')
    p.tx(bytes([0x80 | ch, 0xCA, 0x00, 0x5A, 0x00]), 'GET DATA 5A on ISD-R')
    p.tx(bytes([0x80 | ch, 0xCA, 0x00, 0x66, 0x00]), 'GET DATA 66 (card data) on ISD-R')
    p.tx(bytes([0x80 | ch, 0xCA, 0x00, 0xE0, 0x00]), 'GET DATA E0 (key info) on ISD-R')
    p.tx(bytes([0x80 | ch, 0xCA, 0x9F, 0x7F, 0x00]), 'GET DATA CPLC on ISD-R')
    p.tx(bytes([0x80 | ch, 0xF2, 0x80, 0x02, 0x02, 0x4F, 0x00, 0x00]), 'GET STATUS (GP) on ISD-R')
    p.tx(bytes([ch, 0xA4, 0x04, 0x00, 16]) + bytes.fromhex(ECASD), 'SELECT ECASD')
    p.tx(bytes([0x80 | ch, 0xCA, 0x7F, 0x21, 0x00]), 'GET DATA 7F21 (certificates) on ECASD')
    p.tx(bytes([0x80 | ch, 0xCA, 0x00, 0x5A, 0x00]), 'GET DATA 5A on ECASD')
    p.tx(bytes([ch, 0xA4, 0x04, 0x00, 9]) + bytes.fromhex(ARAM), 'SELECT ARA-M')
    p.tx(bytes([0x80 | ch, 0xCA, 0xFF, 0x40, 0x00]), 'ARA-M GET DATA all rules')
    p.tx(bytes([0x80 | ch, 0xCA, 0xDF, 0x20, 0x00]), 'ARA-M GET DATA refresh tag')
    for aid in ISD_GP:
        p.tx(bytes([ch, 0xA4, 0x04, 0x00, len(aid) // 2]) + bytes.fromhex(aid), 'SELECT ISD %s' % aid)
    p.tx(bytes([0x00, 0x70, 0x80, ch, 0x00]), 'close ISD-R channel')
    # --- toolkit: TERMINAL PROFILE triggers the applets' profile download event
    if not INTRUSIVE:
        return
    p.reset('reset before TERMINAL PROFILE')
    tp = bytes.fromhex('FFFFFFFF7F9F00DFFF00')
    d, sw = p.tx(bytes([0x80, 0x10, 0x00, 0x00, len(tp)]) + tp, 'TERMINAL PROFILE')
    for i in range(4):
        if sw >> 8 != 0x91:
            break
        d, sw2 = p.tx(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]), 'FETCH %d' % (i + 1))
        if sw2 != 0x9000 or len(d) < 7:
            break
        o = 3 if d[1] == 0x81 else 2
        det = d[o + 2:o + 5]
        tr = b'\x81\x03' + det + bytes.fromhex('82028281830100')
        d, sw = p.tx(bytes([0x80, 0x14, 0x00, 0x00, len(tr)]) + tr, 'TERMINAL RESPONSE %d' % (i + 1))
    p.tx('80F2000C00', 'STATUS after TP')
    p.tx('80C2000009D30782020181900101', 'ENVELOPE menu selection item 1')


def battery_usim(p):
    """the enabled profile's applications, as a phone uses them (read-only; the
    AUTHENTICATE uses a random challenge, so only the MAC check runs)"""
    p.reset('ATR (usim)')
    tp = bytes.fromhex('FFFFFFFF7F9F00DFFF00')
    p.tx('00A40004022F00', 'u SELECT EF.DIR')
    aids = []
    for rec in range(1, 6):
        d, sw = p.tx(bytes([0x00, 0xB2, rec, 0x04, 0x00]), 'u EF.DIR record %d' % rec)
        if sw != 0x9000:
            break
        if len(d) > 4 and d[0] == 0x61 and d[2] == 0x4F:
            aids.append(d[4:4 + d[3]])
    for aid in aids:
        kind = 'CSIM' if aid[:5] == bytes.fromhex('A000000343') else \
            {b'\x10\x02': 'USIM', b'\x10\x04': 'ISIM'}.get(bytes(aid[5:7]), aid.hex())
        p.tx(bytes([0x00, 0xA4, 0x04, 0x04, len(aid)]) + aid, 'u SELECT %s' % kind)
        p.tx('80F2000000', 'u STATUS in %s' % kind)
        p.tx('80F2000100', 'u STATUS DF name %s' % kind)
        p.tx('0020000100', 'u VERIFY PIN1 status %s' % kind)
        p.tx('0020008100', 'u VERIFY PIN2 status %s' % kind)
        if kind == 'USIM':
            for fid, name, rd in ((0x6F07, 'IMSI', 'B0'), (0x6FAD, 'AD', 'B0'), (0x6F38, 'UST', 'B0'),
                                  (0x6F56, 'EST', 'B0'), (0x6F78, 'ACC', 'B0'), (0x6F7E, 'LOCI', 'B0'),
                                  (0x6F73, 'PSLOCI', 'B0'), (0x6FE3, 'EPSLOCI', 'B0'), (0x6F08, 'KEYS', 'B0'),
                                  (0x6F46, 'SPN', 'B0'), (0x6F42, 'SMSP', 'B2'), (0x6F40, 'MSISDN', 'B2'),
                                  (0x6F06, 'ARR', 'B2'), (0x5FC0, 'DF.5GS', None)):
                d, sw = p.tx(bytes([0x00, 0xA4, 0x00, 0x04, 0x02]) + fid.to_bytes(2, 'big'), 'u SELECT USIM %s' % name)
                if sw == 0x9000 and rd == 'B0':
                    p.tx('00B0000000', 'u READ BINARY %s' % name)
                elif sw == 0x9000 and rd == 'B2':
                    p.tx('00B2010400', 'u READ RECORD 1 %s' % name)
            p.tx('00A40004026F07')
            p.tx('00B0850000', 'u READ BINARY SFI 05 (EF.UST? SFI)')
            p.tx('00B2010C00', 'u READ RECORD SFI 01 rec 1')
            for ctx_, name in ((0x81, '3G'), (0x80, 'GSM')):
                rand = bytes(range(16))
                if ctx_ == 0x81:
                    autn = bytes(16)
                    p.tx(bytes([0x00, 0x88, 0x00, ctx_, 0x22, 0x10]) + rand + b'\x10' + autn,
                         'u AUTHENTICATE %s bad MAC' % name)
                else:
                    p.tx(bytes([0x00, 0x88, 0x00, ctx_, 0x11, 0x10]) + rand, 'u AUTHENTICATE %s (format)' % name)
            p.tx('0088008400', 'u AUTHENTICATE GBA context (P2=84) no data')
            p.tx('0088008500', 'u AUTHENTICATE MBMS context (P2=85) no data')
            p.tx('8078000100', 'u GET IDENTITY SUCI (case 2)')
            p.tx('807800010100', 'u GET IDENTITY SUCI (case 4, 1 byte)')
            p.tx('00CB3FFF045C027F7000', 'u RETRIEVE DATA (BER-TLV) probe')
            if INTRUSIVE:
                p.tx('0032000001', 'u INCREASE without EF')
        if kind == 'ISIM':
            for fid, name in ((0x6F02, 'IMPI'), (0x6F03, 'DOMAIN'), (0x6F04, 'IMPU'), (0x6F07, 'IST')):
                d, sw = p.tx(bytes([0x00, 0xA4, 0x00, 0x04, 0x02]) + fid.to_bytes(2, 'big'), 'u SELECT ISIM %s' % name)
            p.tx(bytes([0x00, 0x88, 0x00, 0x81, 0x22, 0x10]) + bytes(16) + b'\x10' + bytes(16), 'u ISIM AUTHENTICATE bad MAC')
            p.tx('0088008400', 'u ISIM AUTHENTICATE GBA context')
        if kind == 'CSIM':
            p.tx('00A40004026F22', 'u SELECT CSIM EF.IMSI_M')
            p.tx('A0A20000', 'u CSIM RUN CAVE probe (A0 A2)')
            p.tx('80880000', 'u CSIM RUN CAVE probe (80 88 00 00)')
    if INTRUSIVE:  # the profile download event and an event download reach the applets
        p.tx(bytes([0x80, 0x10, 0x00, 0x00, len(tp)]) + tp, 'u TERMINAL PROFILE')
        p.tx('80C2000006D604990101', 'u ENVELOPE event download (event 01) short')
        p.tx('0010000000', 'u TERMINAL PROFILE CLA 00')
    p.tx('00B0000000', 'u READ BINARY nothing selected')
    p.tx('00FF000000', 'u unknown INS')
    p.tx('FFA40000023F00', 'u CLA FF')


def prepare_profile(shell, state, upp_path):
    """download and enable a profile into the simulator's state (rsp_e2e's SM-DP+)"""
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, os.path.join(here, '..', 'host', 'tests'))
    import rsp_e2e as E
    card = E.Card(shell, state)
    card.reset()
    dp = E.SmDp(os.path.join(here, '..', 'host', 'testdata'), 'NIST')
    (rt, rv), _ = E.download(card, dp, open(upp_path, 'rb').read())
    if rt != 0xA0:
        sys.exit('profile download failed: %s' % rv.hex())
    r = E.es10_result(card, E.tlv(0xBF31, E.tlv(0xA0, E.tlv(0x5A, dp.iccid)) + E.tlv(0x81, b'\x00')))
    if r != b'\x00':
        sys.exit('EnableProfile failed: %s' % r.hex())
    E.handle_notifications(card, dp)
    card.cmd('FLUSH')
    card.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--pcsc', action='store_true')
    ap.add_argument('--reader', type=int, default=0)
    ap.add_argument('--shell')
    ap.add_argument('--state', default=None)
    ap.add_argument('-o', '--output')
    ap.add_argument('--diff', nargs=2, metavar=('A', 'B'))
    ap.add_argument('--battery', choices=('card', 'usim', 'all'), default='card')
    ap.add_argument('--profile', help='--shell: download and enable this profile package (DER) first')
    ap.add_argument('--intrusive', action='store_true',
                    help='also the steps that may change the card (LoadCRL, TERMINAL RESPONSE, menu selection, INCREASE)')
    a = ap.parse_args()
    global INTRUSIVE
    INTRUSIVE = a.intrusive
    if a.pcsc and a.shell:
        ap.error('--pcsc and --shell: one card at a time')
    if a.diff:
        return diff(*a.diff)
    if a.pcsc:
        link = PcscLink(a.reader)
    elif a.shell:
        import tempfile
        state = a.state or tempfile.mkdtemp(prefix='probe_')
        if a.profile:
            prepare_profile(a.shell, state, a.profile)
        link = ShellLink(a.shell, state)
    else:
        ap.error('--pcsc or --shell')
    p = Probe(link)
    try:
        if a.battery in ('card', 'all'):
            battery(p)
        if a.battery in ('usim', 'all'):
            battery_usim(p)
    finally:
        link.close()
    out = json.dumps(p.log, indent=1)
    if a.output:
        open(a.output, 'w').write(out)
    return 0


def diff(fa, fb):
    A, B = json.load(open(fa)), json.load(open(fb))
    ka = {e['label']: e for e in A if e['label']}
    kb = {e['label']: e for e in B if e['label']}
    for label in [e['label'] for e in A if e['label']] + [e['label'] for e in B if e['label'] and e['label'] not in ka]:
        x, y = ka.get(label), kb.get(label)
        if x and y and x['sw'] == y['sw'] and x['data'] == y['data']:
            continue
        print('== %s' % label)
        print('   A: %s %s' % (x['sw'] if x else '-', (x['data'] if x else '')[:200]))
        print('   B: %s %s' % (y['sw'] if y else '-', (y['data'] if y else '')[:200]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
