#!/usr/bin/env python3
"""Remote Application Management of the enabled profile over SMS-PP (ETSI TS
102 226 / GlobalPlatform), from a PC: SCP80 command packets for the MNO-SD
(TAR 000000) in ENVELOPE (SMS-PP data download), through a PC/SC reader (the
board's USB CCID interface, or a phone-less reader) or the host simulator.

  ota_ram.py [--pcsc [--reader N] | --shell host/euicc_shell.py --state DIR] [keys] COMMAND
    list                                   GET STATUS: applications and load files
    load FILE.ijc|FILE.cap --pkg AID [--hash sha1|sha256|none] [--class AID --instance AID [--c9 HEX]
         [--toolkit HEX] [--access HEX]]   load, and install + make selectable
    delete AID [--related]                 an instance, or a package (with its instances)
    lock AID / unlock AID                  SET STATUS
    resources                              GET DATA FF21
  keys: --aes (default) / --des, --kvn N (2), --kic HEX --kid HEX (the TS.48
        test keys 000102..0F by default; the profile's own SCP80 key set otherwise)

The counter is taken from the clock (tenths of a second, plus one per packet),
so it is higher than the last one the card accepted when runs are a few
seconds apart; the card wants a cryptographic checksum and a higher counter
for RAM.
"""
import argparse
import hashlib
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from euicc_probe import PcscLink, ShellLink  # noqa: E402

TEST_KEY = bytes(range(16))
ISD_TAR = b'\x00\x00\x00'


def tlv(tag, v):
    n = len(v)
    ln = bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])
    return bytes([tag]) + ln + v


def lv(b):
    return bytes([len(b)]) + b


class Scp80:
    def __init__(self, aes, kvn, kic, kid):
        self.aes, self.kvn, self.kic_key, self.kid_key = aes, kvn, kic, kid

    def _cipher(self, key):
        if self.aes:
            from Cryptodome.Cipher import AES
            return AES.new(key, AES.MODE_CBC, bytes(16))
        from Cryptodome.Cipher import DES3
        return DES3.new(key, DES3.MODE_CBC, bytes(8))

    def _cc(self, data):
        if self.aes:
            from Cryptodome.Cipher import AES
            from Cryptodome.Hash import CMAC
            m = CMAC.new(self.kid_key, ciphermod=AES, mac_len=8)
            m.update(data)
            return m.digest()
        return self._cipher(self.kid_key).encrypt(data + bytes(-len(data) % 8))[-8:]

    def kic(self):
        return (self.kvn << 4) | (0x02 if self.aes else 0x05)

    def command(self, script, cntr):
        """CPL || CHL || SPI || KIc || KID || TAR || {CNTR || PCNTR || CC || data}: CC, ciphered, counter
        higher, PoR always, ciphered and with a checksum"""
        spi1, spi2 = 0x16, 0x39 & ~0x20   # PoR in the ENVELOPE response
        bs = 16 if self.aes else 8
        pad = -(6 + 8 + len(script)) % bs
        data = script + bytes(pad)
        head = bytes([21, spi1, spi2, self.kic(), self.kic()]) + ISD_TAR
        cnt = cntr.to_bytes(5, 'big') + bytes([pad])
        cpl = len(head) + len(cnt) + 8 + len(data)
        cc = self._cc(cpl.to_bytes(2, 'big') + head + cnt + data)
        body = self._cipher(self.kic_key).encrypt(cnt + cc + data)
        return cpl.to_bytes(2, 'big') + head + body

    def por(self, d):
        """PoR (in the ENVELOPE response): status, additional data"""
        if d[:3] != b'\x02\x71\x00':
            raise RuntimeError('no PoR: %s' % d.hex())
        r = d[3:]
        rhl = r[2]
        sec = r[6:]
        if rhl > 10:
            sec = self._cipher(self.kic_key).decrypt(sec + bytes(-len(sec) % (16 if self.aes else 8)))
        status = sec[6]
        pad = sec[5]
        data = sec[7 + (rhl - 10):]
        return status, (data[:len(data) - pad] if pad else data)


def envelopes(packet, ref):
    """the packet in SMS-DELIVERs (TS 31.115): one, or concatenated with the CPI in the first"""
    seg = 120
    parts = [packet[i:i + seg] for i in range(0, len(packet), seg)] or [b'']
    if len(parts) > 8:
        raise ValueError('script too long for one secured packet')
    out = []
    for k, part in enumerate(parts, 1):
        udh = (bytes([0x00, 0x03, ref & 0xFF, len(parts), k]) if len(parts) > 1 else b'') + \
            (b'\x70\x00' if k == 1 else b'')
        ud = bytes([len(udh)]) + udh + part
        tpdu = bytes([0x44, 0x04, 0x81, 0x21, 0x43, 0x7F, 0xF6]) + bytes(7) + bytes([len(ud)]) + ud
        env = tlv(0xD1, bytes.fromhex('82028381') + tlv(0x8B, tpdu))
        out.append(bytes([0x80, 0xC2, 0x00, 0x00, len(env)]) + env)
    return out


class Ram:
    def __init__(self, link, scp):
        self.link, self.scp = link, scp
        self.cntr = int(time.time() * 10)   # 5-byte counter, tenths of a second: higher at each run
        self.ref = int(time.time()) & 0xFF

    def transmit(self, apdu):
        """T=0 reader semantics: GET RESPONSE on 61xx; on 6Cxx the last command
        again with that Le, if it was one with Le (a GET RESPONSE here)"""
        cur = apdu
        r = self.link.raw(cur)
        data = b''
        for _ in range(64):
            sw1, sw2 = r[-2], r[-1]
            data += r[:-2]
            if sw1 == 0x61:
                cur = bytes([0x00, 0xC0, 0x00, 0x00, sw2])
            elif sw1 == 0x6C and len(cur) == 5 and cur[4] != sw2:
                cur = cur[:4] + bytes([sw2])
            else:
                return data, sw1 << 8 | sw2
            r = self.link.raw(cur)
        raise RuntimeError('no end to the 61xx / 6Cxx answers')

    def script(self, cmds):
        """the commands in one secured packet: (number executed, last SW, last data)"""
        self.cntr += 1
        self.ref = (self.ref + 1) & 0xFF
        envs = envelopes(self.scp.command(b''.join(cmds), self.cntr), self.ref)
        for e in envs[:-1]:
            d, sw = self.transmit(e)
            if sw != 0x9000:
                raise RuntimeError('segment refused: %04X' % sw)
        d, sw = self.transmit(envs[-1])
        if sw >> 8 == 0x91 or sw == 0x9000 or sw >> 8 in (0x62, 0x63):
            status, data = self.scp.por(d)
        else:
            raise RuntimeError('ENVELOPE: %04X' % sw)
        if status:
            raise RuntimeError('PoR status %02X (%s)' % (status, {0x01: 'RC/CC/DS failed', 0x02: 'counter low',
                                                                  0x03: 'counter high', 0x06: 'ciphering error',
                                                                  0x09: 'TAR unknown', 0x0A: 'insufficient security'
                                                                  }.get(status, '?')))
        return data[0], data[1] << 8 | data[2], data[3:]

    def run(self, cmds, what):
        n, sw, data = self.script(cmds)
        if not (sw in (0x9000, 0x6310) or sw >> 8 == 0x61) or n != len(cmds):
            raise RuntimeError('%s: command %d of %d: %04X' % (what, n, len(cmds), sw))
        return data


def gp(ins, p1, p2, data=None, le=None):
    return bytes([0x80, ins, p1, p2]) + (bytes([len(data)]) + data if data is not None else b'') + \
        (bytes([le]) if le is not None else b'')


def parse_e3(data):
    out, o = [], 0
    while o + 2 <= len(data) and data[o] == 0xE3:
        ln = data[o + 1]
        body, o = data[o + 2:o + 2 + ln], o + 2 + ln
        e, k = {}, 0
        while k + 2 <= len(body):
            t = body[k]
            if t == 0x9F:
                t, k = 0x9F70, k + 1
            ln2 = body[k + 1]
            e.setdefault(t, []).append(body[k + 2:k + 2 + ln2])
            k += 2 + ln2
        out.append(e)
    return out


def cmd_list(ram):
    for p1, title in ((0x40, 'applications'), (0x10, 'load files')):
        print(title + ':')
        p2 = 0x02
        while True:
            # GET STATUS is case 4: its data through a GET RESPONSE in the same script (TS 102 226 5.1)
            n, sw, data = ram.script([gp(0xF2, p1, p2, b'\x4f\x00'), b'\x00\xc0\x00\x00\x00'])
            if sw == 0x6A88:
                break
            for e in parse_e3(data):
                aid = e[0x4F][0].hex().upper()
                lcs = e.get(0x9F70, [b'?'])[0].hex()
                extra = ''
                if 0x84 in e:
                    extra = ' classes ' + ', '.join(m.hex().upper() for m in e[0x84])
                if 0xC4 in e:
                    extra = ' of ' + e[0xC4][0].hex().upper()
                print('  %s  life cycle %s%s' % (aid, lcs, extra))
            if sw != 0x6310:
                break
            p2 = 0x03


def cmd_load(ram, a):
    lf = open(a.file, 'rb').read()
    if a.file.endswith('.cap'):
        import cap2ijc
        lf = cap2ijc.load_file(a.file)
    pkg = bytes.fromhex(a.pkg)
    lfdb = tlv(0xC4, lf)
    blocks = [lfdb[i:i + 200] for i in range(0, len(lfdb), 200)]
    loads = [gp(0xE8, 0x80 if k == len(blocks) - 1 else 0x00, k, b) for k, b in enumerate(blocks)]
    # the Load File Data Block Hash (over the 'C4' value): the card checks it after the last LOAD
    h = hashlib.sha1(lf).digest() if a.hash == 'sha1' else hashlib.sha256(lf).digest() if a.hash == 'sha256' else b''
    batch = [gp(0xE6, 0x02, 0x00, lv(pkg) + b'\x00' + lv(h) + b'\x00\x00')]
    for c in loads:
        if sum(map(len, batch)) + len(c) > 700:
            ram.run(batch, 'LOAD')
            batch = []
        batch.append(c)
    if a.instance:
        ea = b''
        if a.toolkit:
            ea += tlv(0x80, bytes.fromhex(a.toolkit))
        if a.access:
            ea += tlv(0x81, bytes.fromhex(a.access))
        params = tlv(0xC9, bytes.fromhex(a.c9 or '')) + (tlv(0xEA, ea) if ea else b'')
        inst = bytes.fromhex(a.instance)
        cls = bytes.fromhex(a.cls or a.instance)
        batch.append(gp(0xE6, 0x0C, 0x00, lv(pkg) + lv(cls) + lv(inst) + lv(b'\x00') + lv(params) + b'\x00'))
    ram.run(batch, 'LOAD / INSTALL')
    print('loaded %s (%d bytes)%s' % (a.pkg.upper(), len(lf), ', installed ' + a.instance.upper() if a.instance
                                       else ''))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--pcsc', action='store_true')
    ap.add_argument('--reader', type=int, default=0)
    ap.add_argument('--shell')
    ap.add_argument('--state', default='euicc_state')
    ap.add_argument('--des', action='store_true', help='3DES key set (default AES)')
    ap.add_argument('--kvn', type=int, default=None)
    ap.add_argument('--kic', default=None)
    ap.add_argument('--kid', default=None)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('list')
    sub.add_parser('resources')
    p = sub.add_parser('load')
    p.add_argument('file')
    p.add_argument('--pkg', required=True)
    p.add_argument('--class', dest='cls')
    p.add_argument('--hash', choices=('sha1', 'sha256', 'none'), default='sha1',
                   help='Load File Data Block Hash in INSTALL [for load] (default sha1)')
    p.add_argument('--instance')
    p.add_argument('--c9')
    p.add_argument('--toolkit')
    p.add_argument('--access')
    p = sub.add_parser('delete')
    p.add_argument('aid')
    p.add_argument('--related', action='store_true')
    for c in ('lock', 'unlock'):
        sub.add_parser(c).add_argument('aid')
    a = ap.parse_args()
    if a.pcsc and a.shell:
        ap.error('--pcsc and --shell: choose one card')  # a DELETE meant for the simulator would reach the reader
    if a.pcsc:
        link = PcscLink(a.reader)
    elif a.shell:
        link = ShellLink(a.shell, a.state)
        link.reset()
    else:
        ap.error('--pcsc or --shell')
    aes = not a.des
    scp = Scp80(aes, a.kvn if a.kvn is not None else (2 if aes else 1),
                bytes.fromhex(a.kic) if a.kic else TEST_KEY, bytes.fromhex(a.kid) if a.kid else TEST_KEY)
    ram = Ram(link, scp)
    try:
        if a.cmd == 'list':
            cmd_list(ram)
        elif a.cmd == 'resources':
            d = ram.run([gp(0xCA, 0xFF, 0x21, le=0x00)], 'GET DATA')
            v, k, res = d[3:], 0, {}
            while k + 2 <= len(v):
                res[v[k]] = int.from_bytes(v[k + 2:k + 2 + v[k + 1]], 'big')
                k += 2 + v[k + 1]
            print('installed applications %d, free memory %d bytes, free RAM %d bytes' %
                  (res.get(0x81, 0), res.get(0x82, 0), res.get(0x83, 0)))
        elif a.cmd == 'load':
            cmd_load(ram, a)
        elif a.cmd == 'delete':
            ram.run([gp(0xE4, 0x00, 0x80 if a.related else 0x00, tlv(0x4F, bytes.fromhex(a.aid)))], 'DELETE')
            print('deleted', a.aid.upper())
        elif a.cmd in ('lock', 'unlock'):
            ram.run([gp(0xF0, 0x40, 0x83 if a.cmd == 'lock' else 0x07, bytes.fromhex(a.aid))], 'SET STATUS')
            print(a.cmd + 'ed', a.aid.upper())
    except RuntimeError as ex:
        print('error:', ex)
        return 1
    finally:
        link.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
