#!/usr/bin/env python3
"""Run lpac against the host build of the eUICC (euicc_shell).

lpac's "stdio" APDU backend exchanges JSON lines on stdin/stdout.  This
bridge starts lpac with LPAC_APDU=stdio, answers its APDU requests with
euicc_shell and passes everything else (lpac's JSON results) through.
By default HTTP is handled by lpac itself (curl).  With --http-forward the
bridge also serves lpac's stdio HTTP backend and forwards the ES9+ requests
to the given base URL (e.g. osmo-smdpp started with --nossl), so no DNS/TLS
setup is needed for local tests.  With --pcsc lpac talks to a real reader
(e.g. the ESP32-S3's USB CCID interface) through its own PC/SC backend and
the bridge only serves HTTP.

  tools/lpac_bridge.py --shell host/euicc_shell.py --state /tmp/euicc -- chip info
  tools/lpac_bridge.py --http-forward http://127.0.0.1:8000 ... \
      -- profile download -s testsmdpplus1.example.com -m TS48v5_SAIP2.3_NoBERTLV
"""
import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request


class Shell:
    def __init__(self, path, state):
        env = dict(os.environ, EUICC_STATE_DIR=state)
        self.p = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
        self.cmd('RESET')

    def cmd(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        r = self.p.stdout.readline()
        if r == '':
            raise IOError('the card shell exited')  # not an empty answer
        return r.strip()

    def transmit(self, apdu_hex):
        r = bytes.fromhex(self.cmd(apdu_hex))
        if len(r) < 2:
            raise IOError('an answer without status word: %s' % r.hex())
        return r

    def close(self):
        # QUIT has no answer line: the shell just exits
        try:
            self.p.stdin.write('QUIT\n')
            self.p.stdin.close()
        except (BrokenPipeError, OSError, ValueError):
            pass
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()


class CcidShell:
    """The eUICC behind its CCID reader engine: host/ccid_twin.py serves CCID
    messages on a pty (GemPC Twin serial framing); this side acts as the CCID
    host driver, with the same message sequence libccid uses for a T=0 reader
    (IccPowerOn, GetParameters, PPS via XfrBlock, SetParameters, TPDUs)."""

    def __init__(self, twin, state, apdu_level=False):
        import tty
        env = dict(os.environ, EUICC_STATE_DIR=state)
        self.apdu_level = apdu_level  # short APDU level, as the firmware's USB reader
        self.p = subprocess.Popen([twin] + (['--apdu-level'] if apdu_level else []), stdout=subprocess.PIPE,
                                  env=env, text=True)
        line = self.p.stdout.readline()
        assert line.startswith('PTY '), line
        self.fd = os.open(line.split()[1], os.O_RDWR | os.O_NOCTTY)
        tty.setraw(self.fd)
        self.seq = 0
        self.cmd('RESET')

    def _read(self, n):
        b = b''
        while len(b) < n:
            b += os.read(self.fd, n - len(b))
        return b

    def _read_frame(self):
        while self._read(1) != b'\x03':
            pass
        if self._read(1) != b'\x06':
            raise RuntimeError('reader NAK')
        hdr = self._read(10)
        body = self._read(int.from_bytes(hdr[1:5], 'little'))
        lrc = self._read(1)[0]
        x = 0x03 ^ 0x06
        for c in hdr + body:
            x ^= c
        if x != lrc:
            raise RuntimeError('bad LRC')
        return hdr, body

    def xfer(self, mtype, data=b'', b789=b'\x00\x00\x00'):
        msg = bytes([mtype]) + len(data).to_bytes(4, 'little') + bytes([0, self.seq & 0xFF]) + b789 + data
        self.seq += 1
        frame = b'\x03\x06' + msg
        x = 0
        for c in frame:
            x ^= c
        os.write(self.fd, frame + bytes([x]))
        echo, _ = self._read_frame()
        assert echo == msg[:10], 'no echo'
        hdr, body = self._read_frame()
        assert hdr[6] == msg[6], 'bSeq mismatch'
        if hdr[7] & 0x40:
            raise RuntimeError('CCID command 0x%02X failed, bError %02X' % (mtype, hdr[8]))
        return hdr, body

    def cmd(self, line):
        if line == 'RESET':
            _, atr = self.xfer(0x62)                       # PC_to_RDR_IccPowerOn
            hdr, params = self.xfer(0x6C)                  # GetParameters
            assert hdr[0] == 0x82 and hdr[9] == 0x00 and len(params) == 5
            if self.apdu_level:                            # the reader negotiates by itself
                return atr.hex()
            pps = bytes([0xFF, 0x10, atr[2], 0xFF ^ 0x10 ^ atr[2]])
            _, echo = self.xfer(0x6F, pps)                 # PPS through XfrBlock
            assert echo == pps, 'PPS not echoed'
            self.xfer(0x61, bytes([atr[2], 0x00, 0x00, 0x0A, 0x00]))  # SetParameters T=0
            return atr.hex()
        if line in ('FLUSH', 'QUIT'):
            return 'OK'
        _, data = self.xfer(0x6F, bytes.fromhex(line))     # XfrBlock (TPDU)
        return data.hex()

    def transmit(self, apdu_hex):
        return bytes.fromhex(self.cmd(apdu_hex))

    def close(self):
        self.xfer(0x63)                                    # IccPowerOff
        self.p.terminate()
        self.p.wait()


class BleShell:
    """The card over Bluetooth LE: the 9eSIM protocol (tools/nble_client.BleCard)
    or BLE-eSIM / Linklan (tools/linklan_client.py), chosen by --ble-protocol or,
    with 'auto', from the name ("BLE-eSIM" in it means Linklan)."""

    def __init__(self, address, password=None, protocol='auto'):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from nble_client import BleCard
        import linklan_client
        if protocol == 'auto':
            t = linklan_client.BleTransport(address)
            if 'ble-esim' in t.name.lower():
                protocol = 'linklan'
            else:
                t.close()
                protocol = '9esim'
        elif protocol == 'linklan':
            t = linklan_client.BleTransport(address)
        if protocol == 'linklan':
            if not password:
                raise SystemExit('the BLE-eSIM protocol needs --ble-password (see "ble" on the console)')
            self.card = linklan_client.LinklanCard(t)
            self.card.connect(password)
            self.card.close = t.close
        else:
            self.card = BleCard(address)
            self.card.connect(password)

    def cmd(self, line):
        if line in ('RESET', 'FLUSH', 'QUIT'):
            return 'OK'   # one BLE session per bridge run; the card keeps its state
        return self.card.transmit(bytes.fromhex(line)).hex()

    def transmit(self, apdu_hex):
        return self.card.transmit(bytes.fromhex(apdu_hex))

    def close(self):
        self.card.close()


class QemuShell:
    """The firmware in QEMU (console APDU interface; ESP32-S3, or ESP32-C3 for
    the RISC-V build).  flash is used in place, so the eUICC state persists
    between lpac invocations."""

    def __init__(self, flash):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'host', 'tests'))
        from rsp_e2e import QemuCard
        efuse = os.path.join(os.path.dirname(os.path.abspath(flash)), 'qemu_efuse.bin')
        if not os.path.exists(efuse):
            with open(efuse, 'wb') as f:
                f.write(bytes(1024))
        self.q = QemuCard(flash, efuse)
        self.cmd('RESET')

    def cmd(self, line):
        return self.q.cmd(line)

    def transmit(self, apdu_hex):
        return bytes.fromhex(self.q.cmd(apdu_hex))

    def close(self):
        self.q.cmd('FLUSH')
        self.q.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--shell', help='the host card shell (the default backend: host/euicc_shell.py)')
    ap.add_argument('--state', default='euicc_state')
    ap.add_argument('--lpac', default='lpac')
    ap.add_argument('--http-forward', help='serve lpac HTTP via stdio and forward to this base URL')
    ap.add_argument('--qemu', metavar='FLASH_IMAGE', help='talk to the firmware in QEMU instead (ESP32-S3, or ESP32-C3 for the RISC-V build)')
    ap.add_argument('--ccid', metavar='CCID_TWIN', help='go through the CCID reader engine (host/ccid_twin.py)')
    ap.add_argument('--ccid-apdu-level', action='store_true',
                    help='with --ccid: short APDU exchange level (like the firmware) instead of TPDU')
    ap.add_argument('--ble', metavar='ADDRESS', help='talk to the card over Bluetooth LE (9eSIM protocol)')
    ap.add_argument('--ble-password', help='BLE password (9eSIM default: derived from the device name)')
    ap.add_argument('--ble-protocol', choices=('auto', '9esim', 'linklan'), default='auto')
    ap.add_argument('--pcsc', action='store_true',
                    help="use lpac's PC/SC backend (a real reader); only HTTP goes through the bridge")
    ap.add_argument('--debug', action='store_true', help="log lpac's APDU requests and the replies to stderr")
    ap.add_argument('args', nargs=argparse.REMAINDER)
    a = ap.parse_args()
    args = a.args[1:] if a.args and a.args[0] == '--' else a.args

    # one card: two backends at once would send the commands meant for one to the
    # other (a profile deletion for the QEMU image to a real reader, say)
    chosen = [n for n, v in (('--shell', a.shell), ('--pcsc', a.pcsc), ('--ble', a.ble), ('--qemu', a.qemu),
                             ('--ccid', a.ccid)) if v]
    if len(chosen) > 1:
        ap.error('%s: choose one card' % ' and '.join(chosen))
    if a.pcsc:
        card = None
    elif a.ble:
        card = BleShell(a.ble, a.ble_password, a.ble_protocol)
    elif a.qemu:
        card = QemuShell(a.qemu)
    elif a.ccid:
        card = CcidShell(a.ccid, a.state, a.ccid_apdu_level)
    else:
        card = Shell(a.shell or 'host/euicc_shell.py', a.state)
    env = dict(os.environ, LPAC_APDU='pcsc' if a.pcsc else 'stdio')
    if a.http_forward:
        env['LPAC_HTTP'] = 'stdio'
    lp = subprocess.Popen([a.lpac] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)

    def reply(ecode, data=None):
        p = {'ecode': ecode}
        if data is not None:
            p['data'] = data.hex().upper()
        if a.debug:
            sys.stderr.write('bridge <- %s\n' % json.dumps(p))
        lp.stdin.write(json.dumps({'type': 'apdu', 'payload': p}) + '\n')
        lp.stdin.flush()

    for line in lp.stdout:
        try:
            msg = json.loads(line)
        except ValueError:
            sys.stdout.write(line)
            continue
        if msg.get('type') == 'http' and a.http_forward:
            pl = msg['payload']
            u = urllib.parse.urlsplit(pl['url'])
            path = u.path + ('?' + u.query if u.query else '')
            hdrs = dict(h.split(':', 1) for h in pl.get('headers', []) if ':' in h)
            hdrs = {k.strip(): v.strip() for k, v in hdrs.items()}
            req = urllib.request.Request(a.http_forward.rstrip('/') + path, data=bytes.fromhex(pl.get('tx') or ''),
                                         headers=hdrs, method='POST')
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    code, body = r.status, r.read()
            except urllib.error.HTTPError as e:
                code, body = e.code, e.read()
            lp.stdin.write(json.dumps({'type': 'http', 'payload': {'rcode': code, 'rx': body.hex()}}) + '\n')
            lp.stdin.flush()
            continue
        if msg.get('type') != 'apdu' or card is None:
            sys.stdout.write(line)
            sys.stdout.flush()
            continue
        func = msg['payload'].get('func')
        param = msg['payload'].get('param') or ''
        if a.debug:
            sys.stderr.write('lpac -> %s %s\n' % (func, param))
        if func == 'connect':
            card.cmd('RESET')
            reply(0)
        elif func == 'disconnect':
            reply(0)
        elif func == 'logic_channel_open':
            r = card.transmit('0070000001')
            if len(r) != 3 or r[1] != 0x90:
                reply(-1)
                continue
            ch = r[0]
            aid = bytes.fromhex(param)
            c = ch if ch < 4 else 0x40 | (ch - 4)   # CLA of logical channel ch (ISO 7816-4 5.4.1)
            r = card.transmit(bytes([c, 0xA4, 0x04, 0x00, len(aid)]).hex() + param)
            reply(ch if r[-2] in (0x90, 0x61) else -1)
        elif func == 'logic_channel_close':
            ch = int(param, 16) if param else 0
            card.transmit('007080%02X00' % ch)
            reply(0)
        elif func == 'transmit':
            reply(0, card.transmit(param))
        else:
            reply(-1)
    rc = lp.wait()
    if card is not None:
        card.close()
    return rc


if __name__ == '__main__':
    sys.exit(main())
