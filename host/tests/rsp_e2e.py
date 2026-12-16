#!/usr/bin/env python3
"""End-to-end test of the eUICC core through euicc_shell.

Implements an LPA (with lpac's APDU / segmentation behaviour) and a minimal
SM-DP+ (SGP.22 v2 ES9+ logic, using the SGP.26 test DPauth/DPpb keys) in
one process, and checks the complete life cycle:

  download (AuthenticateServer, PrepareDownload, LoadBoundProfilePackage
  with ReplaceSessionKeys), notifications, enable, USIM file access and
  MILENAGE AUTHENTICATE (incl. resynchronisation), disable, delete,
  persistence across restarts and several negative cases.

Requires: python3 with 'cryptography' and 'pycryptodomex'.
usage: rsp_e2e.py <path to euicc_shell> <testdata dir> [--curve NIST|BRP]
"""
import argparse
import glob
import hashlib
import os
import re
import select
import signal
import shutil
import subprocess
import sys
import tempfile
import threading
import time

try:
    from Cryptodome.Cipher import AES
    from Cryptodome.Hash import CMAC
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
    from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
except ImportError as e:  # pragma: no cover
    print('SKIP: %s (pip install cryptography pycryptodomex)' % e)
    sys.exit(77)

ISDR_AID = bytes.fromhex('A0000005591010FFFFFFFF8900000100')
SMDP_ADDRESS = 'testsmdpplus1.example.com'

# ------------------------------------------------------------------ TLV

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
    """returns (tag, value, raw, next_offset)"""
    s = o
    t = b[o]
    o += 1
    if t & 0x1F == 0x1F:
        while True:
            t = (t << 8) | b[o]
            o += 1
            if not b[o - 1] & 0x80:
                break
    l = b[o]
    o += 1
    if l & 0x80:
        n = l & 0x7F
        l = int.from_bytes(b[o:o + n], 'big')
        o += n
    return t, b[o:o + l], b[s:o + l], o + l


def children(v):
    out = []
    o = 0
    while o < len(v):
        t, val, raw, o = parse(v, o)
        out.append((t, val, raw))
    return out


def find(v, tag):
    for t, val, raw in children(v):
        if t == tag:
            return val, raw
    return None, None


def der_uint(tag, n):
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), 'big')
    return tlv(tag, b)

# --------------------------------------------------------- card access

class ConsoleError(RuntimeError):
    pass


# the test applets of the Java Card runtime
JC_APPLETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'testdata', 'javacard')


def jc_applet(name):
    """a test applet's load file (host/testdata/javacard)"""
    with open(os.path.join(JC_APPLETS, name), 'rb') as f:
        return f.read()


class Card:
    def __init__(self, shell, state_dir, log=None):
        env = dict(os.environ, EUICC_STATE_DIR=state_dir, EUICC_LOG=os.environ.get('EUICC_LOG', '1'))
        self.p = subprocess.Popen([shell], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
        self.channel = 0
        self.apdus = 0

    def cmd(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        r = self.p.stdout.readline().strip()
        if not r:
            raise RuntimeError('euicc_shell died')
        return r

    def reset(self):
        self.channel = 0
        return bytes.fromhex(self.cmd('RESET'))

    def javacard(self):
        """the core has the Java Card runtime (applets)"""
        return self.cmd('JAVACARD') == '1'

    def console(self, line):
        """serial-console command (id, prov ...): reply lines; ERR raises"""
        r = self.cmd('CONSOLE ' + line).split('|')
        if r[-1] != 'OK':
            raise ConsoleError(r[-1][4:] if r[-1].startswith('ERR ') else r[-1])
        return r[:-1]

    def transmit(self, apdu: bytes):
        """send like a T=0 PC/SC reader + lpac: follow 61xx / 6Cxx"""
        self.apdus += 1
        cur = apdu
        r = bytes.fromhex(self.cmd(cur.hex()))
        data = b''
        for _ in range(256):
            sw1, sw2 = r[-2], r[-1]
            data += r[:-2]
            if sw1 == 0x61:
                cur = bytes([apdu[0] & 0x03 | 0x80 if apdu[0] & 0x80 else apdu[0] & 0x03, 0xC0, 0, 0, sw2])
            elif sw1 == 0x6C and len(cur) == 5 and cur[4] != sw2:
                cur = cur[:4] + bytes([sw2])  # the last command (one with Le) again
            else:
                return data, (sw1 << 8) | sw2
            r = bytes.fromhex(self.cmd(cur.hex()))
        raise IOError('no end to the 61xx / 6Cxx answers')

    def open_isdr(self):
        if self.channel:
            d, sw = self.transmit(bytes([0x00, 0x70, 0x80, self.channel, 0x00]))
            assert sw == 0x9000 or sw >> 8 == 0x91, 'MANAGE CHANNEL close: %04X' % sw   # 91xx: proactive
            self.channel = 0
        d, sw = self.transmit(bytes.fromhex('0070000001'))
        assert (sw == 0x9000 or sw >> 8 == 0x91) and len(d) == 1, hex(sw)
        self.channel = d[0]
        d, sw = self.transmit(bytes([self.channel, 0xA4, 0x04, 0x00, 16]) + ISDR_AID)
        assert sw == 0x9000 or sw >> 8 == 0x91, hex(sw)

    def es10(self, req: bytes, mss=120):
        """STORE DATA in blocks of `mss` bytes like lpac"""
        out = b''
        blk = 0
        off = 0
        while off < len(req):
            chunk = req[off:off + mss]
            off += len(chunk)
            p1 = 0x91 if off >= len(req) else 0x11
            d, sw = self.transmit(bytes([0x80 | self.channel, 0xE2, p1, blk, len(chunk)]) + chunk)
            if sw >> 8 not in (0x90, 0x91):
                raise RuntimeError('STORE DATA failed: %04X' % sw)
            out += d
            blk += 1
        return out

    def close(self):
        try:
            self.cmd('QUIT')
        except Exception:
            pass
        self.p.wait(timeout=10)

    def power_loss(self):
        """the card loses power now: nothing written back after the last command"""
        self.p.kill()
        self.p.wait()

def _die_with_parent():
    # QEMU is stopped with this process, also when a timeout kills it (Linux prctl PR_SET_PDEATHSIG)
    try:
        import ctypes
        ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGTERM)
    except Exception:
        pass


# The chips of the firmware images (the image header's chip ID, ESP-IDF
# esp_chip_id_t) that Espressif's QEMU emulates: the machine, the QEMU binary, the
# environment variable that may name it, and the machine's extra options.
QEMU_CHIPS = {
    9: ('esp32s3', 'qemu-system-xtensa', 'QEMU', ['-m', '32M']),
    5: ('esp32c3', 'qemu-system-riscv32', 'QEMU_RISCV32', []),
}
ESP_CHIP_C6 = 13


def qemu_chip(flash):
    """The QEMU machine of a merged flash image (from its bootloader's image
    header: magic 0xE9, the chip ID at offset 12) and the QEMU binary to run it:
    $QEMU (Xtensa) / $QEMU_RISCV32, else the newest Espressif QEMU of ESP-IDF's
    tools ($IDF_TOOLS_PATH, default ~/.espressif; idf_tools.py install qemu-xtensa
    qemu-riscv32), else the one in PATH (a distribution's QEMU has no ESP32 machines)."""
    with open(flash, 'rb') as f:
        header = f.read(16)
    if len(header) < 16 or header[0] != 0xE9:
        raise RuntimeError('%s: no ESP image header at offset 0 (not a merged flash image)' % flash)
    chip_id = int.from_bytes(header[12:14], 'little')
    if chip_id == ESP_CHIP_C6:
        raise RuntimeError("Espressif's QEMU has no ESP32-C6 machine: run the RISC-V firmware as an "
                           'ESP32-C3 build (firmware/esp32/esp32c3, cargo build --release --features qemu)')
    if chip_id not in QEMU_CHIPS:
        raise RuntimeError('%s: chip ID %d, which QEMU does not emulate' % (flash, chip_id))
    machine, prog, env, extra = QEMU_CHIPS[chip_id]
    binary = os.environ.get(env)
    if not binary:
        tools = os.environ.get('IDF_TOOLS_PATH') or os.path.expanduser('~/.espressif')
        found = glob.glob(os.path.join(tools, 'tools', prog.replace('-system', ''), '*', 'qemu', 'bin', prog))
        # the newest version: esp_develop_10.0.0_... after esp_develop_9.2.2_...
        newest = max(found, key=lambda p: [int(n) for n in re.findall(r'\d+', p.split(os.sep)[-4])], default=None)
        binary = newest or prog
    return machine, binary, extra


class QemuCard(Card):
    """The real firmware (ESP32-S3, or the RISC-V build as an ESP32-C3) running
    in Espressif QEMU, driven through its console APDU commands
    (apdu/cardreset/flush -> 'R:<hex>').  The flash image persists, so a new
    QemuCard is a real reboot."""
    # the console is up within seconds of the boot; a start-up hang fails the run
    BOOT_TIMEOUT = 120
    EXITED = 'QEMU exited'

    def __init__(self, flash, efuse):
        self.channel = 0
        self.apdus = 0
        self.traced = []   # the trace's T: lines seen ("trace usb on")
        machine, binary, extra = qemu_chip(flash)
        args = [binary, '-M', machine] + extra + [
                '-drive', 'file=%s,if=mtd,format=raw' % flash,
                '-drive', 'file=%s,if=none,format=raw,id=efuse' % efuse,
                '-global', 'driver=nvram.%s.efuse,property=drive,value=efuse' % machine,
                '-global', 'driver=timer.%s.timg,property=wdt_disable,value=true' % machine,
                '-nographic', '-serial', 'stdio', '-monitor', 'none']
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  preexec_fn=_die_with_parent)
        self.log = open(os.environ.get('EUICC_QEMU_LOG') or flash + '.log', 'ab')   # all QEMU output
        self.wait_console()

    def wait_console(self):
        """the boot, up to the console (a crash or a hang on the way fails the run)"""
        boot_end = time.time() + self.BOOT_TIMEOUT
        while True:  # wait for the console
            if not select.select([self.p.stdout], [], [], max(0.0, boot_end - time.time()))[0]:
                self.p.kill()
                raise RuntimeError('no console within %d s (the firmware hangs at start-up)' % self.BOOT_TIMEOUT)
            l = self.p.stdout.readline()
            if not l:
                raise RuntimeError(self.EXITED)
            self.log.write(l)
            if b'Guru Meditation' in l or b'abort()' in l or b'stack overflow' in l or b'panicked at' in l:
                raise RuntimeError('firmware crashed: %r' % l)
            if b'console:' in l:
                break
        # app_main's last log line (ESP-IDF's "Returned from app_main()") follows: a command
        # sent before it gets its 'R:' reply cut by that line
        end = time.time() + 5
        while time.time() < end:
            if not select.select([self.p.stdout], [], [], max(0.0, end - time.time()))[0]:
                break
            l = self.p.stdout.readline()
            if not l:
                raise RuntimeError(self.EXITED)
            self.log.write(l)
            if b'Returned from app_main' in l:
                break


    LOG_LINE = re.compile(r'^(\x1b\[[0-9;]*m)?[IWEDV] \(\d+\)')

    def console(self, line):
        self.p.stdin.write(line.encode() + b'\n')
        self.p.stdin.flush()
        out = []
        echo = line.strip()   # the console echoes the line first
        while True:
            l = self.p.stdout.readline()
            if not l:
                raise RuntimeError(self.EXITED)
            self.log.write(l)
            t = l.decode('utf-8', 'replace').strip()
            if not t or self.LOG_LINE.match(t):
                continue
            if t.startswith('T:'):
                self.traced.append(t)
                continue
            if echo is not None and t == echo:
                echo = None
                continue
            if t == 'OK':
                return out
            if t.startswith('ERR '):
                raise ConsoleError(t[4:])
            out.append(t)

    def cmd(self, line):
        if line == 'RESET':
            line = 'cardreset'
        elif line == 'FLUSH':
            line = 'flush'
        elif line == 'QUIT':
            return 'OK'
        else:
            line = 'apdu ' + line
        self.p.stdin.write(line.encode() + b'\n')
        self.p.stdin.flush()
        while True:
            l = self.p.stdout.readline()
            if not l:
                raise RuntimeError(self.EXITED)
            self.log.write(l)
            if (b'Guru Meditation' in l or b'abort()' in l or b'Backtrace' in l
                    or b'stack overflow' in l or b'panicked at' in l):
                raise RuntimeError('firmware crashed: %r' % l)
            l = l.strip()
            if l.startswith(b'T:'):
                self.traced.append(l.decode())
                continue
            if l.startswith(b'R:'):
                r = l[2:].decode()
                if r == 'BUSY':
                    raise RuntimeError('card session active')
                return r

    def javacard(self):
        """the firmware was built with the Java Card runtime: freeEUICC's rjcvm/ submodule was
        there (and FREEEUICC_NO_JAVACARD not set), as for this test"""
        return os.path.isfile(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'freeEUICC', 'rjcvm',
                                           'src', 'jc', 'mod.rs')) and not os.environ.get('FREEEUICC_NO_JAVACARD')

    def close(self):
        try:   # into the log: heap and the card task's stack use since this boot
            self.p.stdin.write(b'status\n')
            self.p.stdin.flush()
            time.sleep(1.5)
        except Exception:
            pass
        self.p.terminate()
        self.p.wait(timeout=10)
        try:
            self.log.write(self.p.stdout.read() or b'')
        except Exception:
            pass
        self.log.close()


class BoardCard(QemuCard):
    """The firmware on a board, driven through its console as QemuCard drives QEMU's:
    `command` (a shell command, e.g. tools/serial_pipe.py PORT --reset --reset-at-eof,
    or that over ssh on the machine the board is plugged into) restarts the board and
    connects its standard input and output to the console.  Closing or killing it
    restarts the board again (--reset-at-eof): a power loss.  The board keeps its
    flash, so a new BoardCard is a real reboot; flash it pristine before a run."""
    EXITED = 'the board console closed'

    def __init__(self, command, log):
        self.channel = 0
        self.apdus = 0
        self.traced = []
        self.p = subprocess.Popen(command, shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  preexec_fn=_die_with_parent)
        self.log = open(log, 'ab')   # all console output
        self.wait_console()

    def wait_console(self):
        """the boot, up to a console that answers: app_main's end, or an answer to 'id'
        (sent every few seconds: a USB Serial/JTAG port that drops for a moment while
        the chip starts loses the boot lines; a crash on the way fails the run)"""
        end = time.time() + self.BOOT_TIMEOUT
        probe = time.time() + 4
        # a line begun but never ended would hold readline() past the timeout: the pipe
        # is stopped then, which ends it
        hung = threading.Timer(self.BOOT_TIMEOUT + 10, self.p.kill)
        hung.daemon = True
        hung.start()
        try:
            self._wait_console(end, probe)
        finally:
            hung.cancel()

    def _wait_console(self, end, probe):
        while time.time() < end:
            if select.select([self.p.stdout], [], [], 0.5)[0]:
                l = self.p.stdout.readline()
                if not l:
                    raise RuntimeError(self.EXITED if time.time() < end
                                       else 'no whole console line within %d s' % self.BOOT_TIMEOUT)
                self.log.write(l)
                if b'Guru Meditation' in l or b'abort()' in l or b'stack overflow' in l or b'panicked at' in l:
                    raise RuntimeError('firmware crashed: %r' % l)
                if b'Returned from app_main' in l or l.strip() == b'OK':
                    return
            if time.time() > probe:
                self.p.stdin.write(b'id\n')
                self.p.stdin.flush()
                probe = time.time() + 4
        raise RuntimeError('no console within %d s (the firmware hangs at start-up)' % self.BOOT_TIMEOUT)

    # the card writes its files back 3 s after a change (the core's FLUSH_DELAY_MS): a
    # power loss must come sooner to show that what it keeps is kept without that
    POWER_LOSS_MAX = 2.5

    def power_loss(self):
        """the end of the pipe's input: it restarts the board at once (--reset-at-eof) and
        exits.  (Not a signal to ssh: the remote end then held the port for seconds.)  The
        pipe must exit without an error, and soon: else the board may have written its
        files back first, and the test would prove nothing."""
        start = time.monotonic()
        self.p.stdin.close()
        try:
            rc = self.p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
            raise RuntimeError('power loss: the serial pipe did not end (no reset)')
        took = time.monotonic() - start
        if rc != 0:
            raise RuntimeError('power loss: the serial pipe failed (exit %d): no reset' % rc)
        if took > self.POWER_LOSS_MAX:
            raise RuntimeError('power loss: the reset took %.1f s, the write-back may have come first' % took)

    def close(self):
        """as QemuCard's, but the pipe ends by the end of its input: it restarts the board
        and exits (over ssh too, unlike a signal), before the next BoardCard opens the port"""
        try:
            self.p.stdin.write(b'status\n')
            self.p.stdin.flush()
            time.sleep(1.5)
            self.p.stdin.close()
            self.p.wait(timeout=20)
        except Exception:
            self.p.kill()
            self.p.wait()
        try:
            self.log.write(self.p.stdout.read() or b'')
        except Exception:
            pass
        self.log.close()


# ------------------------------------------------------------- crypto

def sig_raw(der_sig, curve_bytes=32):
    r, s = decode_dss_signature(der_sig)
    return r.to_bytes(curve_bytes, 'big') + s.to_bytes(curve_bytes, 'big')


def verify_raw(pub, sig, data):
    r = int.from_bytes(sig[:32], 'big')
    s = int.from_bytes(sig[32:], 'big')
    pub.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))


def verify_cert_signed_by(cert, issuer):
    issuer.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))


class Bsp:
    """SGP.22 BSP (SCP03t) protection, SM-DP+ side"""

    def __init__(self, s_enc, s_mac, mcv):
        self.s_enc, self.s_mac, self.mcv = s_enc, s_mac, mcv
        self.block = 1

    @classmethod
    def from_shared_secret(cls, z, host_id, eid):
        info = bytes([0x88, 0x10]) + enc_len(len(host_id)) + host_id + enc_len(len(eid)) + eid
        out = X963KDF(algorithm=hashes.SHA256(), length=48, sharedinfo=info).derive(z)
        return cls(out[16:32], out[32:48], out[0:16])

    def _mac(self, tag, payload):
        tl = bytes([tag]) + enc_len(len(payload) + 8)
        c = CMAC.new(self.s_mac, ciphermod=AES)
        c.update(self.mcv + tl + payload)
        full = c.digest()
        self.mcv = full
        return tl + payload + full[:8]

    def encrypt_one(self, tag, pt):
        icv = AES.new(self.s_enc, AES.MODE_ECB).encrypt(self.block.to_bytes(16, 'big'))
        self.block += 1
        padded = pt + b'\x80'
        padded += b'\x00' * (-len(padded) % 16)
        ct = AES.new(self.s_enc, AES.MODE_CBC, icv).encrypt(padded)
        return self._mac(tag, ct)

    def mac_one(self, tag, pt):
        self.block += 1
        return self._mac(tag, pt)

    def segments(self, tag, data, encrypt, size=1008):
        out = []
        for i in range(0, len(data), size):
            chunk = data[i:i + size]
            out.append(self.encrypt_one(tag, chunk) if encrypt else self.mac_one(tag, chunk))
        return out

# ------------------------------------------------------------ MILENAGE

def milenage(k, opc, rand, sqn, amf):
    E = lambda x: AES.new(k, AES.MODE_ECB).encrypt(x)
    xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))
    rot = lambda x, r: x[r // 8:] + x[:r // 8]
    temp = E(xor(rand, opc))
    in1 = sqn + amf + sqn + amf
    out1 = xor(E(xor(temp, rot(xor(in1, opc), 64))), opc)
    c = lambda n: bytes(15) + bytes([n])
    out2 = xor(E(xor(rot(xor(temp, opc), 0), c(1))), opc)
    out3 = xor(E(xor(rot(xor(temp, opc), 32), c(2))), opc)
    out4 = xor(E(xor(rot(xor(temp, opc), 64), c(4))), opc)
    out5 = xor(E(xor(rot(xor(temp, opc), 96), c(8))), opc)
    return dict(mac_a=out1[:8], mac_s=out1[8:], res=out2[8:], ak=out2[:6], ck=out3, ik=out4, ak_s=out5[:6])

# ----------------------------------------------------------- SM-DP+

class SmDp:
    def __init__(self, testdata, curve):
        d = os.path.join(testdata, 'smdp')
        load_cert = lambda n: x509.load_der_x509_certificate(open(os.path.join(d, n), 'rb').read())
        load_key = lambda n: serialization.load_pem_private_key(open(os.path.join(d, n), 'rb').read(), None)
        self.auth_cert = load_cert('CERT_S_SM_DPauth_ECDSA_%s.der' % curve)
        self.auth_key = load_key('SK_S_SM_DPauth_ECDSA_%s.pem' % curve)
        self.pb_cert = load_cert('CERT_S_SM_DPpb_ECDSA_%s.der' % curve)
        self.pb_key = load_key('SK_S_SM_DPpb_ECDSA_%s.pem' % curve)
        self.ci_ski = self.auth_cert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier).value.key_identifier
        self.curve = self.pb_key.curve
        self.tids = set()

    def sign_auth(self, data):
        return sig_raw(self.auth_key.sign(data, ec.ECDSA(hashes.SHA256())))

    def sign_pb(self, data):
        return sig_raw(self.pb_key.sign(data, ec.ECDSA(hashes.SHA256())))

    def initiate_authentication(self, euicc_challenge, euicc_info1):
        info1_val, _ = parse(euicc_info1)[1], None
        ver = find(parse(euicc_info1)[1], 0xA9)[0]
        skis = [v for t, v, r in children(ver)]
        assert self.ci_ski in skis, 'eUICC does not support CI'
        self.tid = os.urandom(16)
        self.tids.add(self.tid)
        self.server_challenge = os.urandom(16)
        ss1 = tlv(0x30, tlv(0x80, self.tid) + tlv(0x81, euicc_challenge) +
                  tlv(0x83, SMDP_ADDRESS.encode()) + tlv(0x84, self.server_challenge))
        return ss1, self.sign_auth(ss1)

    def authenticate_client(self, auth_resp, upp):
        t, v, raw, _ = parse(auth_resp)
        assert t == 0xBF38
        t, ok, _, _ = parse(v)
        if t != 0xA0:
            raise RuntimeError('AuthenticateServer error: %s' % v.hex())
        kids = children(ok)
        es1_raw = kids[0][2]
        sig1 = kids[1][1]
        euicc_cert = x509.load_der_x509_certificate(kids[2][2])
        eum_cert = x509.load_der_x509_certificate(kids[3][2])
        ci = None
        verify_cert_signed_by(euicc_cert, eum_cert)
        verify_raw(euicc_cert.public_key(), sig1, es1_raw)
        es1 = kids[0][1]
        assert find(es1, 0x84)[0] == self.server_challenge
        assert find(es1, 0x80)[0] == self.tid
        self.eid = bytes.fromhex(euicc_cert.subject.get_attributes_for_oid(x509.NameOID.SERIAL_NUMBER)[0].value)
        self.euicc_cert = euicc_cert
        self.euicc_sig1 = sig1
        # metadata from the profile header
        hdr_t, hdr, _, _ = parse(upp)
        iccid_plain = find(hdr, 0x83)[0]
        self.iccid = bytes(((b << 4) | (b >> 4)) & 0xFF for b in iccid_plain)
        nci = tlv(0x30, tlv(0x80, b'\x07\x80') + tlv(0x81, SMDP_ADDRESS.encode())) + \
            tlv(0x30, tlv(0x80, b'\x04\x70') + tlv(0x81, SMDP_ADDRESS.encode()))
        self.metadata = tlv(0xBF25, tlv(0x5A, self.iccid) + tlv(0x91, b'Test SPN') + tlv(0x92, b'TS.48 test') +
                            tlv(0x95, b'\x02') + tlv(0xB6, nci) + getattr(self, 'extra_metadata', b''))
        ss2 = tlv(0x30, tlv(0x80, self.tid) + tlv(0x01, b'\x00'))
        self.smdp_sig2 = tlv(0x5F37, self.sign_pb(ss2 + tlv(0x5F37, sig1)))
        pb_der = self.pb_cert.public_bytes(serialization.Encoding.DER)
        return tlv(0xBF21, ss2 + self.smdp_sig2 + pb_der)

    def get_bpp(self, prep_resp, upp, tamper=None):
        t, v, _, _ = parse(prep_resp)
        t, ok, _, _ = parse(v)
        if t != 0xA0:
            raise RuntimeError('PrepareDownload error: %s' % v.hex())
        kids = children(ok)
        es2, es2_raw = kids[0][1], kids[0][2]
        sig2 = kids[1][1]
        verify_raw(self.euicc_cert.public_key(), sig2, es2_raw + self.smdp_sig2)
        assert find(es2, 0x80)[0] == self.tid
        euicc_otpk = find(es2, 0x5F49)[0]
        ot = ec.generate_private_key(self.curve)
        smdp_otpk = ot.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        z = ot.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(self.curve, euicc_otpk))
        host_id = b'esp32-e2e'
        bsp = Bsp.from_shared_secret(z, host_id, self.eid)
        signed = tlv(0x82, b'\x01') + tlv(0x80, self.tid) + \
            tlv(0xA6, tlv(0x80, b'\x88') + tlv(0x81, b'\x10') + tlv(0x84, host_id)) + tlv(0x5F49, smdp_otpk)
        isc = tlv(0xBF23, signed + tlv(0x5F37, self.sign_pb(signed + tlv(0x5F49, euicc_otpk))))
        seq87 = bsp.segments(0x87, tlv(0xBF24, b''), True)
        seq88 = bsp.segments(0x88, self.metadata, False)
        ppk_enc, ppk_mac, ppk_mcv = os.urandom(16), os.urandom(16), os.urandom(16)
        rsk = tlv(0xBF26, tlv(0x80, ppk_mcv) + tlv(0x81, ppk_enc) + tlv(0x82, ppk_mac))
        seq87b = bsp.segments(0x87, rsk, True)
        ppp = Bsp(ppk_enc, ppk_mac, ppk_mcv)
        seq86 = ppp.segments(0x86, upp, True)
        if tamper == 'mac':
            s = bytearray(seq86[1])
            s[-1] ^= 1
            seq86[1] = bytes(s)
        if tamper == 'sig':
            isc = bytearray(isc)
            isc[-5] ^= 1
            isc = bytes(isc)
        body = isc + tlv(0xA0, b''.join(seq87)) + tlv(0xA1, b''.join(seq88)) + \
            tlv(0xA2, b''.join(seq87b)) + tlv(0xA3, b''.join(seq86))
        return tlv(0xBF36, body)

    def verify_pir(self, pir):
        t, v, _, _ = parse(pir)
        assert t == 0xBF37
        pird_v, pird_raw = find(v, 0xBF27)
        sig = find(v, 0x5F37)[0]
        verify_raw(self.euicc_cert.public_key(), sig, pird_raw)
        assert find(pird_v, 0x80)[0] in self.tids
        fr = find(pird_v, 0xA2)[0]
        return parse(fr)[0], parse(fr)[1]

# --------------------------------------------------------------- LPA

def load_bpp(card, bpp):
    """segment like lpac"""
    t, v, raw, _ = parse(bpp)
    hdr_len = len(raw) - len(v)
    segs = []
    kids = children(v)
    segs.append(raw[:hdr_len] + kids[0][2])        # BF36 header + BF23
    for tag, val, r in kids[1:]:
        if tag in (0xA0, 0xA2):
            segs.append(r)
        else:                                       # A1 / A3: header, then children
            segs.append(r[:len(r) - len(val)])
            segs += [c[2] for c in children(val)]
    result = b''
    for s in segs:
        resp = card.es10(s)
        if resp:
            result = resp
            break
    return result


def download(card, dp, upp, tamper=None, expect_auth_error=None):
    card.open_isdr()
    info1 = card.es10(tlv(0xBF20, b''))
    chal = find(parse(card.es10(tlv(0xBF2E, b'')))[1], 0x80)[0]
    assert len(chal) == 16
    ss1, sig1 = dp.initiate_authentication(chal, info1)
    if tamper == 'server_sig':
        sig1 = bytes([sig1[0] ^ 1]) + sig1[1:]
    if tamper == 'challenge':
        card.es10(tlv(0xBF2E, b''))   # new challenge invalidates the one signed
    ctx = tlv(0xA0, tlv(0x80, b'TS48') + tlv(0xA1, tlv(0x80, bytes(8)) + tlv(0xA1, b'')))
    req = tlv(0xBF38, ss1 + tlv(0x5F37, sig1) + tlv(0x04, dp.ci_ski) +
              dp.auth_cert.public_bytes(serialization.Encoding.DER) + ctx)
    auth = card.es10(req)
    if expect_auth_error is not None:
        t, v, _, _ = parse(auth)
        et, ev, _, _ = parse(v)
        assert et == 0xA1, 'expected AuthenticateResponseError'
        code = int.from_bytes(find(ev, 0x02)[0], 'big')
        assert code == expect_auth_error, 'error %d, expected %d' % (code, expect_auth_error)
        return None
    prep_req = dp.authenticate_client(auth, upp)
    if tamper == 'prep_sig':
        # invalid smdpSignature2 -> invalidSignature(2); the session is over, so even the
        # correct request afterwards gets noSession(4) (SGP.22 5.7.5)
        i = prep_req.rfind(b'\x5f\x37\x40')
        bad = prep_req[:i + 3] + bytes([prep_req[i + 3] ^ 1]) + prep_req[i + 4:]
        for req, want in ((bad, 2), (prep_req, 4)):
            t, v, _, _ = parse(card.es10(req))
            et, ev, _, _ = parse(v)
            assert et == 0xA1 and int.from_bytes(find(ev, 0x02)[0], 'big') == want, (et, ev.hex(), want)
        return None
    prep = card.es10(prep_req)
    bpp = dp.get_bpp(prep, upp, tamper=tamper)
    pir = load_bpp(card, bpp)
    return dp.verify_pir(pir), pir


def list_profiles(card):
    r = card.es10(tlv(0xBF2D, tlv(0x5C, bytes.fromhex('5A4F9F70909192959F70'))))
    t, v, _, _ = parse(r)
    lt, lv, _, _ = parse(v)
    out = []
    for t, e, _ in children(lv):
        out.append({hex(k): val for k, val, _ in children(e)})
    return out


def notifications(card):
    r = card.es10(tlv(0xBF28, b''))
    t, v, _, _ = parse(r)
    lt, lv, _, _ = parse(v)
    res = []
    for t, md, _ in children(lv):
        res.append((int.from_bytes(find(md, 0x80)[0], 'big'), find(md, 0x81)[0]))
    return res


def handle_notifications(card, dp, eum_and_ci_check=True):
    """retrieve + verify + remove all pending notifications (like lpac notification process)"""
    seen = []
    for seq, ev in notifications(card):
        r = card.es10(tlv(0xBF2B, tlv(0xA0, der_uint(0x80, seq))))
        t, v, _, _ = parse(r)
        lt, lv, _, _ = parse(v)
        assert lt == 0xA0, 'retrieve failed'
        (pt, pv, praw), = children(lv)
        if pt == 0xBF37:
            dp.verify_pir(praw)
            kind = 'install'
        else:
            kids = children(pv)
            ec_ = x509.load_der_x509_certificate(kids[2][2])
            em = x509.load_der_x509_certificate(kids[3][2])
            verify_cert_signed_by(ec_, em)
            verify_raw(ec_.public_key(), kids[1][1], kids[0][2])
            kind = {b'\x06\x40': 'enable', b'\x05\x20': 'disable', b'\x04\x10': 'delete'}.get(
                find(kids[0][1], 0x81)[0], '?')
        r = card.es10(tlv(0xBF30, der_uint(0x80, seq)))
        assert find(parse(r)[1], 0x80)[0] == b'\x00'
        seen.append(kind)
    return seen


def handle_notifications_raw(card, send):
    """retrieve all pending notifications, hand them to send(), remove them"""
    n = 0
    for seq, ev in notifications(card):
        r = card.es10(tlv(0xBF2B, tlv(0xA0, der_uint(0x80, seq))))
        lt, lv, _, _ = parse(parse(r)[1])
        assert lt == 0xA0, 'retrieve failed'
        (pt, pv, praw), = children(lv)
        send(praw)
        r = card.es10(tlv(0xBF30, der_uint(0x80, seq)))
        assert find(parse(r)[1], 0x80)[0] == b'\x00'
        n += 1
    return n


def get_aka(upp):
    o = 0
    while o < len(upp):
        t, v, raw, o = parse(upp, o)
        if t == 0xA4:
            ap = find(find(v, 0xA1)[0], 0xA1)[0]
            return find(ap, 0x80)[0][0], find(ap, 0x82)[0], find(ap, 0x83)[0]
    raise RuntimeError('no AKA PE')


def make_milenage_variant(upp, k, opc):
    """Derive a second profile: new ICCID, AKA PEs switched to MILENAGE."""
    return make_aka_variant(upp, tlv(0x80, b'\x01') + tlv(0x81, b'\x00') + tlv(0x82, k) + tlv(0x83, opc), 0x11)


def make_aka_variant(upp, algo_param, iccid_xor, extra=b''):
    """Derive a profile: ICCID digits changed, AKA PEs with the given AlgoParameter contents
    (extra: sqnOptions, sqnDelta, ... after the algoConfiguration)"""
    hdr_t, hdr, hdr_raw, _ = parse(upp)
    old_plain = find(hdr, 0x83)[0]
    new_plain = old_plain[:8] + bytes([old_plain[8] ^ iccid_xor, old_plain[9]])
    swap = lambda b: bytes(((x << 4) | (x >> 4)) & 0xFF for x in b)
    out = b''
    o = 0
    while o < len(upp):
        t, v, raw, o = parse(upp, o)
        if t == 0xA4:
            hdr_pe = find(v, 0xA0)[1]
            algo = tlv(0xA1, tlv(0xA1, algo_param))
            raw = tlv(0xA4, hdr_pe + algo + extra)
        out += raw
    out = out.replace(old_plain, new_plain).replace(swap(old_plain), swap(new_plain))
    return out


def test_algo(k, rand, sqn, amf):
    """3GPP TS 34.108 8.1.2 test algorithm"""
    x = bytes(a ^ b for a, b in zip(k, rand))
    return dict(mac_a=bytes(a ^ b for a, b in zip(x[:8], sqn + amf)), res=x, ck=x[1:] + x[:1],
                ik=x[2:] + x[:2], ak=x[3:9])


def select_usim(card):
    card.transmit(bytes.fromhex('00A40004023F00'))   # EF.DIR is not reachable by FID from an ADF
    d, sw = card.transmit(bytes.fromhex('00A40004022F00'))
    assert sw == 0x9000, hex(sw)
    d, sw = card.transmit(bytes.fromhex('00B2010400'))
    assert sw == 0x9000 and d[0] == 0x61
    aid = find(d[2:2 + d[1]], 0x4F)[0]
    assert aid[:7] == bytes.fromhex('A0000000871002'), aid.hex()
    d, sw = card.transmit(bytes([0x00, 0xA4, 0x04, 0x04, len(aid)]) + aid)
    assert sw == 0x9000 and d[0] == 0x62
    return aid


def authenticate(card, rand, autn):
    return card.transmit(bytes.fromhex('0088008122') + b'\x10' + rand + b'\x10' + autn)


def usim_tests(card, upp, iccid):
    """phone-like access on the basic channel"""
    d, sw = card.transmit(bytes.fromhex('00A40004023F00'))
    assert sw == 0x9000 and d[0] == 0x62
    d, sw = card.transmit(bytes.fromhex('00A40004022FE2'))
    assert sw == 0x9000
    d, sw = card.transmit(bytes.fromhex('00B000000A'))
    assert sw == 0x9000 and d == iccid, d.hex()
    select_usim(card)
    d, sw = card.transmit(bytes.fromhex('00A40004026F07'))
    assert sw == 0x9000
    imsi, sw = card.transmit(bytes.fromhex('00B0000009'))
    assert sw == 0x9000 and len(imsi) == 9
    # UPDATE + READ BINARY (EF.LOCI)
    d, sw = card.transmit(bytes.fromhex('00A40004026F7E'))
    assert sw == 0x9000
    loci = bytes.fromhex('11223344556677889900AA')
    d, sw = card.transmit(bytes.fromhex('00D600000B') + loci)
    assert sw == 0x9000
    d, sw = card.transmit(bytes.fromhex('00B000000B'))
    assert d == loci
    # READ BINARY by SFI (EF.AD, SFI 03)
    d, sw = card.transmit(bytes.fromhex('00B0830000'))
    assert sw == 0x9000 and len(d) >= 3
    d, sw = card.transmit(bytes.fromhex('0020000100'))
    assert sw == 0x9000 or (sw & 0xFFF0) == 0x63C0, hex(sw)
    d, sw = card.transmit(bytes.fromhex('80F2000000'))
    assert sw == 0x9000 and d[0] == 0x62

    algo, k, opc = get_aka(upp)
    rand = os.urandom(16)
    sqn = (0x20 << 5 | 3).to_bytes(6, 'big')
    amf = b'\x80\x00'
    if algo == 1:
        m = milenage(k, opc, rand, sqn, amf)
        res_len = 8
    else:
        m = test_algo(k, rand, sqn, amf)
        res_len = 16
    autn = bytes(a ^ b for a, b in zip(sqn, m['ak'])) + amf + m['mac_a']
    d, sw = authenticate(card, rand, autn)
    assert sw == 0x9000 and d[0] == 0xDB, (hex(sw), d.hex())
    assert d[1] == res_len and d[2:2 + res_len] == m['res'][:res_len]
    o = 2 + res_len
    assert d[o] == 16 and d[o + 1:o + 17] == m['ck'] and d[o + 17] == 16 and d[o + 18:o + 34] == m['ik']
    if algo == 1:
        # replay -> synchronisation failure (AUTS)
        d, sw = authenticate(card, rand, autn)
        assert sw == 0x9000 and d[0] == 0xDC and d[1] == 14, d.hex()
        sqn_ms = bytes(a ^ b for a, b in zip(d[2:8], m['ak_s']))
        assert sqn_ms == sqn
        assert d[8:16] == milenage(k, opc, rand, sqn_ms, b'\x00\x00')['mac_s']
        # a higher SQN is accepted again
        sqn2 = (0x21 << 5 | 3).to_bytes(6, 'big')
        m2 = milenage(k, opc, rand, sqn2, amf)
        d, sw = authenticate(card, rand, bytes(a ^ b for a, b in zip(sqn2, m2['ak'])) + amf + m2['mac_a'])
        assert sw == 0x9000 and d[0] == 0xDB
    # bad MAC
    bad = autn[:-1] + bytes([autn[-1] ^ 1])
    d, sw = authenticate(card, rand, bad)
    assert sw == 0x9862, hex(sw)
    # GSM context
    d, sw = card.transmit(bytes.fromhex('0088008011') + b'\x10' + rand)
    assert sw == 0x9000 and d[0] == 4 and d[5] == 8
    return imsi, ('MILENAGE' if algo == 1 else 'test algorithm')


def terminal_profile(card, tp=bytes.fromhex('FFFFFFFF7F9F00DFFF00')):
    """TERMINAL PROFILE as a phone sends it; fetch and acknowledge the SET UP
    MENU (SIM Toolkit menu) that follows.  Returns the final status word."""
    d, sw = card.transmit(bytes([0x80, 0x10, 0x00, 0x00, len(tp)]) + tp)
    if sw >> 8 == 0x91:
        d, sw2 = card.transmit(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
        o = 3 if d[1] == 0x81 else 2
        assert sw2 == 0x9000 and d[0] == 0xD0 and d[o:o + 2] == b'\x81\x03' and d[o + 3] == 0x25, d.hex()
        tr = b'\x81\x03' + d[o + 2:o + 5] + bytes.fromhex('82028281830100')
        d, sw = card.transmit(bytes([0x80, 0x14, 0x00, 0x00, len(tr)]) + tr)
    return sw


def phone_tests(card):
    """APDU patterns used by phones/modems"""
    # TERMINAL PROFILE enables proactive commands (the SIM Toolkit menu follows)
    sw = terminal_profile(card)
    assert sw == 0x9000, hex(sw)
    # EF.DIR with READ RECORD "next" mode
    d, sw = card.transmit(bytes.fromhex('00A40004022F00'))
    assert sw == 0x9000
    r1, sw = card.transmit(bytes.fromhex('00B2000200'))
    r2, sw2 = card.transmit(bytes.fromhex('00B2000200'))
    assert sw == 0x9000 and sw2 == 0x9000 and r1[0] == 0x61 and r2[0] == 0x61
    isim_aid = find(r2[2:2 + r2[1]], 0x4F)[0]
    assert isim_aid[:7] == bytes.fromhex('A0000000871004'), isim_aid.hex()
    # USIM on the basic channel, path selection relative to the ADF
    usim_aid = select_usim(card)
    d, sw = card.transmit(bytes.fromhex('00A40804047FFF6F07'))
    assert sw == 0x9000 and d[0] == 0x62, hex(sw)
    d, sw = card.transmit(bytes.fromhex('80F2000100'))
    assert sw == 0x9000 and d[0] == 0x84 and d[2:] == usim_aid
    # ISIM on a logical channel (as used for IMS)
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    ch = d[0]
    d, sw = card.transmit(bytes([ch, 0xA4, 0x04, 0x04, len(isim_aid)]) + isim_aid)
    assert sw == 0x9000 and d[0] == 0x62
    d, sw = card.transmit(bytes([ch, 0xA4, 0x00, 0x04, 0x02, 0x6F, 0x02]))   # EF.IMPI
    assert sw == 0x9000, hex(sw)
    impi, sw = card.transmit(bytes([ch, 0xB0, 0x00, 0x00, 0x00]))
    assert sw == 0x9000 and impi[0] == 0x80
    d, sw = card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    assert sw == 0x9000
    # the basic channel kept its USIM selection
    d, sw = card.transmit(bytes.fromhex('00A40004026F07'))
    assert sw == 0x9000
    return impi[2:2 + impi[1]].decode(errors='replace')


def get_pins(upp):
    pins = {}
    o = 0
    while o < len(upp):
        t, v, raw, o = parse(upp, o)
        if t == 0xA2:
            lst = find(find(v, 0xA1)[0], 0xA0)[0]
            for _, e, _ in children(lst or b''):
                ref = int.from_bytes(find(e, 0x80)[0], 'big')
                pins.setdefault(ref, find(e, 0x81)[0])
    return pins


def psdo_of(fcp):
    c6 = find(parse(fcp)[1], 0xC6)[0]
    bits = find(c6, 0x90)[0]
    refs = [v[0] for t, v, _ in children(c6) if t == 0x83]
    return {r: bool(bits[i // 8] & (0x80 >> (i % 8))) for i, r in enumerate(refs)}


def pin_tests(card, upp):
    """PIN status template, PIN commands and EF.ARR access conditions"""
    pins = get_pins(upp)
    assert 0x01 in pins and 0x0A in pins, pins.keys()
    card.reset()
    aid = select_usim(card)
    fcp, sw = card.transmit(bytes([0, 0xA4, 0x04, 0x04, len(aid)]) + aid)
    st = psdo_of(fcp)
    assert st[0x01] is False and st[0x0A] is True, st      # TS.48: PIN1 disabled, ADM1 enabled
    card.transmit(bytes.fromhex('00A40004026F07'))
    imsi, sw = card.transmit(bytes.fromhex('00B0000009'))
    assert sw == 0x9000
    d, sw = card.transmit(bytes.fromhex('00D6000009') + imsi)
    assert sw == 0x6982, 'EF.IMSI update must need ADM1: %04X' % sw
    d, sw = card.transmit(bytes.fromhex('0020000A08') + b'\x00' * 8)
    assert (sw & 0xFFF0) == 0x63C0, hex(sw)
    d, sw = card.transmit(bytes.fromhex('0020000A08') + pins[0x0A])
    assert sw == 0x9000, hex(sw)
    d, sw = card.transmit(bytes.fromhex('00D6000009') + imsi)
    assert sw == 0x9000, hex(sw)
    # enable PIN1
    d, sw = card.transmit(bytes.fromhex('0028000108') + pins[0x01])
    assert sw == 0x9000, hex(sw)
    fcp, sw = card.transmit(bytes([0, 0xA4, 0x04, 0x04, len(aid)]) + aid)
    assert psdo_of(fcp)[0x01] is True
    card.reset()
    select_usim(card)
    card.transmit(bytes.fromhex('00A40004026F07'))
    d, sw = card.transmit(bytes.fromhex('00B0000009'))
    assert sw == 0x6982, 'EF.IMSI must be PIN protected: %04X' % sw
    d, sw = card.transmit(bytes.fromhex('0020000100'))
    assert sw == 0x63C3, hex(sw)
    d, sw = card.transmit(bytes.fromhex('0020000108') + b'1111\xff\xff\xff\xff')
    assert sw == 0x63C2, hex(sw)
    d, sw = card.transmit(bytes.fromhex('0020000108') + pins[0x01])
    assert sw == 0x9000, hex(sw)
    d, sw = card.transmit(bytes.fromhex('0020000100'))
    assert sw == 0x9000
    d, sw = card.transmit(bytes.fromhex('00B0000009'))
    assert sw == 0x9000 and d == imsi
    # local PIN2 of the USIM
    if 0x81 in pins:
        d, sw = card.transmit(bytes.fromhex('0020008108') + pins[0x81])
        assert sw == 0x9000, hex(sw)
    # disable PIN1 again
    d, sw = card.transmit(bytes.fromhex('0026000108') + pins[0x01])
    assert sw == 0x9000, hex(sw)
    card.reset()
    select_usim(card)
    card.transmit(bytes.fromhex('00A40004026F07'))
    d, sw = card.transmit(bytes.fromhex('00B0000009'))
    assert sw == 0x9000


# ------------------------------------------------------------- OTA / RFM

class Ota:
    """SCP80 SMS-PP command packets (ETSI TS 102 225, 3GPP TS 31.115)"""
    KEY = bytes(range(16))   # TS.48 OTA keys 000102...0F

    def __init__(self, aes):
        self.aes = aes
        self.kvn = 2 if aes else 1
        self.cntr = 0

    def _enc(self, data, encrypt=True):
        if self.aes:
            c = AES.new(self.KEY, AES.MODE_CBC, bytes(16))
        else:
            from Cryptodome.Cipher import DES3
            c = DES3.new(self.KEY, DES3.MODE_CBC, bytes(8))
        return c.encrypt(data) if encrypt else c.decrypt(data)

    def _cc(self, data):
        if self.aes:
            m = CMAC.new(self.KEY, ciphermod=AES, mac_len=8)
            m.update(data)
            return m.digest()
        data = data + bytes(-len(data) % 8)
        return self._enc(data)[-8:]

    def kic(self):
        return (self.kvn << 4) | (2 if self.aes else 5)

    def command(self, tar, script, spi1=0x16, spi2=0x19, cntr=None, bad_cc=False):
        if cntr is None:
            self.cntr += 1
            cntr = self.cntr
        bs = 16 if self.aes else 8
        sig_len = 8 if spi1 & 3 == 2 else 0
        pad = (-(6 + sig_len + len(script)) % bs) if spi1 & 4 else 0
        data = script + bytes(pad)
        head = bytes([13 + sig_len, spi1, spi2, self.kic(), self.kic()]) + tar
        cnt = cntr.to_bytes(5, 'big') + bytes([pad])
        cpl = len(head) + len(cnt) + sig_len + len(data)
        cc = b''
        if sig_len:
            cc = self._cc(cpl.to_bytes(2, 'big') + head + cnt + data)
            if bad_cc:
                cc = bytes([cc[0] ^ 1]) + cc[1:]
        body = cnt + cc + data
        if spi1 & 4:
            body = self._enc(body)
        return cpl.to_bytes(2, 'big') + head + body

    @staticmethod
    def envelope(packet):
        ud = bytes([0x02, 0x70, 0x00]) + packet
        tpdu = bytes([0x44, 0x04, 0x81, 0x21, 0x43, 0x7F, 0xF6]) + bytes(7) + bytes([len(ud)]) + ud
        env = tlv(0xD1, bytes.fromhex('82028381') + tlv(0x8B, tpdu))
        return bytes([0x80, 0xC2, 0x00, 0x00, len(env)]) + env

    @staticmethod
    def envelopes_concat(packet, ref, seg=120, ref16=False):
        """the packet in several SMS-DELIVERs (TS 31.115 4.2): concatenation IE, CPI in the first"""
        parts = [packet[i:i + seg] for i in range(0, len(packet), seg)]
        envs = []
        for k, part in enumerate(parts, 1):
            cat = bytes([0x08, 0x04, ref >> 8, ref & 0xFF]) if ref16 else bytes([0x00, 0x03, ref])
            udh = cat + bytes([len(parts), k]) + (b'\x70\x00' if k == 1 else b'')
            ud = bytes([len(udh)]) + udh + part
            tpdu = bytes([0x44, 0x04, 0x81, 0x21, 0x43, 0x7F, 0xF6]) + bytes(7) + bytes([len(ud)]) + ud
            env = tlv(0xD1, bytes.fromhex('82028381') + tlv(0x8B, tpdu))
            envs.append(bytes([0x80, 0xC2, 0x00, 0x00, len(env)]) + env)
        return envs

    def decode_por(self, por, spi2=0x19):
        assert por[:3] == b'\x02\x71\x00', por.hex()
        r = por[3:]
        rhl = r[2]
        tar = r[3:6]
        sec = r[6:]
        status_plain = sec[6] if not (spi2 & 0x10) else None
        if spi2 & 0x10 and rhl > 10:
            sec = self._enc(sec, encrypt=False)
        cntr, pcntr, status = sec[:5], sec[5], sec[6]
        cc = sec[7:7 + rhl - 10]
        data = sec[7 + rhl - 10:]
        if rhl > 10:
            exp = self._cc(por[:3] + r[:6] + sec[:7] + data)
            assert cc == exp, 'PoR CC mismatch'
        if pcntr:
            data = data[:-pcntr]
        return tar, status, data


def rfm_tests(card, iccid):
    USIM_TAR, UICC_TAR = bytes.fromhex('B00140'), bytes.fromhex('B00120')
    aes, des = Ota(True), Ota(False)
    spn = b'\x01' + b'RFM over SCP80' + b'\xff' * 2
    script = bytes.fromhex('00A40004026F46') + bytes.fromhex('00D6000011') + spn
    d, sw = card.transmit(Ota.envelope(aes.command(USIM_TAR, script)))
    assert sw == 0x9000, hex(sw)
    tar, st, data = aes.decode_por(d)
    assert tar == USIM_TAR and st == 0 and data == b'\x02\x90\x00', (st, data.hex())
    # the update is visible to the terminal (EF.SPN is ADM-protected for UPDATE)
    select_usim(card)
    card.transmit(bytes.fromhex('00A40004026F46'))
    d, sw = card.transmit(bytes.fromhex('00B0000011'))
    assert d == spn, d.hex()
    d, sw = card.transmit(bytes.fromhex('00D6000011') + spn)
    assert sw == 0x6982
    # 3DES key set, UICC TAR: read EF.ICCID (compact format)
    script = bytes.fromhex('00A40004023F00') + bytes.fromhex('00A40004022FE2') + bytes.fromhex('00B000000A')
    d, sw = card.transmit(Ota.envelope(des.command(UICC_TAR, script)))
    tar, st, data = des.decode_por(d)
    assert st == 0 and data[:3] == b'\x03\x90\x00' and data[3:] == iccid, (st, data.hex())
    # expanded format (AES): AA { 22 C-APDU ... } -> AB { 80 n, 23 R-APDU }
    exp = tlv(0xAA, tlv(0x22, bytes.fromhex('00A40004026F07')) + tlv(0x22, bytes.fromhex('00B0000009')))
    d, sw = card.transmit(Ota.envelope(aes.command(USIM_TAR, exp)))
    tar, st, data = aes.decode_por(d)
    t, v, _, _ = parse(data)
    assert st == 0 and t == 0xAB and find(v, 0x80)[0] == b'\x02', data.hex()
    rap = find(v, 0x23)[0]
    assert rap[-2:] == b'\x90\x00' and len(rap) == 11
    # replayed counter -> 02, bad CC -> 01, unknown TAR -> 09, no CC -> 0A
    d, sw = card.transmit(Ota.envelope(aes.command(USIM_TAR, script, cntr=aes.cntr)))
    assert aes.decode_por(d, spi2=0x01)[1] == 0x02
    d, sw = card.transmit(Ota.envelope(aes.command(USIM_TAR, script, bad_cc=True)))
    assert aes.decode_por(d, spi2=0x01)[1] == 0x01
    d, sw = card.transmit(Ota.envelope(aes.command(bytes.fromhex('B0FFFF'), script)))
    assert aes.decode_por(d, spi2=0x01)[1] == 0x09
    d, sw = card.transmit(Ota.envelope(aes.command(USIM_TAR, script, spi1=0x00, spi2=0x01)))
    assert aes.decode_por(d, spi2=0x01)[1] == 0x0A
    # integrity "digital signature" / "redundancy check" (SPI b2b1 11 / 01) is not supported:
    # refused with a security error, never run as if unprotected
    for spi1 in (0x17, 0x15, 0x13, 0x11):
        d, sw = card.transmit(Ota.envelope(aes.command(USIM_TAR, script, spi1=spi1, spi2=0x01)))
        assert aes.decode_por(d, spi2=0x01)[1] == 0x06, hex(spi1)
    # a script in concatenated SMS (TS 31.115 4.2): kept until the last, the PoR answers it;
    # segments out of order with a 16-bit reference too
    for n, (ref, ref16, order) in enumerate(((0x42, False, None), (0x1234, True, 'reverse'))):
        spn2 = b'\x01' + ('Concatenated %d' % n).encode().ljust(15) + b'\xff'
        long_script = (bytes.fromhex('00A40004026F46') + bytes.fromhex('00D6000011') + spn2) * 6
        envs = Ota.envelopes_concat(aes.command(USIM_TAR, long_script), ref, ref16=ref16)
        assert len(envs) == 2
        if order == 'reverse':
            envs = envs[::-1]
        assert card.transmit(envs[0]) == (b'', 0x9000)                      # waiting for the rest
        d, sw = card.transmit(envs[1])
        tar, st, data = aes.decode_por(d)
        assert sw == 0x9000 and st == 0 and data == b'\x0c\x90\x00', (hex(sw), st, data.hex())
        select_usim(card)
        card.transmit(bytes.fromhex('00A40004026F46'))
        assert card.transmit(bytes.fromhex('00B0000011'))[0] == spn2
    # SPI2 b6: the PoR by SMS-SUBMIT, a SEND SHORT MESSAGE to the sender (with a terminal profile)
    assert terminal_profile(card) == 0x9000
    d, sw = card.transmit(Ota.envelope(aes.command(USIM_TAR, script, spi2=0x39)))
    assert d == b'' and sw >> 8 == 0x91, (hex(sw), d.hex())
    det, tl = stk_fetch(card, sw)
    tpdu = stk_get(tl, 0x0B)
    assert det[1] == 0x13 and stk_get(tl, 0x02) == b'\x81\x83', tl                  # UICC -> network
    assert tpdu[0] == 0x41 and tpdu[2:6] == bytes.fromhex('04812143') and tpdu[6:8] == b'\x7f\xf6', tpdu.hex()
    rtar, st, data = aes.decode_por(tpdu[9:9 + tpdu[8]], spi2=0x39)
    assert rtar == USIM_TAR and st == 0 and data[:3] == b'\x03\x90\x00' and data[3:] == iccid, (st, data.hex())
    assert stk_tr(card, det) == 0x9000
    # other envelopes are simply acknowledged
    d, sw = card.transmit(bytes.fromhex('80C2000009D6079901048202828100')[:14])
    assert sw == 0x9000


def suci_decrypt(scheme, hn_sk, so):
    """TS 33.501 C.3: ECIES profile A (X25519) / B (P-256) -> MSIN BCD; checks the MAC"""
    from cryptography.hazmat.primitives import hmac as chmac
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    el = 32 if scheme == 1 else 33
    eph, ct, tag = so[:el], so[el:-8], so[-8:]
    if scheme == 1:
        z = hn_sk.exchange(X25519PublicKey.from_public_bytes(eph))
    else:
        z = hn_sk.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), eph))
    k = X963KDF(hashes.SHA256(), 64, eph).derive(z)
    h = chmac.HMAC(k[32:], hashes.SHA256())
    h.update(ct)
    assert h.finalize()[:8] == tag, 'SUCI MAC'
    d = Cipher(algorithms.AES(k[:16]), modes.CTR(k[16:32])).decryptor()
    return d.update(ct) + d.finalize()


def suci_tests(card, upp):
    """GET IDENTITY (TS 31.102 7.5): SUCI by the USIM, parameters written by RFM"""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    # the reference decryption against the TS 33.501 C.4.3 / C.4.4 test vectors
    ska = X25519PrivateKey.from_private_bytes(
        bytes.fromhex('c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d'))
    assert suci_decrypt(1, ska, bytes.fromhex(
        'b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457dcb02352410cddd9e730ef3fa87')) == \
        bytes.fromhex('00012080f6')
    skb = ec.derive_private_key(0xF1AB1074477EBCC7F554EA1C5FC368B1616730155E0041AC447D6301975FECDA, ec.SECP256R1())
    assert suci_decrypt(2, skb, bytes.fromhex(
        '039AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D146A33FC2716AC7DAE96AA30A4D')) == \
        bytes.fromhex('00012080f6')

    aes = Ota(True)
    aes.cntr = 0x100   # after rfm_tests' counters
    USIM_TAR = bytes.fromhex('B00140')

    def rfm_write(path, data):
        for off in range(0, len(data), 48):
            chunk = data[off:off + 48]
            script = b''.join(bytes.fromhex('00A4000402') + f for f in path) + \
                bytes([0x00, 0xD6, off >> 8, off & 0xFF, len(chunk)]) + chunk
            d, sw = card.transmit(Ota.envelope(aes.command(USIM_TAR, script)))
            assert d[:3] == b'\x02\x71\x00', (path, off, hex(sw), d.hex())
            tar, st, rdata = aes.decode_por(d)
            assert sw == 0x9000 and st == 0 and rdata[-2:] == b'\x90\x00', (hex(sw), st, rdata.hex())

    def get_identity(expect=0x9000):
        select_usim(card)
        d, sw = card.transmit(bytes.fromhex('8078000100'))
        assert sw == expect, hex(sw)
        if sw != 0x9000:
            return None
        assert d[0] == 0xA1 and d[1] == len(d) - 2, d.hex()
        return d[2:]

    select_usim(card)
    card.transmit(bytes.fromhex('00A40004026F07'))
    ef, sw = card.transmit(bytes.fromhex('00B0000009'))
    digits = ''.join('%x%x' % (b & 15, b >> 4) for b in ef[1:])[1:]
    mcc, mnc, msin = digits[:3], digits[3:5], digits[5:]
    bcd = bytearray()
    for i in range(0, len(msin), 2):
        lo = int(msin[i])
        hi = int(msin[i + 1]) if i + 1 < len(msin) else 0xF
        bcd.append(hi << 4 | lo)
    msin_bcd = bytes(bcd)
    plmn = bytes([int(mcc[1]) << 4 | int(mcc[0]), 0xF0 | int(mcc[2]), int(mnc[1]) << 4 | int(mnc[0])])

    # proprietary-class command: not with CLA 00; ISO commands not with CLA 80
    select_usim(card)
    assert card.transmit(bytes.fromhex('0078000100'))[1] == 0x6D00
    assert card.transmit(bytes.fromhex('80B0000001'))[1] == 0x6D00
    assert card.transmit(bytes.fromhex('8078000200'))[1] == 0x6A86          # 5G NSWO context
    # the TS.48 parameters: null scheme (as the commercial reference card answers)
    suci = get_identity()
    assert suci == b'\x01' + plmn + b'\xf0\xff\x00\x00' + msin_bcd, suci.hex()

    SAIP_CALC, RI = [bytes.fromhex('5FD0'), bytes.fromhex('4F01')], [bytes.fromhex('5FC0'), bytes.fromhex('4F0A')]
    pka = X25519PrivateKey.generate()
    pub_a = pka.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pkb = ec.generate_private_key(ec.SECP256R1())
    pub_b = pkb.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    keys = tlv(0xA1, tlv(0x80, b'\x0a') + tlv(0x81, pub_a) + tlv(0x80, b'\x0b') + tlv(0x81, pub_b))

    def calc_info(schemes, key_list=keys):
        body = tlv(0xA0, schemes) + key_list
        return body + b'\xff' * (118 - len(body))

    # routing indicator "0123"
    rfm_write(RI, bytes.fromhex('1032ffff'))
    # profile B first, then A: profile B with key 0x0B
    rfm_write(SAIP_CALC, calc_info(bytes.fromhex('02020101')))
    s1 = get_identity()
    assert s1[:8] == b'\x01' + plmn + b'\x10\x32' + b'\x02\x0b', s1.hex()
    assert len(s1) == 8 + 33 + len(msin_bcd) + 8 and suci_decrypt(2, pkb, s1[8:]) == msin_bcd
    s2 = get_identity()
    assert s2 != s1 and suci_decrypt(2, pkb, s2[8:]) == msin_bcd          # fresh ephemeral key
    # an unsupported scheme first is skipped: profile A with key 0x0A
    rfm_write(SAIP_CALC, calc_info(bytes.fromhex('07010101')))
    s = get_identity()
    assert s[6:8] == b'\x01\x0a' and len(s) == 8 + 32 + len(msin_bcd) + 8, s.hex()
    assert suci_decrypt(1, pka, s[8:]) == msin_bcd
    # key index 0 / pointing to no key / no key list: the null scheme
    for schemes, kl in ((bytes.fromhex('0100'), keys), (bytes.fromhex('0105'), keys), (bytes.fromhex('0101'), b'')):
        rfm_write(SAIP_CALC, calc_info(schemes, kl))
        s = get_identity()
        assert s[6:8] == b'\x00\x00' and s[8:] == msin_bcd, s.hex()
    # a badly formatted key, or no supported scheme: an error
    rfm_write(SAIP_CALC, calc_info(bytes.fromhex('0101'), tlv(0xA1, tlv(0x80, b'\x0a') + tlv(0x81, pub_a[:31]))))
    get_identity(0x6985)
    rfm_write(SAIP_CALC, calc_info(bytes.fromhex('0701')))
    get_identity(0x6985)
    # a key list with broken framing is no "absent key": an error, not the null scheme
    rfm_write(SAIP_CALC, tlv(0xA0, bytes.fromhex('0101')) + bytes.fromhex('A17F80010A') + b'\xff' * 109)
    get_identity(0x6985)
    # SAIP 12.2: a provisioned profile B key is uncompressed
    comp = pkb.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    rfm_write(SAIP_CALC, calc_info(bytes.fromhex('0201'), tlv(0xA1, tlv(0x80, b'\x0b') + tlv(0x81, comp))))
    get_identity(0x6985)
    # back to the TS.48 parameters
    rfm_write(SAIP_CALC, calc_info(bytes.fromhex('0000'), b''))
    rfm_write(RI, bytes.fromhex('f0ffffff'))
    assert get_identity() == suci
    print('ok: GET IDENTITY: SUCI null scheme, profile A (X25519), profile B (P-256), routing indicator')


def keccak_f1600(state, rounds=24):
    """Keccak-f[1600] on 200 bytes (lanes little-endian), for the TUAK reference"""
    RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
          0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
          0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
          0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
          0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
    R = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
    M = (1 << 64) - 1
    rol = lambda v, n: ((v << n) | (v >> (64 - n))) & M if n else v
    A = [[int.from_bytes(state[8 * (x + 5 * y):8 * (x + 5 * y) + 8], 'little') for y in range(5)] for x in range(5)]
    for rnd in range(rounds):
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ rol(C[(x + 1) % 5], 1) for x in range(5)]
        A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = rol(A[x][y], R[x][y])
        A = [[B[x][y] ^ (~B[(x + 1) % 5][y] & B[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        A[0][0] ^= RC[rnd]
    return b''.join(A[x][y].to_bytes(8, 'little') for y in range(5) for x in range(5))


def tuak_ref(topc, inst, k, rand=bytes(16), amf=bytes(2), sqn=bytes(6), iterations=1):
    """TS 35.231: one TUAK permutation run; returns the 200-byte OUT"""
    inst |= 1 if len(k) == 32 else 0
    s = bytearray(200)
    s[0:32] = topc[::-1]
    s[32] = inst
    s[33:40] = b'TUAK1.0'[::-1]
    s[40:56] = rand[::-1]
    s[56:58] = amf[::-1]
    s[58:64] = sqn[::-1]
    s[64:64 + len(k)] = k[::-1]
    s[96], s[135] = 0x1F, 0x80
    out = bytes(s)
    for _ in range(iterations):
        out = keccak_f1600(out)
    return out


# TS 35.233 6.3-6.8 test sets expressible in SAIP (one size for CK and IK):
# (K, RAND, SQN, AMF, TOPc, MAC/RES/CK-IK lengths, iterations, f1, f1*, f2, f3, f4, f5, f5*)
TUAK_SETS = [
    ('abababababababababababababababab', '42424242424242424242424242424242', '111111111111', 'ffff',
     'bd04d9530e87513c5d837ac2ad954623a8e2330c115305a73eb45d1f40cccbff', 8, 4, 16, 1,
     'f9a54e6aeaa8618d', 'e94b4dc6c7297df3', '657acd64', 'd71a1e5c6caffe986a26f783e5c78be1',
     'be849fa2564f869aecee6f62d4337e72', '719f1e9b9054', 'e7af6b3d0e38'),
    ('fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0', '0123456789abcdef0123456789abcdef',
     '0123456789ab', 'abcd', '305425427e18c503c8a4b294ea72c95d0c36c6c6b29d0c65de5974d5977f8524', 16, 8, 16, 1,
     'c0b8c2d4148ec7aa5f1d78a97e4d1d58', 'ef81af7290f7842c6ceafa537fa0745b', 'e9d749dc4eea0035',
     'a4cb6f6529ab17f8337f27baa8234d47', '2274155ccf4199d5e2abcbf621907f90', '480a9345cc1e', 'f84eb338848c'),
    ('b8da837a50652d6ac7c97da14f6acc61', '6887e55425a966bd86c9661a5fa72be8', '0dea2ee2c5af', 'df1e',
     '2bc16eb657a68e1f446f08f57c0efb1d493527a2e652ce281eb6ca0e4487760a', 16, 16, 16, 1,
     '749214087958dd8f58bfcdf869d8ae3f', '619e865afe80e382aee13063f9dfb56d', '4041ce438e3e38e8aa96562eed83ac43',
     '3e3bc01bea0cd914c4c2c83ce2d92757', '666a8e6f577b1aa77b7fd53cebb8a3d6', '1f880d005119', '45e617d77fe5'),
    ('1574ca56881d05c189c82880f789c9cd4244955f4426aa2b69c29f15770e5aa5', 'c570aac68cde651fb1e3088322498bef',
     'c89bb71f3a41', '297d', 'b04a66f26c62fcd6c82de22a179ab65506ecf47f56245cd149966cfa9cec7a51', 32, 32, 32, 2,
     '90d2289ed1ca1c3dbc2247bb480d431ac71d2e4a7677f6e997cfddb0cbad88b7',
     '427355dbac30e825063aba61b556e87583abac638e3ab01c4c884ad9d458dc2f',
     'd67e6e64590d22eecba7324afa4af4460c93f01b24506d6e12047d789a94c867',
     'ede57edfc57cdffe1aae75066a1b7479bbc3837438e88d37a801cccc9f972b89',
     '48ed9299126e5057402fe01f9201cf25249f9c5c0ed2afcf084755daff1d3999', '6aae8d18c448', '8c5f33b61f4e'),
]


def tuak_tests(card, dp, upp):
    """TUAK (TS 35.231) AKA: profiles with the TS 35.233 test sets; AUTHENTICATE 3G + GSM + resync"""
    # the Python reference against the TS 35.232 Keccak test set 2 and the TS 35.233 vectors
    assert keccak_f1600(bytes([0x80]) + bytes(199))[:8].hex() == '44e0e58ca968975c'
    for (k, rand, sqn, amf, topc, ml, rl, kl, it, mf1, mf1s, mf2, mf3, mf4, mf5, mf5s) in TUAK_SETS:
        k, rand, sqn, amf, topc = map(bytes.fromhex, (k, rand, sqn, amf, topc))
        lb = {4: 0, 8: 0x08, 16: 0x10, 32: 0x20}
        o = tuak_ref(topc, lb[ml], k, rand, amf, sqn, it)
        assert o[:ml][::-1].hex() == mf1, 'reference f1'
        o = tuak_ref(topc, 0x40 | lb[rl] | (6 if kl == 32 else 0), k, rand, iterations=it)
        assert (o[:rl][::-1].hex(), o[32:32 + kl][::-1].hex(), o[64:64 + kl][::-1].hex(), o[96:102][::-1].hex()) == \
            (mf2, mf3, mf4, mf5), 'reference f2-f5'
    n = 0
    for i, (k, rand, sqn, amf, topc, ml, rl, kl, it, mf1, mf1s, mf2, mf3, mf4, mf5, mf5s) in enumerate(TUAK_SETS):
        k, rand, sqn, amf, topc = map(bytes.fromhex, (k, rand, sqn, amf, topc))
        opts = {4: 0, 8: 1, 16: 2, 32: 3}[rl] | {8: 0, 16: 1, 32: 2}[ml] << 3 | (0x40 if kl == 32 else 0)
        ap = tlv(0x80, b'\x02') + tlv(0x81, bytes([opts])) + tlv(0x82, k) + tlv(0x83, topc) + \
            (tlv(0x87, bytes([it])) if it != 1 else b'')
        # the TS 35.233 SQNs are far beyond a new card's (SQN delta check, TS 33.102 C.2.2): off
        variant = make_aka_variant(upp, ap, 0x20 + i, tlv(0x82, b'\x06'))
        (rt, rv), _ = download(card, dp, variant)
        assert rt == 0xA0, rv.hex()
        iccid = dp.iccid
        assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
        handle_notifications(card, dp)
        card.reset()
        select_usim(card)
        ak = bytes.fromhex(mf5)
        autn = bytes(a ^ b for a, b in zip(sqn, ak)) + amf + bytes.fromhex(mf1)
        cmd = b'\x10' + rand + bytes([len(autn)]) + autn
        d, sw = card.transmit(bytes([0x00, 0x88, 0x00, 0x81, len(cmd)]) + cmd)
        assert sw == 0x9000 and d[0] == 0xDB, (i, hex(sw), d.hex())
        o = 2
        res = d[o:o + d[1]]
        o += d[1]
        ck = d[o + 1:o + 1 + d[o]]
        o += 1 + d[o]
        ik = d[o + 1:o + 1 + d[o]]
        assert (res.hex(), ck.hex(), ik.hex()) == (mf2, mf3, mf4), (i, d.hex())
        # GSM context: SRES = XOR of the RES words, Kc = c3(CK, IK)
        d, sw = card.transmit(bytes([0x00, 0x88, 0x00, 0x80, 0x11, 0x10]) + rand)
        sres = bytes(4)
        for j in range(0, len(res), 4):
            sres = bytes(a ^ b for a, b in zip(sres, res[j:j + 4]))
        kc = bytes(ck[j] ^ ck[j + 8] ^ ik[j] ^ ik[j + 8] for j in range(8))
        assert sw == 0x9000 and d == b'\x04' + sres + b'\x08' + kc, (i, d.hex())
        # the same AUTN again: synchronisation failure, AUTS = SQN_MS ^ AK* || MAC-S(SQN_MS, AMF 0000)
        d, sw = card.transmit(bytes([0x00, 0x88, 0x00, 0x81, len(cmd)]) + cmd)
        o = tuak_ref(topc, 0x80 | {8: 0x08, 16: 0x10, 32: 0x20}[ml], k, rand, bytes(2), sqn, it)
        auts = bytes(a ^ b for a, b in zip(sqn, bytes.fromhex(mf5s))) + o[:ml][::-1]
        assert sw == 0x9000 and d == b'\xdc' + bytes([len(auts)]) + auts, (i, d.hex(), auts.hex())
        # a wrong MAC
        bad = cmd[:-1] + bytes([cmd[-1] ^ 1])
        assert card.transmit(bytes([0x00, 0x88, 0x00, 0x81, len(bad)]) + bad)[1] == 0x9862
        card.open_isdr()
        assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
        assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
        handle_notifications(card, dp)
        n += 1
    print('ok: TUAK: %d TS 35.233 test sets (K 128/256, MAC 64-256, RES 32-256, CK/IK 256, 2 Keccak '
          'iterations): 3G + GSM AUTHENTICATE, resync AUTS, MAC failure' % n)


def auth_counter_tests(card, dp, upp):
    """SAIP authCounterMax: AUTHENTICATE commands of all NAAs over the profile's life, then '6F00'"""
    ap = tlv(0x80, b'\x01') + tlv(0x81, b'\x00') + tlv(0x82, bytes(range(16))) + tlv(0x83, bytes(16)) + \
        tlv(0x86, b'\x00\x00\x03')
    (rt, rv), _ = download(card, dp, make_aka_variant(upp, ap, 0x2A))
    assert rt == 0xA0, rv.hex()
    iccid = dp.iccid
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)
    card.reset()
    gsm = bytes([0x00, 0x88, 0x00, 0x80, 0x11, 0x10]) + bytes(range(16))
    select_usim(card)
    for _ in range(2):
        assert card.transmit(gsm)[1] == 0x9000
    # the ISIM shares the counter (the third), then both are refused
    card.transmit(bytes.fromhex('00A40004023F00'))
    card.transmit(bytes.fromhex('00A40004022F00'))
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    ch = d[0]
    for r in range(1, 9):
        d, sw = card.transmit(bytes([0x00, 0xB2, r, 0x04, 0x00]))
        aid = find(d[2:2 + d[1]], 0x4F)[0] if sw == 0x9000 and d and d[0] == 0x61 else None
        if aid and aid[:7] == bytes.fromhex('A0000000871004'):
            break
    assert card.transmit(bytes([ch, 0xA4, 0x04, 0x04, len(aid)]) + aid)[1] == 0x9000
    # the ISIM has no GSM context (TS 31.103 7.1.2): refused, not counted; IMS AKA is
    assert card.transmit(bytes([ch]) + gsm[1:])[1] == 0x9864
    rand, sqn, amf = bytes(range(16)), (0x20 << 5 | 3).to_bytes(6, 'big'), b'\x80\x00'
    m = milenage(bytes(range(16)), bytes(16), rand, sqn, amf)
    ims_aka = bytes([ch, 0x88, 0x00, 0x81, 0x22, 0x10]) + rand + b'\x10' + \
        bytes(a ^ b for a, b in zip(sqn, m['ak'])) + amf + m['mac_a']
    d, sw = card.transmit(ims_aka)
    assert sw == 0x9000 and d[0] == 0xDB, (hex(sw), d.hex())
    assert card.transmit(ims_aka)[1] == 0x6F00
    card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    select_usim(card)
    assert card.transmit(gsm)[1] == 0x6F00
    card.open_isdr()
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
    handle_notifications(card, dp)
    print('ok: authCounterMax: shared by the USIM and the ISIM, AUTHENTICATE refused (6F00) once reached')


def gba_tests(card, dp, upp):
    """GBA_U (3GPP TS 31.103 7.1.2.4 on the ISIM): bootstrapping (Ks in the card, RAND in
    EF.GBABP), NAF derivation (Ks_ext_NAF per TS 33.220 Annex B, EF.GBANL)"""
    import hmac as hm
    k, opc = bytes(range(16)), bytes(range(16, 32))
    ap = tlv(0x80, b'\x01') + tlv(0x81, b'\x00') + tlv(0x82, k) + tlv(0x83, opc)
    (rt, rv), _ = download(card, dp, make_aka_variant(upp, ap, 0x2B))
    assert rt == 0xA0, rv.hex()
    iccid = dp.iccid
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)
    card.reset()
    usim = select_usim(card)
    card.transmit(bytes.fromhex('00A40004023F00'))
    card.transmit(bytes.fromhex('00A40004022F00'))
    isim = None
    for r in range(1, 9):
        d, sw = card.transmit(bytes([0x00, 0xB2, r, 0x04, 0x00]))
        aid = find(d[2:2 + d[1]], 0x4F)[0] if sw == 0x9000 and d and d[0] == 0x61 else None
        if aid and aid[:7] == bytes.fromhex('A0000000871004'):
            isim = aid
    assert isim
    gba_cmd = lambda body: bytes([0x00, 0x88, 0x00, 0x84, len(body)]) + body
    # the USIM has no GBA service (n°68): '9864'
    select_usim(card)
    assert card.transmit(gba_cmd(b'\xdd\x10' + bytes(16) + b'\x10' + bytes(16)))[1] == 0x9864
    # the ISIM's GBA service (IST n°2) on, by RFM (EF.IST is ADM-protected)
    aes = Ota(True)
    script = bytes([0x00, 0xA4, 0x04, 0x04, len(isim)]) + isim + bytes.fromhex('00A40004026F07') + \
        bytes.fromhex('00D600000103')
    d, sw = card.transmit(Ota.envelope(aes.command(bytes.fromhex('B00140'), script)))
    assert aes.decode_por(d)[1] == 0
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    ch = d[0]
    assert card.transmit(bytes([ch, 0xA4, 0x04, 0x04, len(isim)]) + isim)[1] == 0x9000
    gba_ch = lambda body: bytes([ch]) + gba_cmd(body)[1:]
    naf, impi = b'naf.example.com\x01\x00\x00\x01\x2f', b'001010000000001@ims.mnc001.mcc001.3gppnetwork.org'
    nafcmd = b'\xde' + bytes([len(naf)]) + naf + bytes([len(impi)]) + impi
    assert card.transmit(gba_ch(nafcmd))[1] == 0x6985                        # no bootstrapping yet
    rand, sqn, amf = os.urandom(16), (0x40).to_bytes(6, 'big'), b'\x80\x00'
    m = milenage(k, opc, rand, sqn, amf)
    autn = bytes(a ^ b for a, b in zip(sqn, m['ak'])) + amf + m['mac_a']
    d, sw = card.transmit(gba_ch(b'\xdd\x10' + rand + b'\x10' + autn))
    assert sw == 0x9000 and d == b'\xdb\x08' + m['res'], (hex(sw), d.hex())  # RES only: Ks stays inside
    # EF.GBABP (6FD5): RAND; the terminal adds the B-TID and the key lifetime
    card.transmit(bytes([ch, 0xA4, 0x00, 0x04, 0x02, 0x6F, 0xD5]))
    d, sw = card.transmit(bytes([ch, 0xB0, 0x00, 0x00, 19]))
    assert d == b'\x10' + rand + b'\x00\x00', d.hex()
    btid = b'tid@bsf.example'
    upd = bytes([len(btid)]) + btid + b'\x04' + b'2026'
    assert card.transmit(bytes([ch, 0xD6, 0x00, 17, len(upd)]) + upd)[1] == 0x9000
    d, sw = card.transmit(gba_ch(nafcmd))
    ks = m['ck'] + m['ik']
    sp = b'\x01'
    for prm in (b'gba-me', rand, impi, naf):
        sp += prm + len(prm).to_bytes(2, 'big')
    assert sw == 0x9000 and d == b'\xdb\x20' + hm.new(ks, sp, 'sha256').digest(), (hex(sw), d.hex())
    # EF.GBANL (6FD7): NAF_Id and B-TID
    card.transmit(bytes([ch, 0xA4, 0x00, 0x04, 0x02, 0x6F, 0xD7]))
    d, sw = card.transmit(bytes([ch, 0xB2, 0x01, 0x04, 0x00]))
    assert d[:4 + len(naf) + len(btid)] == b'\x80' + bytes([len(naf)]) + naf + b'\x81' + bytes([len(btid)]) + btid, d.hex()
    card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    card.open_isdr()
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
    handle_notifications(card, dp)
    print('ok: GBA_U on the ISIM: bootstrapping (RES, RAND in EF.GBABP), NAF derivation (Ks_ext_NAF, '
          'EF.GBANL), 9864 without the GBA service')


def df_link_tests(card, dp, upp):
    """a DF link (SAIP 8.3.2 createFCP with linkPath on a DF): DF 5F50 in the MF shows the
    files of DF.TELECOM 7F10, content shared"""
    upp = make_aka_variant(upp, tlv(0x80, b'\x01') + tlv(0x81, b'\x00') + tlv(0x82, bytes(16)) +
                           tlv(0x83, bytes(16)), 0x2C)
    fcp = tlv(0x82, b'\x78\x21') + tlv(0x83, b'\x5f\x50') + tlv(0x8B, b'\x2f\x06\x01') + tlv(0xC7, b'\x7f\x10')
    gfm = tlv(0xA1, tlv(0xA0, tlv(0x81, b'\x50')) + tlv(0xA1, tlv(0x30, tlv(0x80, b'') + tlv(0x62, fcp))))
    out, o = b'', 0
    while o < len(upp):
        t, v, raw, o = parse(upp, o)
        if t == 0xAA:  # before the End PE
            out += gfm
        out += raw
    (rt, rv), _ = download(card, dp, out)
    assert rt == 0xA0, rv.hex()
    iccid = dp.iccid
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)
    card.reset()
    d, sw = card.transmit(bytes.fromhex('00A40804027F10'))
    assert sw == 0x9000, hex(sw)
    d, sw = card.transmit(bytes.fromhex('00A40004026F06'))
    assert sw == 0x9000, hex(sw)
    rec1, sw = card.transmit(bytes.fromhex('00B2010400'))
    assert sw == 0x9000 and rec1, hex(sw)
    d, sw = card.transmit(bytes.fromhex('00A40804025F50'))                      # the link
    assert sw == 0x9000 and find(parse(d)[1], 0x83)[0] == b'\x5f\x50', (hex(sw), d.hex())
    assert find(parse(d)[1], 0x82)[0][0] & 0x38 == 0x38, d.hex()                    # a DF
    d, sw = card.transmit(bytes.fromhex('00A40004026F06'))                      # a file of 7F10
    assert sw == 0x9000, hex(sw)
    assert card.transmit(bytes.fromhex('00B2010400')) == (rec1, 0x9000)
    d, sw = card.transmit(bytes.fromhex('00A40804045F506F06'))                  # by path
    assert sw == 0x9000, hex(sw)
    # the link stays the current DF (its files are DF.TELECOM's): STATUS shows 5F50
    d, sw = card.transmit(bytes.fromhex('80F2000000'))
    assert sw == 0x9000 and find(parse(d)[1], 0x83)[0] == b'\x5f\x50', (hex(sw), d.hex())
    d, sw = card.transmit(bytes.fromhex('00A40004026F06'))
    d, sw = card.transmit(bytes.fromhex('80F2000000'))
    assert find(parse(d)[1], 0x83)[0] == b'\x5f\x50', d.hex()
    # a path through DF.TELECOM itself makes it the current DF, though the link was current
    d, sw = card.transmit(bytes.fromhex('00A40804047F106F06'))
    assert sw == 0x9000, hex(sw)
    d, sw = card.transmit(bytes.fromhex('80F2000000'))
    assert find(parse(d)[1], 0x83)[0] == b'\x7f\x10', d.hex()
    # enhanced SEARCH RECORD (TS 102 221 11.1.7) on the MF's EF.ARR: from P1, from the next /
    # previous record
    assert card.transmit(bytes.fromhex('00A40804022F06'))[1] == 0x9000
    recs = []
    for r in range(1, 4):
        d, sw = card.transmit(bytes([0x00, 0xB2, r, 0x04, 0x00]))
        recs.append(d if sw == 0x9000 else None)
    assert all(recs) and recs[1] not in (recs[0], recs[2]) and len(recs[1]) <= 240, recs
    if True:
        pat = recs[1]
        srch = lambda p1, ind: card.transmit(bytes([0x00, 0xA2, p1, 0x06, len(pat) + 2, ind, 0x00]) + pat)
        assert srch(2, 0x04) == (b'\x02', 0x9000)                       # forward from record 2
        assert srch(1, 0x06) == (b'\x02', 0x9000)                       # forward from the next (2)
        assert srch(2, 0x06)[0] in (b'', None) or b'\x02' not in srch(2, 0x06)[0]   # from 3 on: not 2
        assert srch(3, 0x07) == (b'\x02', 0x9000)                       # backward from the previous (2)
        assert srch(2, 0x05) == (b'\x02', 0x9000)                       # backward from 2
        # the record pointer, as on the commercial reference card: an absolute READ RECORD leaves
        # it, a search sets it to the first record found
        assert card.transmit(bytes.fromhex('00A40804022F06'))[1] == 0x9000      # no current record
        assert card.transmit(bytes([0x00, 0xB2, 0x03, 0x04, 0x00]))[1] == 0x9000
        assert card.transmit(bytes.fromhex('00B2000400'))[1] == 0x6A83          # still none
        assert card.transmit(bytes([0x00, 0xA2, 0x01, 0x04, len(pat)]) + pat) == (b'\x02', 0x9000)
        assert card.transmit(bytes.fromhex('00B2000400')) == (recs[1], 0x9000)   # current: 2
        assert card.transmit(bytes.fromhex('00B2000200')) == (recs[2], 0x9000)   # next: 3
    card.open_isdr()
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
    handle_notifications(card, dp)
    print('ok: DF link (SAIP linkPath on a DF): 5F50 shows the files of DF.TELECOM, by FID and by path, and stays '
          'the current DF (a path through DF.TELECOM: that DF); enhanced SEARCH RECORD and the record pointer')


def ram_tests(card, dp, upp, testdata, restart):
    """Remote Application Management (TS 102 226 6, GlobalPlatform): an applet loaded,
    installed, listed and deleted by OTA command scripts for the MNO-SD (TAR '000000')"""
    upp = make_aka_variant(upp, tlv(0x80, b'\x01') + tlv(0x81, b'\x00') + tlv(0x82, bytes(16)) +
                           tlv(0x83, bytes(16)), 0x2D)
    (rt, rv), _ = download(card, dp, upp)
    assert rt == 0xA0, rv.hex()
    iccid = dp.iccid
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)
    card.reset()
    lf = jc_applet('FileTest.ijc')
    aes = Ota(True)
    ISD = b'\x00\x00\x00'
    ref = [0x60]

    def ram(script, spi1=0x16):
        ref[0] += 1
        envs = Ota.envelopes_concat(aes.command(ISD, script, spi1=spi1), ref[0])
        assert len(envs) <= 8, len(envs)
        for e in envs[:-1]:
            assert card.transmit(e) == (b'', 0x9000)
        d, sw = card.transmit(envs[-1])
        assert sw == 0x9000, hex(sw)
        tar, st, data = aes.decode_por(d)
        assert tar == ISD, tar.hex()
        return st, data

    def apdu(ins, p1, p2, data=None, le=None):
        return bytes([0x80, ins, p1, p2]) + (bytes([len(data)]) + data if data is not None else b'') + \
            (bytes([le]) if le is not None else b'')

    lv = lambda b: bytes([len(b)]) + b
    lfdb = tlv(0xC4, lf)
    blocks = [lfdb[i:i + 200] for i in range(0, len(lfdb), 200)]
    loads = [apdu(0xE8, 0x80 if k == len(blocks) - 1 else 0x00, k, b) for k, b in enumerate(blocks)]
    params = tlv(0xC9, b'') + tlv(0xEA, tlv(0x81, bytes.fromhex('00' '0100' '00')))   # UICC: full access
    install = apdu(0xE6, 0x04, 0x00, lv(FV_PKG) + lv(FV_AID) + lv(FV_AID) + lv(b'\x00') + lv(params) + b'\x00')
    selectable = apdu(0xE6, 0x08, 0x00, b'\x00\x00' + lv(FV_AID) + lv(b'\x00') + b'\x00\x00')
    # not enough security (no checksum): refused before anything runs
    st, data = ram(apdu(0xE6, 0x02, 0x00, lv(FV_PKG) + b'\x00\x00\x00\x00'), spi1=0x00)
    assert st == 0x0A, st
    # INSTALL [for load] and the LOAD blocks over two secured packets, then INSTALL [for install]
    half = len(loads) // 2
    st, data = ram(apdu(0xE6, 0x02, 0x00, lv(FV_PKG) + b'\x00\x00\x00\x00') + b''.join(loads[:half]))
    assert st == 0 and data == bytes([1 + half]) + b'\x90\x00', (st, data.hex())
    st, data = ram(b''.join(loads[half:]))
    # TS 102 226 5.1.2: a case 4 command last: '61xx' (its '00' through a GET RESPONSE)
    assert st == 0 and data == bytes([len(loads) - half]) + b'\x61\x01', (st, data.hex())
    # the load file alone (no instance yet) survives a restart
    card.cmd('FLUSH')
    card.close()
    card = restart()
    card.reset()
    st, data = ram(apdu(0xF2, 0x20, 0x02, b'\x4f\x00') + b'\x00\xc0\x00\x00\x00')
    assert data[:3] == b'\x02\x90\x00' and find(data[3:], 0xE3)[0][:2 + len(FV_PKG)] == b'\x4f' + lv(FV_PKG), \
        data.hex()
    st, data = ram(install)
    assert st == 0 and data == b'\x01\x61\x01', (st, data.hex())
    # INSTALLED, not SELECTABLE yet; the same instance again: refused
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    assert card.transmit(bytes([d[0], 0xA4, 0x04, 0x00, len(FV_AID)]) + FV_AID)[1] == 0x6A82
    card.transmit(bytes([0x00, 0x70, 0x80, d[0], 0x00]))
    st, data = ram(install)
    assert data == b'\x01\x69\x85', data.hex()
    st, data = ram(selectable + b'\x00\xc0\x00\x00\x00')
    assert st == 0 and data == b'\x02\x90\x00\x00', (st, data.hex())                    # GET RESPONSE
    st, data = ram(selectable)   # only an INSTALLED application is made selectable
    assert data == b'\x01\x69\x85', data.hex()
    # the applet runs: its UICC FileView reads EF.ICCID
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    ch = d[0]
    assert applet_apdu(card, bytes([ch, 0xA4, 0x04, 0x00, len(FV_AID)]) + FV_AID, ch)[1] == 0x9000
    assert applet_apdu(card, bytes([0x80 | ch, 0x40, 0x00, 0x00, 0x01, 0x00]), ch) == (iccid, 0x9000)
    # SET STATUS: locked, the applet is not selectable; unlocked again
    card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    st, data = ram(apdu(0xF0, 0x40, 0x83, FV_AID))
    assert data == b'\x01\x90\x00', data.hex()
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    ch = d[0]
    assert card.transmit(bytes([ch, 0xA4, 0x04, 0x00, len(FV_AID)]) + FV_AID)[1] == 0x6A82
    st, data = ram(apdu(0xF0, 0x40, 0x07, FV_AID))
    assert data == b'\x01\x90\x00', data.hex()
    assert applet_apdu(card, bytes([ch, 0xA4, 0x04, 0x00, len(FV_AID)]) + FV_AID, ch)[1] == 0x9000
    # GET STATUS (applications, load files with modules), GET DATA 'FF21'
    getresp = b'\x00\xc0\x00\x00\x00'
    st, data = ram(apdu(0xF2, 0x40, 0x02, b'\x4f\x00') + getresp)
    assert st == 0 and data[:3] == b'\x02\x90\x00' and find(data[3:], 0xE3)[0][:2 + len(FV_AID)] == \
        b'\x4f' + lv(FV_AID), data.hex()
    st, data = ram(apdu(0xF2, 0x10, 0x02, b'\x4f\x00') + getresp)
    e3 = find(data[3:], 0xE3)[0]
    assert st == 0 and find(e3, 0x4F)[0] == FV_PKG and find(e3, 0x84)[0] == FV_AID, data.hex()
    # a GET RESPONSE shorter than the data: those bytes and '61xx' for the rest; [next] without '6310'
    st, data = ram(apdu(0xF2, 0x40, 0x02, b'\x4f\x00') + b'\x00\xc0\x00\x00\x02')
    assert st == 0 and data[:2] == b'\x02\x61' and len(data) == 5 and data[3] == 0xE3 and data[2] == data[4], \
        data.hex()
    st, data = ram(apdu(0xF2, 0x40, 0x03, b'\x4f\x00'))
    assert data == b'\x01\x69\x85', data.hex()
    st, data = ram(apdu(0xCA, 0xFF, 0x21, le=0x00))
    assert st == 0 and data[3:6] == b'\xff\x21\x0d' and find(data[6:], 0x81)[0] == b'\x01', data.hex()
    # DELETE: not while selected, not the package with an instance left; then with related objects
    st, data = ram(apdu(0xE4, 0x00, 0x00, tlv(0x4F, FV_AID)))
    assert data == b'\x01\x69\x85', data.hex()
    card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    st, data = ram(apdu(0xE4, 0x00, 0x00, tlv(0x4F, FV_PKG)))
    assert data == b'\x01\x69\x85', data.hex()
    st, data = ram(apdu(0xE4, 0x00, 0x80, tlv(0x4F, FV_PKG)))
    assert data == b'\x01\x61\x01', data.hex()
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    ch = d[0]
    assert card.transmit(bytes([ch, 0xA4, 0x04, 0x00, len(FV_AID)]) + FV_AID)[1] == 0x6A82
    card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    st, data = ram(apdu(0xE4, 0x00, 0x00, tlv(0x4F, FV_PKG)))
    assert data == b'\x01\x6a\x88', data.hex()
    av_lf = jc_applet('AvailTest.ijc')
    av_pkg, av_aid = bytes.fromhex('F000000007'), bytes.fromhex('F00000000701')
    av_db = tlv(0xC4, av_lf)
    av_blocks = [av_db[i:i + 200] for i in range(0, len(av_db), 200)]
    av_loads = b''.join(apdu(0xE8, 0x80 if k == len(av_blocks) - 1 else 0x00, k, b) for k, b in enumerate(av_blocks))
    # INSTALL [for load] with a Load File Data Block Hash the file does not match: the last LOAD is
    # refused and nothing is loaded
    st, data = ram(apdu(0xE6, 0x02, 0x00, lv(av_pkg) + b'\x00' + lv(hashlib.sha256(av_lf[1:]).digest()) +
                        b'\x00\x00') + av_loads)
    assert st == 0 and data == bytes([1 + len(av_blocks)]) + b'\x6a\x80', (st, data.hex())
    st, data = ram(apdu(0xF2, 0x20, 0x02, tlv(0x4F, av_pkg)))
    assert data == b'\x01\x6a\x88', data.hex()
    # an applet whose install() registers EVENT_PROACTIVE_HANDLER_AVAILABLE, installed by RAM in a CAT
    # session: its work runs after the installation (not inside it), as a proactive command; its
    # INSTALL [for load] carries the SHA-1 Load File Data Block Hash
    card.reset()
    assert terminal_profile(card) == 0x9000
    tk = tlv(0xC9, b'') + tlv(0xEA, tlv(0x80, bytes.fromhex('01001000' '00' '00' '00' '00')))
    script = apdu(0xE6, 0x02, 0x00, lv(av_pkg) + b'\x00' + lv(hashlib.sha1(av_lf).digest()) + b'\x00\x00') + \
        b''.join(apdu(0xE8, 0x80 if k == len(av_blocks) - 1 else 0x00, k, b) for k, b in enumerate(av_blocks)) + \
        apdu(0xE6, 0x0C, 0x00, lv(av_pkg) + lv(av_aid) + lv(av_aid) + lv(b'\x00') + lv(tk) + b'\x00')
    ref[0] += 1
    envs = Ota.envelopes_concat(aes.command(ISD, script), ref[0])
    for e in envs[:-1]:
        assert card.transmit(e) == (b'', 0x9000)
    d, sw = card.transmit(envs[-1])
    tar, st, data = aes.decode_por(d)
    assert st == 0 and data == bytes([2 + len(av_blocks)]) + b'\x61\x01', (st, data.hex())
    det, tl = stk_fetch(card, sw if sw >> 8 == 0x91 else card.transmit(bytes.fromhex('80F2000000'))[1])
    assert det[1] == 0x21 and stk_get(tl, 0x0D) == b'\x04Ready', tl
    assert stk_tr(card, det) == 0x9000
    st, data = ram(apdu(0xE4, 0x00, 0x80, tlv(0x4F, av_pkg)))
    assert data == b'\x01\x61\x01', data.hex()
    card.open_isdr()
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
    handle_notifications(card, dp)
    print('ok: RAM (TAR 000000): INSTALL [for load], LOAD over two secured packets (kept across a restart), '
          'INSTALL [for install] '
          'with access parameters, [make selectable], SET STATUS lock/unlock, GET STATUS, GET DATA FF21, '
          'DELETE (selected / related); an applet with toolkit work from its install()')
    return card


def ota_script_tests(card):
    """TS 102 226 4 / 5: warnings do not halt a script; a case 4 command answers '61xx' and a
    GET RESPONSE returns its data; long data '62F1'; an RFM script's PIN state is its own"""
    USIM_TAR, UICC_TAR = bytes.fromhex('B00140'), bytes.fromhex('B00120')
    aes = Ota(True)
    aes.cntr = 0x10000   # above the counters the RFM tests used

    def run(tar, script):
        d, sw = card.transmit(Ota.envelope(aes.command(tar, script)))
        assert sw == 0x9000, hex(sw)
        t, st, data = aes.decode_por(d)
        assert t == tar and st == 0, (t.hex(), st)
        return data

    sel_mf_fcp, sel_mf = bytes.fromhex('00A40004023F00'), bytes.fromhex('00A4000C023F00')
    # a warning (an empty VERIFY of ADM1: '63Cx') does not halt the list
    data = run(UICC_TAR, bytes.fromhex('002000' '0A' '00') + sel_mf)
    assert data == b'\x02\x90\x00', data.hex()
    # case 4 last: '61xx'; GET RESPONSE: the FCP
    data = run(UICC_TAR, sel_mf_fcp)
    assert data[0] == 1 and data[1] == 0x61, data.hex()
    data = run(UICC_TAR, sel_mf_fcp + bytes.fromhex('00C0000000'))
    assert data[:3] == b'\x02\x90\x00' and data[3] == 0x62 and len(data) == 3 + 2 + data[4], data.hex()
    assert run(UICC_TAR, bytes.fromhex('00C0000000'))[:3] == b'\x01\x69\x85'           # nothing to get
    # a long file read: '62F1', the data cut to the PoR
    select_usim(card)
    big = None
    for fid in ('6F60', '6F61', '6F62', '6F7B', '6FD9', '6F42', '6F4F', '6FE3', '6FE4', '6F56'):
        d, sw = card.transmit(bytes.fromhex('00A4000402' + fid))
        if sw == 0x9000 and find(parse(d)[1], 0x82)[0][0] & 0x07 == 0x01:   # transparent
            size = find(parse(d)[1], 0x80)[0]
            if size and int.from_bytes(size, 'big') >= 120:
                big = bytes.fromhex(fid)
                break
    assert big, 'no transparent EF of 120 bytes or more in the USIM'
    if big:
        data = run(USIM_TAR, bytes.fromhex('00A4000C02') + big + bytes.fromhex('00B0000000'))
        assert data[:3] == b'\x02\x62\xf1' and len(data) > 60, data.hex()
        # expanded: R-APDUs until the response is full, the cut one '62F1', then the list ends
        rd = tlv(0x22, bytes.fromhex('00B0000000'))
        data = run(USIM_TAR, tlv(0xAA, tlv(0x22, bytes.fromhex('00A4000C02') + big) + rd + rd))
        t, v, _, _ = parse(data)
        assert t == 0xAB and find(v, 0x80)[0] == b'\x02', data.hex()   # the second read was not run
        r = find(v, 0x23)[0]
        assert r[-2:] == b'\x62\xf1', data.hex()
    # the RFM session's PIN state: ADM1 verified in a script does not open the terminal's files
    select_usim(card)
    card.transmit(bytes.fromhex('00A40004026F07'))
    imsi, _ = card.transmit(bytes.fromhex('00B0000009'))
    assert card.transmit(bytes.fromhex('00D6000009') + imsi)[1] == 0x6982
    data = run(USIM_TAR, bytes.fromhex('0020000A08') + b'55555555')
    assert data == b'\x01\x90\x00', data.hex()
    select_usim(card)
    card.transmit(bytes.fromhex('00A40004026F07'))
    assert card.transmit(bytes.fromhex('00D6000009') + imsi)[1] == 0x6982
    print('ok: OTA scripts (TS 102 226): warnings go on, 61xx + GET RESPONSE, 62F1 when cut (compact and '
          'expanded), the script\'s own PIN state')


def bertlv_tests(card, dp, testdata):
    """BER-TLV EFs (TS 102 221 11.3): RETRIEVE DATA / SET DATA on the TS.48 v4 BER-TLV profile"""
    upp = open(os.path.join(testdata, 'TS48v4_SAIP2.3_BERTLV.der'), 'rb').read()
    upp = make_aka_variant(upp, tlv(0x80, b'\x01') + tlv(0x81, b'\x00') + tlv(0x82, bytes(16)) +
                           tlv(0x83, bytes(16)), 0x33)
    (rt, rv), _ = download(card, dp, upp)
    # a 34 KB file system: installed without PSRAM as well (the QEMU build has none)
    assert rt == 0xA0, rv.hex()
    iccid = dp.iccid
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)
    card.reset()

    def select_v2x():
        d, sw = card.transmit(bytes.fromhex('00A4080406') + bytes.fromhex('7F105F3E4F02'))
        assert sw == 0x9000, hex(sw)
        return d

    def retrieve(tag):
        d, sw = card.transmit(bytes.fromhex('80CB0080') + bytes([len(tag)]) + tag + b'\x00')
        out = d
        while sw == 0x62F1:
            d, sw = card.transmit(bytes.fromhex('80CB000000'))
            out += d
        return out, sw

    def set_data(obj, block=200):
        d, sw = card.transmit(bytes.fromhex('80DB0080') + bytes([len(obj[:block])]) + obj[:block])
        for o in range(block, len(obj), block):
            if sw != 0x9000:
                break
            d, sw = card.transmit(bytes.fromhex('80DB0000') + bytes([len(obj[o:o + block])]) + obj[o:o + block])
        return sw

    fcp = select_v2x()
    assert find(parse(fcp)[1], 0x82)[0][0] & 0x3F == 0x39, fcp.hex()           # BER-TLV structure
    assert card.transmit(bytes.fromhex('00B0000010'))[1] == 0x6981               # not transparent
    assert card.transmit(bytes.fromhex('00CB008001' + '5C00'))[1] == 0x6D00     # proprietary class only
    assert retrieve(b'\x5c') == (b'\x5c\x00', 0x9000)                            # empty: no tags
    assert set_data(tlv(0x80, b'abc')) == 0x6982                                 # UPDATE needs ADM1
    pins = get_pins(upp)
    assert card.transmit(bytes.fromhex('0020000A08') + pins[0x0A])[1] == 0x9000
    assert set_data(tlv(0x80, b'abc')) == 0x9000
    assert retrieve(b'\x80') == (tlv(0x80, b'abc'), 0x9000)
    big = bytes(range(256)) * 2 + bytes(88)                                       # 600 bytes: 3 blocks each way
    assert set_data(tlv(0xC1, big)) == 0x9000
    assert retrieve(b'\xc1') == (tlv(0xC1, big), 0x9000)
    assert set_data(tlv(0xDF20, b'two-byte tag')) == 0x9000
    assert set_data(tlv(0x80, b'replaced')) == 0x9000                            # replace: moved to the end
    assert retrieve(b'\x5c') == (bytes.fromhex('5c04c1df2080'), 0x9000)
    assert retrieve(b'\x80') == (tlv(0x80, b'replaced'), 0x9000)
    assert retrieve(b'\xdf\x20') == (tlv(0xDF20, b'two-byte tag'), 0x9000)
    assert set_data(tlv(0xC2, bytes(600))) == 0x6A84                             # 1024-byte file: no room
    assert retrieve(b'\xc2')[1] == 0x6A88
    assert card.transmit(bytes.fromhex('80DB008001C1'))[1] == 0x9000           # the tag alone: delete
    assert retrieve(b'\xc1')[1] == 0x6A88
    assert retrieve(b'\x5c') == (bytes.fromhex('5c03df2080'), 0x9000)
    assert card.transmit(bytes.fromhex('80CB000000'))[1] == 0x6985               # no RETRIEVE in progress
    # a SET DATA in several blocks that is not completed: neither the old nor the new object stays
    assert set_data(tlv(0xC3, b'old')) == 0x9000
    obj = tlv(0xC3, bytes(300))
    assert card.transmit(bytes.fromhex('80DB0080') + bytes([200]) + obj[:200])[1] == 0x9000
    assert retrieve(b'\xc3')[1] == 0x6A88                                        # staged: not there yet
    assert set_data(tlv(0xC4, b'other')) == 0x9000                               # ends the first transfer
    assert card.transmit(bytes.fromhex('80DB000064') + obj[200:300])[1] == 0x6985
    assert retrieve(b'\xc3')[1] == 0x6A88
    assert card.transmit(bytes.fromhex('80DB008001C4'))[1] == 0x9000
    # kept across a card reset (written to the file system)
    card.reset()
    select_v2x()
    assert retrieve(b'\x80') == (tlv(0x80, b'replaced'), 0x9000)
    # RETRIEVE DATA on a transparent EF
    card.transmit(bytes.fromhex('00A40004023F00'))
    card.transmit(bytes.fromhex('00A40004022FE2'))
    assert retrieve(b'\x5c')[1] == 0x6981
    card.open_isdr()
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
    handle_notifications(card, dp)
    print('ok: BER-TLV EF: RETRIEVE DATA / SET DATA (tag list, multi-block 62F1, replace, delete, 6A84, ADM)')


def ppr_tests(card, dp, upp):
    """Profile Policy Rules (SGP.22 2.9): Profile Owner, forbidden PPR1, PPR1/PPR2 effects"""
    def forbidden():
        card.open_isdr()
        v = parse(card.es10(tlv(0xBF22, b'')))[1]
        f = find(v, 0x99)
        return f[0] if f else None

    def install(extra, xor):
        dp.extra_metadata = extra
        try:
            (rt, rv), _ = download(card, dp, make_aka_variant(upp, tlv(0x80, b'\x01') + tlv(0x81, b'\x00') +
                                                              tlv(0x82, bytes(16)) + tlv(0x83, bytes(16)), xor))
        finally:
            dp.extra_metadata = b''
        handle_notifications(card, dp)
        return (None if rt == 0xA0 else find(rv, 0x81)[0][0]), dp.iccid

    PPR1, PPR2 = tlv(0x99, b'\x06\x40'), tlv(0x99, b'\x05\x20')
    owner = tlv(0xB7, tlv(0x80, b'\x00\xf1\x10'))
    assert list_profiles(card) == [] and forbidden() is None
    assert install(PPR1, 0x44)[0] == 15                        # PPRs need the Profile Owner: pprNotAllowed
    assert install(PPR2, 0x44)[0] == 15
    err, ic1 = install(owner + PPR1, 0x44)
    assert err is None
    assert forbidden() == b'\x06\x40'                          # an Operational Profile: PPR1 forbidden now
    assert install(owner + PPR1, 0x45)[0] == 15
    err, ic2 = install(owner + PPR2, 0x46)
    assert err is None
    # PPR2: deletion not allowed; PPR1: disabling (and enabling another) not allowed once enabled
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, ic2))) == b'\x03'
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, ic1)) + tlv(0x81, b'\x00'))) == b'\x00'
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, ic1)) + tlv(0x81, b'\x00'))) == b'\x03'
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, ic2)) + tlv(0x81, b'\x00'))) == b'\x03'
    handle_notifications(card, dp)
    # eUICCMemoryReset (deleteOperationalProfiles) removes them regardless
    assert es10_result(card, tlv(0xBF34, tlv(0x82, b'\x07\x80'))) == b'\x00'
    handle_notifications(card, dp)
    assert list_profiles(card) == [] and forbidden() is None
    print('ok: PPRs: Profile Owner required, PPR1 forbidden with an Operational Profile (EUICCInfo2 + install), '
          'PPR1 disable / PPR2 delete refused')


def crl_tests(card, dp, upp, testdata, curve):
    """ES10b.LoadCRL (SGP.22 v2 5.7.12) with CRLs signed by the SGP.26 test CI; revoked SM-DP+ certificates"""
    import datetime
    ci_key = serialization.load_pem_private_key(
        open(os.path.join(testdata, 'ci', 'SK_CI_ECDSA_%s.pem' % curve), 'rb').read(), None)
    now = datetime.datetime(2026, 1, 1)

    def make_crl(number, revoked=(), key=None, aki=None, base=None, part=None, remove=(), critical_ext=False):
        b = x509.CertificateRevocationListBuilder().issuer_name(dp.auth_cert.issuer).last_update(now) \
            .next_update(now + datetime.timedelta(days=365))
        b = b.add_extension(x509.AuthorityKeyIdentifier(aki or dp.ci_ski, None, None), False)
        b = b.add_extension(x509.CRLNumber(number), False)
        if base is not None:
            b = b.add_extension(x509.DeltaCRLIndicator(base), True)
        if part:   # id-rspExt = 2.23.146.1.2.0 (SGP.22 ASN.1): totalPartialCrlNumber .2, partialCrlNumber .3
            for oid, v in (('2.23.146.1.2.0.2', part[1]), ('2.23.146.1.2.0.3', part[0])):
                b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), bytes([2, 1, v])), False)
        if critical_ext:   # issuingDistributionPoint, critical: a scope the card cannot honour
            b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier('2.5.29.28'), b'\x30\x03\x81\x01\xff'),
                                True)
        for s in revoked:
            b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s).revocation_date(now).build())
        for s in remove:
            b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s).revocation_date(now)
                                          .add_extension(x509.CRLReason(x509.ReasonFlags.remove_from_crl), False).build())
        return b.sign(key or ci_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def load(crl_der):
        card.open_isdr()
        r = card.es10(tlv(0xBF35, tlv(0xA0, parse(crl_der)[1])))
        t, v, _, _ = parse(r)
        et, ev, _, _ = parse(v)
        if et == 0x81:
            return int.from_bytes(ev, 'big')
        assert et == 0xA0, r.hex()
        mp = find(ev, 0xA0)[0]
        # missingParts SEQUENCE OF SEQUENCE { number [0] INTEGER } (automatic tags)
        out = []
        for x in children(mp) if mp is not None else []:
            assert x[0] == 0x30, r.hex()
            n = find(x[1], 0x80)[0]
            assert n is not None, r.hex()
            out.append(int.from_bytes(n, 'big'))
        return out

    def can_download():
        (rt, rv), _ = download(card, dp, upp)
        assert rt == 0xA0, rv.hex()
        handle_notifications(card, dp)
        assert es10_result(card, tlv(0xBF33, tlv(0x5A, dp.iccid))) == b'\x00'
        handle_notifications(card, dp)

    def prepare_error():
        """AuthenticateServer, then PrepareDownload: its error code (None if it succeeded)"""
        card.open_isdr()
        info1 = card.es10(tlv(0xBF20, b''))
        chal = find(parse(card.es10(tlv(0xBF2E, b'')))[1], 0x80)[0]
        ss1, sig1 = dp.initiate_authentication(chal, info1)
        ctx = tlv(0xA0, tlv(0x80, b'TS48') + tlv(0xA1, tlv(0x80, bytes(8)) + tlv(0xA1, b'')))
        auth = card.es10(tlv(0xBF38, ss1 + tlv(0x5F37, sig1) + tlv(0x04, dp.ci_ski) +
                             dp.auth_cert.public_bytes(serialization.Encoding.DER) + ctx))
        assert parse(parse(auth)[1])[0] == 0xA0, auth.hex()
        t, v, _, _ = parse(card.es10(dp.authenticate_client(auth, upp)))
        et, ev, _, _ = parse(v)
        card.es10(tlv(0xBF41, tlv(0x80, dp.tid) + tlv(0x81, b'\x00')))      # CancelSession
        return int.from_bytes(find(ev, 0x02)[0], 'big') if et == 0xA1 else None

    other = ec.generate_private_key(ci_key.curve)
    assert load(b'\x30\x00') == 2                                         # empty CRL: invalidCRLFormat (as commercial)
    assert load(make_crl(5, key=other)) == 1                               # invalidSignature
    assert load(make_crl(5, aki=bytes(20))) == 4                           # verificationKeyNotFound
    assert load(make_crl(5, revoked=[12345])) == []
    can_download()
    assert load(make_crl(3)) == 5                                          # fresherCrlAlreadyLoaded
    assert load(make_crl(6, revoked=[12345, dp.auth_cert.serial_number])) == []
    download(card, dp, upp, expect_auth_error=1)                           # DPauth revoked: invalidCertificate
    assert load(make_crl(7, base=99)) == 6                                 # delta without its base: baseCrlMissing
    assert load(make_crl(7, base=6, remove=[dp.auth_cert.serial_number],
                         revoked=[dp.pb_cert.serial_number])) == []        # delta: DPauth back, DPpb revoked
    assert prepare_error() == 1                                            # PrepareDownload: invalidCertificate
    assert load(make_crl(20, revoked=[dp.pb_cert.serial_number], part=(1, 2))) == [2]   # partitioned: part 2 missing
    assert prepare_error() == 1
    assert load(make_crl(20, revoked=[777], part=(2, 2))) == []
    assert load(make_crl(21, revoked=[dp.auth_cert.serial_number])) == []
    download(card, dp, upp, expect_auth_error=1)
    # a newer partitioned CRL is staged: until its last part, the one in force still applies
    assert load(make_crl(30, part=(1, 2))) == [2]
    download(card, dp, upp, expect_auth_error=1)
    assert load(make_crl(30, part=(2, 2))) == []
    can_download()
    assert load(make_crl(31, critical_ext=True)) == 2                      # unknown critical extension
    assert load(make_crl(31)) == []
    print('ok: LoadCRL: CI signature/key checks, fresher/base/partitioned/delta CRLs, revoked DPauth/DPpb refused')


DC_NOTIF_ADDRESS = 'dc-notify.example.com'


def dc_authenticate(card, dp, iccid, expect_error=None):
    """Common Mutual Authentication with ctxParamsForDeviceChange (SGP.22 v3.1 3.11.1 step 5)"""
    card.open_isdr()
    info1 = card.es10(tlv(0xBF20, b''))
    chal = find(parse(card.es10(tlv(0xBF2E, b'')))[1], 0x80)[0]
    ss1, sig1 = dp.initiate_authentication(chal, info1)
    dev_info = tlv(0xA1, tlv(0x80, bytes(8)) + tlv(0xA1, b''))
    ctx = tlv(0xA1, tlv(0x5A, iccid) + dev_info + tlv(0x5A, bytes(16)))   # + targetEidValue
    req = tlv(0xBF38, ss1 + tlv(0x5F37, sig1) + tlv(0x04, dp.ci_ski) +
              dp.auth_cert.public_bytes(serialization.Encoding.DER) + ctx)
    t, v, _, _ = parse(card.es10(req))
    et, ev, _, _ = parse(v)
    if expect_error is not None:
        assert et == 0xA1 and find(ev, 0x02)[0] == bytes([expect_error]), v.hex()
        return None
    assert et == 0xA0, v.hex()
    kids = children(ev)
    es1 = kids[0][1]
    assert find(es1, 0x80)[0] == dp.tid
    assert find(es1, 0xA1)[1].startswith(tlv(0xA1, b'')[:1])     # ctxParams1 echoed in euiccSigned1
    euicc_cert = x509.load_der_x509_certificate(kids[2][2])
    verify_raw(euicc_cert.public_key(), kids[1][1], kids[0][2])
    dp.euicc_cert, dp.euicc_sig1 = euicc_cert, kids[1][1]
    dp.eid = bytes.fromhex(euicc_cert.subject.get_attributes_for_oid(x509.NameOID.SERIAL_NUMBER)[0].value)
    return True


def dc_prepare(card, dp, hash_cc=None, tamper=False):
    """ES9+.AuthenticateClient (smdpSigned4) -> ES10b.PrepareDeviceChange"""
    ss4 = tlv(0x30, tlv(0x80, dp.tid) + tlv(0x01, b'\xFF' if hash_cc else b'\x00'))
    sig4 = dp.sign_auth(ss4 + tlv(0x5F37, dp.euicc_sig1))
    if tamper:
        sig4 = bytes([sig4[0] ^ 1]) + sig4[1:]
    r = card.es10(tlv(0xBF4D, ss4 + tlv(0x5F37, sig4) + (tlv(0x04, hash_cc) if hash_cc else b'')))
    t, v, _, _ = parse(r)
    assert t == 0xBF4D
    ct, cv, _, _ = parse(v)
    if ct == 0xA1:
        return int.from_bytes(find(cv, 0x02)[0], 'big')
    kids = children(cv)
    es3, es3_raw, sig3 = kids[0][1], kids[0][2], kids[1][1]
    verify_raw(dp.euicc_cert.public_key(), sig3, es3_raw + tlv(0x5F37, sig4))
    assert find(es3, 0x80)[0] == dp.tid
    if hash_cc:
        assert find(es3, 0x04)[0] == hash_cc
    dp.euicc_sig3 = sig3
    dp.eac_euicc_otpk = find(es3, 0x5F49)[0]
    assert dp.eac_euicc_otpk and len(dp.eac_euicc_otpk) == 65
    return 0


def dc_data(iccid, ac, delete, notif=True):
    d = tlv(0x5A, iccid) + tlv(0x80, ac.encode())
    if delete:
        d += tlv(0x81, b'')
    if notif:
        d += tlv(0x82, b'') + tlv(0x83, DC_NOTIF_ADDRESS.encode())
    return d


def dc_verify(card, dp, data, encrypt, tamper=False):
    """ES9+.ConfirmDeviceChange (smdpSigned5) -> ES10b.VerifyDeviceChange"""
    if encrypt:
        ot = ec.generate_private_key(dp.curve)
        dp_otpk = ot.public_key().public_bytes(serialization.Encoding.X962,
                                               serialization.PublicFormat.UncompressedPoint)
        z = ot.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(dp.curve, dp.eac_euicc_otpk))
        host_id = b'dc-e2e'
        bsp = Bsp.from_shared_secret(z, host_id, dp.eid)
        seq87 = bsp.segments(0x87, tlv(0x30, data), True, size=40)   # several 87 blocks
        enc = tlv(0xA6, tlv(0x80, b'\x88') + tlv(0x81, b'\x10') + tlv(0x84, host_id)) + \
            tlv(0x5F49, dp_otpk) + tlv(0xA1, b''.join(seq87))
        dcr = tlv(0xA1, enc)
    else:
        dcr = tlv(0xA0, data)
    ss5 = tlv(0x30, tlv(0x80, dp.tid) + tlv(0xA1, dcr))
    sig5 = dp.sign_auth(ss5 + tlv(0x5F37, dp.euicc_sig3))
    if tamper:
        sig5 = bytes([sig5[0] ^ 1]) + sig5[1:]
    t, v, _, _ = parse(card.es10(tlv(0xBF4B, ss5 + tlv(0x5F37, sig5))))
    assert t == 0xBF4B
    ct, cv, _, _ = parse(v)
    if ct == 0x81:
        return int.from_bytes(cv, 'big'), None
    assert ct == 0xA0
    return 0, cv


def device_change_tests(card, dp, upp):
    """SGP.22 v3.1 Device Change on the old device (3.11.1), with a v3 SM-DP+ emulation"""
    ac_new = '1$%s$DC-MATCHING-ID' % SMDP_ADDRESS
    dcc = tlv(0xBF20, tlv(0xA0, tlv(0x80, SMDP_ADDRESS.encode()) + tlv(0x82, b'')))   # requestToDp, eidRequired
    dp.extra_metadata = dcc
    try:
        (rt, rv), _ = download(card, dp, upp)
    finally:
        dp.extra_metadata = b''
    assert rt == 0xA0
    iccid = dp.iccid
    handle_notifications(card, dp)
    # EUICCInfo2: deviceChangeSupport(11) + encryptedDeviceChangeDataSupport(12)
    caps = find(parse(card.es10(tlv(0xBF22, b'')))[1], 0x88)[0]
    bits = int.from_bytes(caps[1:], 'big') >> caps[0]
    nbits = (len(caps) - 1) * 8 - caps[0]
    assert (bits >> (nbits - 1 - 11)) & 1 and (bits >> (nbits - 1 - 12)) & 1, caps.hex()
    # the LPA reads the DeviceChangeConfiguration from the profile metadata
    r = card.es10(tlv(0xBF2D, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x5C, bytes.fromhex('5ABF20'))))
    e = find(find(parse(r)[1], 0xA0)[0], 0xE3)[0]
    assert find(e, 0xBF20)[1] == dcc, r.hex()

    # unknown ICCID -> invalidIccid(14)
    dc_authenticate(card, dp, bytes(10), expect_error=14)
    # PrepareDeviceChange needs a Device Change session: after a common (download)
    # authentication it is refused with noSession, echoing the request's transactionId
    card.open_isdr()
    info1 = card.es10(tlv(0xBF20, b''))
    chal = find(parse(card.es10(tlv(0xBF2E, b'')))[1], 0x80)[0]
    ss1, sig1 = dp.initiate_authentication(chal, info1)
    ctx = tlv(0xA0, tlv(0x80, b'X') + tlv(0xA1, tlv(0x80, bytes(8)) + tlv(0xA1, b'')))
    r = card.es10(tlv(0xBF38, ss1 + tlv(0x5F37, sig1) + tlv(0x04, dp.ci_ski) +
                      dp.auth_cert.public_bytes(serialization.Encoding.DER) + ctx))
    dp.euicc_sig1 = children(parse(parse(r)[1])[1])[1][1]
    ss4 = tlv(0x30, tlv(0x80, dp.tid) + tlv(0x01, b'\x00'))
    r = card.es10(tlv(0xBF4D, ss4 + tlv(0x5F37, dp.sign_auth(ss4 + tlv(0x5F37, dp.euicc_sig1)))))
    et, ev, _, _ = parse(parse(r)[1])
    assert et == 0xA1 and find(ev, 0x02)[0] == b'\x04' and find(ev, 0x80)[0] == dp.tid, r.hex()
    # PrepareDeviceChange: bad smdpSignature4 -> invalidSignature, session gone
    dc_authenticate(card, dp, iccid)
    assert dc_prepare(card, dp, tamper=True) == 2
    assert dc_prepare(card, dp) == 4          # noSession
    print('ok: Device Change context in AuthenticateServer (invalidIccid), PrepareDeviceChange checks')

    # delayed Device Change: VerifySmdpResponse (smdpSigned6) ends the session
    dc_authenticate(card, dp, iccid)
    ss6 = tlv(0x30, tlv(0x80, dp.tid) + tlv(0xA0, tlv(0x80, b'\x05') + tlv(0x81, b'dc-session-1')))
    r = card.es10(tlv(0xBF60, ss6 + tlv(0x5F37, dp.sign_auth(ss6 + tlv(0x5F37, dp.euicc_sig1)))))
    assert r == tlv(0xBF60, tlv(0x80, b'')), r.hex()
    assert dc_prepare(card, dp) == 4
    print('ok: VerifySmdpResponse (delayed Device Change)')

    # Device Change keeping the old profile, plain DeviceChangeData
    dc_authenticate(card, dp, iccid)
    cc = hashlib.sha256(hashlib.sha256(b'12345678').digest() + dp.tid).digest()
    assert dc_prepare(card, dp, hash_cc=cc) == 0
    code, out = dc_verify(card, dp, dc_data(iccid, ac_new, delete=False, notif=False), encrypt=False, tamper=True)
    assert code == 2
    dc_authenticate(card, dp, iccid)
    assert dc_prepare(card, dp) == 0
    code, out = dc_verify(card, dp, dc_data(iccid, ac_new, delete=False, notif=False), encrypt=False)
    assert code == 0 and find(out, 0x80)[0] == ac_new.encode() and find(out, 0x5A)[0] == iccid
    assert [p['0x5a'] for p in list_profiles(card)] == [iccid]
    print('ok: Device Change with plain DeviceChangeData (hashCc, bad smdpSignature5 rejected)')

    # Device Change with encrypted DeviceChangeData and deletion of the old profile
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)
    dc_authenticate(card, dp, iccid)
    assert dc_prepare(card, dp) == 0
    data = dc_data(iccid, ac_new, delete=True)
    code, _ = dc_verify(card, dp, data, encrypt=True)
    assert code == 8                           # profileNotInDisabledState: session kept
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    code, out = dc_verify(card, dp, data, encrypt=True)
    assert code == 0, code
    assert find(out, 0x80)[0] == ac_new.encode() and find(out, 0x83)[0] == DC_NOTIF_ADDRESS.encode()
    assert list_profiles(card) == []
    # delete notifications: the one for the Device Change notificationAddress is created last
    addrs = []
    for seq, ev in notifications(card):
        r = card.es10(tlv(0xBF2B, tlv(0xA0, der_uint(0x80, seq))))
        lt, lv, _, _ = parse(parse(r)[1])
        (pt, pv, praw), = children(lv)
        md = children(pv)[0][1]
        addrs.append((find(md, 0x81)[0], find(md, 0x0C)[0].decode()))
    assert addrs[-1] == (b'\x04\x10', DC_NOTIF_ADDRESS), addrs
    assert (b'\x04\x10', SMDP_ADDRESS) in addrs
    handle_notifications(card, dp)
    print('ok: Device Change with encrypted DeviceChangeData (BSP), old profile deleted, '
          'Delete Notification for Device Change last')


APPLET_PKG = bytes.fromhex('F000000001')
APPLET_AID = bytes.fromhex('F00000000101')


def with_applet(upp, load_file, pkg=APPLET_PKG, cls=APPLET_AID, inst=APPLET_AID, mandated=True, toolkit=None,
                access=None):
    """profile package + PE-Application (TCA SAIP 8.7) carrying an applet; inserted before PE-End.
    toolkit: UICC Toolkit Application specific parameters (TS 102 226 8.2.1.3.2.2.1)"""
    pes, o = [], 0
    while o < len(upp):
        t, v, raw, o = parse(upp, o)
        pes.append((t, raw))
    hdr = (tlv(0x80, b'') if mandated else b'') + tlv(0x81, b'\x50')
    app = tlv(0xA8, tlv(0xA0, hdr) +
              tlv(0xA1, tlv(0x4F, pkg) + tlv(0xC4, load_file)) +
              tlv(0xA2, tlv(0x30, tlv(0x4F, pkg) + tlv(0x4F, cls) + tlv(0x4F, inst) +
                              tlv(0x82, b'\x00\x00\x00') + tlv(0x83, b'\x07') + tlv(0xC9, b'') +
                              (tlv(0xEA, (tlv(0x80, toolkit) if toolkit is not None else b'') +
                                   (tlv(0x81, access) if access is not None else b''))
                               if toolkit is not None or access is not None else b''))))
    out = b''
    for t, raw in pes:
        if t == 0xAA:
            out += app
        out += raw
    return out


def applet_apdu(card, apdu, channel=0):
    d, sw = card.transmit(apdu)
    if sw >> 8 == 0x61:
        d, sw = card.transmit(bytes([channel, 0xC0, 0x00, 0x00, sw & 0xFF]))
    return d, sw


def javacard_tests(card, dp, upp, testdata, restart):
    """Java Card applet delivered in the profile (PE-Application): installed with the profile,
    selectable while it is enabled, persistent, deleted with it"""
    lf = jc_applet('TestApplet.ijc')
    upp_app = with_applet(upp, lf)
    card.apdus = 0
    (rt, rv), _ = download(card, dp, upp_app)
    assert rt == 0xA0, 'install with applet failed: %s' % rv.hex()
    iccid = dp.iccid
    handle_notifications(card, dp)
    sel = bytes.fromhex('00A4040006') + APPLET_AID
    card.reset()
    d, sw = applet_apdu(card, sel)
    assert sw == 0x6A82, 'applet of a disabled profile must not be selectable: %04X' % sw
    card.open_isdr()
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)
    card.reset()
    d, sw = applet_apdu(card, sel)
    assert sw == 0x9000 and d == b'\x6F\x00', (hex(sw), d.hex())
    d, sw = applet_apdu(card, bytes.fromhex('8001000004DEADBEEF'))
    assert sw == 0x9000 and d == bytes.fromhex('DEADBEEF')
    for want in (1, 2):
        d, sw = applet_apdu(card, bytes.fromhex('8002000002'))
        assert sw == 0x9000 and d == bytes([0, want])
    d, sw = applet_apdu(card, bytes.fromhex('800B000003616263'))
    assert sw == 0x9000 and d == hashlib.sha256(b'abc').digest()
    d, sw = applet_apdu(card, bytes.fromhex('800A000001'))
    assert sw == 0x9000 and d == b'\x3F'
    d, sw = applet_apdu(card, bytes.fromhex('800600000439393939'))
    assert sw == 0x63C2
    # while the applet is selected on channel 0, commands go to it; the file
    # system of the profile is reachable on another logical channel
    d, sw = card.transmit(bytes.fromhex('00A40004023F00'))
    assert sw == 0x6E00, hex(sw)               # SELECT by FID went to the applet (it only takes CLA 80)
    # card-level commands stay the card's: STATUS, and SELECT by AID (data received at once on T=0)
    d, sw = card.transmit(bytes.fromhex('80F2000C00'))
    assert sw == 0x9000, hex(sw)
    d, sw = card.transmit(bytes([0x00, 0xA4, 0x04, 0x00, 16]) + ISDR_AID)
    assert sw == 0x9000 and d[0] == 0x6F, (hex(sw), d.hex())        # the ISD-R's FCI
    d, sw = applet_apdu(card, sel)                 # back to the applet for the rest
    assert sw == 0x9000
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    assert sw == 0x9000 and d == b'\x01'
    d, sw = card.transmit(bytes.fromhex('01A40004023F00'))
    assert sw >> 8 in (0x61, 0x90)
    d, sw = card.transmit(bytes.fromhex('0070800100'))
    print('ok: Java Card applet from PE-Application: SELECT, echo, persistent counter, SHA-256, '
          'exceptions, OwnerPIN')
    card.cmd('FLUSH')
    card.close()
    card = restart()
    card.reset()
    d, sw = applet_apdu(card, sel)
    assert sw == 0x9000
    d, sw = applet_apdu(card, bytes.fromhex('8002000002'))
    assert sw == 0x9000 and d == b'\x00\x03', 'applet state not persisted: %s' % d.hex()
    print('ok: applet state persisted across restart')
    card.open_isdr()
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    card.reset()
    d, sw = applet_apdu(card, sel)
    assert sw == 0x6A82
    card.open_isdr()
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
    handle_notifications(card, dp)
    # same package can be installed again (it was deleted with the profile)
    (rt, rv), _ = download(card, dp, upp_app)
    assert rt == 0xA0
    card.open_isdr()
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, dp.iccid))) == b'\x00'
    handle_notifications(card, dp)
    # broken load file -> installation fails with a signed error result
    (rt, rv), _ = download(card, dp, with_applet(upp, lf[:200]))
    assert rt == 0xA1, rv.hex()
    assert list_profiles(card) == []
    handle_notifications(card, dp)
    # the TCA SAIP 3.0 sample toolkit applet (annex C 11.2.13, imports uicc.usim.toolkit of TS 31.130)
    # with its toolkit parameters (TAR 112233); without them (not a toolkit applet) its install() fails
    stk = jc_applet('saip_applet1.ijc')
    stk_aids = (bytes.fromhex('A000000559101001'), bytes.fromhex('A000000559101001112233'),
                bytes.fromhex('A00000055910100111223301'))
    (rt, rv), _ = download(card, dp, with_applet(upp, stk, *stk_aids, mandated=True))
    assert rt == 0xA1 and find(rv, 0x81)[0] == b'\x0c', rv.hex()   # pePprocessingError
    assert list_profiles(card) == []
    handle_notifications(card, dp)
    (rt, rv), _ = download(card, dp, with_applet(upp, stk, *stk_aids, mandated=True,
                                                 toolkit=bytes.fromhex('0100000000000311223300')))
    assert rt == 0xA0, rv.hex()
    card.open_isdr()
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, dp.iccid))) == b'\x00'
    handle_notifications(card, dp)
    print('ok: applet deleted with its profile; invalid load file rejected; TCA SAIP sample toolkit applet '
          '(uicc.usim.toolkit) installed with its toolkit parameters')
    return card


# ------------------------------------------------- UICC toolkit applets

TK_PKG = bytes.fromhex('F000000002')
TK_AID = bytes.fromhex('F00000000201')
TP_FULL = bytes.fromhex('FFFFFFFF7F9F00DFFF00')


def stk_tlvs(body):
    out, i = [], 0
    while i < len(body):
        t, n, o = body[i], body[i + 1], 2
        if n == 0x81:
            n, o = body[i + 2], 3
        out.append((t, body[i + o:i + o + n]))
        i += o + n
    return out


def stk_fetch(card, sw):
    """FETCH: (command details, [(tag, value)])"""
    assert sw >> 8 == 0x91, 'no proactive command pending: %04X' % sw
    d, sw2 = card.transmit(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
    assert sw2 == 0x9000 and d[0] == 0xD0, (hex(sw2), d.hex())
    tl = stk_tlvs(d[3:] if d[1] == 0x81 else d[2:])
    assert tl[0][0] & 0x7F == 0x01 and len(tl[0][1]) == 3, tl
    return tl[0][1], tl


def stk_tr(card, det, result=0x00, extra=b''):
    tr = b'\x81\x03' + det + bytes.fromhex('82028281') + bytes([0x83, 1, result]) + extra
    return card.transmit(bytes([0x80, 0x14, 0x00, 0x00, len(tr)]) + tr)[1]


def stk_menu_select(card, item):
    env = bytes([0xD3, 0x07, 0x82, 0x02, 0x01, 0x81, 0x90, 0x01, item])
    return card.transmit(bytes([0x80, 0xC2, 0x00, 0x00, len(env)]) + env)[1]


def stk_items(tl):
    return [(v[0], v[1:].decode('latin-1')) for t, v in tl if t & 0x7F == 0x0F and v]


def stk_get(tl, tag):
    return next((v for t, v in tl if t & 0x7F == tag), None)


def stk_start(card):
    """reset + TERMINAL PROFILE; returns the SET UP MENU items"""
    card.reset()
    d, sw = card.transmit(bytes([0x80, 0x10, 0x00, 0x00, len(TP_FULL)]) + TP_FULL)
    det, tl = stk_fetch(card, sw)
    assert det[1] == 0x25, det.hex()
    assert stk_tr(card, det) == 0x9000
    return stk_items(tl)


def tk_state(card):
    """the test applet's counters, read on a logical channel"""
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    assert sw == 0x9000, hex(sw)
    ch = d[0]
    d, sw = applet_apdu(card, bytes([ch, 0xA4, 0x04, 0x00, len(TK_AID)]) + TK_AID, ch)
    assert sw == 0x9000, hex(sw)
    d, sw = applet_apdu(card, bytes([0x80 | ch, 0x01, 0x00, 0x00, 0x08]), ch)
    assert sw == 0x9000 and len(d) == 8, (hex(sw), d.hex())
    card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    return {'selections': int.from_bytes(d[0:2], 'big'), 'downloads': int.from_bytes(d[2:4], 'big'),
            'item': d[4], 'result': d[5], 'flags': d[6], 'echo': d[7]}


EV_PKG = bytes.fromhex('F000000003')
EV_AID = bytes.fromhex('F00000000301')


def ev_state(card):
    """the EventToolkit applet's counters, read on a logical channel (91xx: a command waits)"""
    ok = lambda sw: sw == 0x9000 or sw >> 8 == 0x91
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    assert ok(sw), hex(sw)
    ch = d[0]
    d, sw = applet_apdu(card, bytes([ch, 0xA4, 0x04, 0x00, len(EV_AID)]) + EV_AID, ch)
    assert ok(sw), hex(sw)
    d, sw = applet_apdu(card, bytes([0x80 | ch, 0x01, 0x00, 0x00, 42]), ch)
    assert ok(sw) and len(d) == 42, (hex(sw), d.hex())
    card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    names = ('locations', 'activities', 'statuses', 'timers', 'calls', 'unrec', 'firsts', 'caps', 'chan_events')
    st = {n: int.from_bytes(d[2 * i:2 * i + 2], 'big') for i, n in enumerate(names)}
    st.update(loc=d[18], flags=d[19], timer=d[20], chan=d[21], result=d[22])
    st.update(ext=int.from_bytes(d[23:25], 'big'), rem=int.from_bytes(d[25:27], 'big'),
              pos=int.from_bytes(d[27:29], 'big'), len=int.from_bytes(d[29:31], 'big'), flags2=d[31],
              avail=int.from_bytes(d[32:34], 'big'), deselects=int.from_bytes(d[34:36], 'big'),
              cbs=int.from_bytes(d[36:38], 'big'), cb_len=int.from_bytes(d[38:40], 'big'),
              ussds=int.from_bytes(d[40:42], 'big'))
    return st


def envelope(card, env):
    return card.transmit(bytes([0x80, 0xC2, 0x00, 0x00, len(env)]) + env)


def toolkit_event_tests(card, dp, upp, testdata):
    """toolkit applet events (ETSI TS 102 241 6.2): event download with SET UP EVENT LIST, STATUS
    polling with POLL INTERVAL, timers, channels, call control and unrecognized envelopes with the
    EnvelopeResponseHandler, first command after ATR, terminal capability"""
    lf = jc_applet('EventToolkit.ijc')
    # priority 2, 1 timer, text 16, no menu entries; 1 channel, MSL 00, no TAR, no services
    params = bytes.fromhex('02011000' '01' '00' '00' '00')
    (rt, rv), _ = download(card, dp, with_applet(upp, lf, EV_PKG, EV_AID, EV_AID, toolkit=params))
    assert rt == 0xA0, 'install with toolkit applet failed: %s' % rv.hex()
    iccid = dp.iccid
    card.open_isdr()
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)

    # a CAT session: SET UP MENU, then SET UP EVENT LIST and POLL INTERVAL (system commands)
    card.reset()
    d, sw = card.transmit(bytes([0x80, 0x10, 0x00, 0x00, len(TP_FULL)]) + TP_FULL)
    det, tl = stk_fetch(card, sw)
    assert det[1] == 0x25, det.hex()
    det, tl = stk_fetch(card, stk_tr(card, det))
    assert det[1] == 0x05 and stk_get(tl, 0x19) == bytes([0x03, 0x04, 0x09, 0x0A]), tl  # location, user, channel
    det, tl = stk_fetch(card, stk_tr(card, det))
    assert det[1] == 0x03 and stk_get(tl, 0x04) == b'\x01\x1e', tl                      # 30 seconds
    assert stk_tr(card, det) == 0x9000
    st = ev_state(card)
    assert st['firsts'] == 1 and st['flags'] & 0x59 == 0x59 and st['timer'] == 1, st
    assert card.transmit(bytes.fromhex('80AA00000AA9088100820101830107'))[1] == 0x9000   # TERMINAL CAPABILITY
    st = ev_state(card)
    assert st['caps'] == 1 and st['flags2'] & 0x80, st     # TerminalCapabilityHandler, volatile array
    print('ok: toolkit events: SET UP EVENT LIST + POLL INTERVAL at the start of the CAT session; '
          'first command after ATR, terminal capability, one timer, no setEvent(TIMER)')

    # event download: location status -> the applet's DISPLAY TEXT; meanwhile the toolkit is busy
    loc = bytes.fromhex('D60A' '990103' '82028281' '9B0100')
    det, tl = stk_fetch(card, envelope(card, loc)[1])
    assert det[1] == 0x21 and stk_get(tl, 0x0D) == b'\x04Location', tl
    assert envelope(card, loc)[1] == 0x9300                                    # busy: repeated later
    # the applet registered EVENT_PROACTIVE_HANDLER_AVAILABLE: triggered once its session is over
    det, tl = stk_fetch(card, stk_tr(card, det))
    assert det[1] == 0x21 and stk_get(tl, 0x0D) == b'\x04Avail', tl
    assert stk_tr(card, det) == 0x9000                                         # deregistered: once
    st = ev_state(card)
    assert st['locations'] == 1 and st['loc'] == 0x00 and st['result'] == 0x00 and st['avail'] == 1, st
    # user activity: the applet deregisters -> a new SET UP EVENT LIST
    sw = envelope(card, bytes.fromhex('D607' '990104' '82028281'))[1]
    # STATUS while that system command waits: the polling applet is not triggered (its command
    # would replace the card's)
    assert card.transmit(bytes.fromhex('80F2000C00'))[1] == sw and ev_state(card)['statuses'] == 0
    det, tl = stk_fetch(card, sw)
    assert det[1] == 0x05 and stk_get(tl, 0x19) == bytes([0x03, 0x09, 0x0A]), tl
    assert stk_tr(card, det) == 0x9000 and ev_state(card)['activities'] == 1
    print('ok: toolkit events: event download (location status, user activity), busy 9300, event list update')

    # STATUS polling: the 2nd starts the applet's timer (TIMER MANAGEMENT); not someone else's
    assert card.transmit(bytes.fromhex('80F2000C00'))[1] == 0x9000
    det, tl = stk_fetch(card, card.transmit(bytes.fromhex('80F2000C00'))[1])
    assert det[1] == 0x27 and stk_get(tl, 0x24) == b'\x01' and stk_get(tl, 0x25) == b'\x00\x00\x10', tl
    assert stk_tr(card, det, 0x00, bytes.fromhex('A40101')) == 0x9000
    st = ev_state(card)
    assert st['statuses'] == 2 and st['flags'] & 0x04, st
    # ENVELOPE (TIMER EXPIRATION) for its timer
    det, tl = stk_fetch(card, envelope(card, bytes.fromhex('D70C' '82028281' 'A40101' 'A503000010'))[1])
    assert det[1] == 0x21 and stk_get(tl, 0x0D) == b'\x04Timer', tl
    assert stk_tr(card, det) == 0x9000 and ev_state(card)['timers'] == 1
    assert envelope(card, bytes.fromhex('D70C' '82028281' 'A40102' 'A503000010')) == (b'', 0x9000)  # nobody's
    print('ok: toolkit events: STATUS -> EVENT_STATUS_COMMAND, TIMER MANAGEMENT, TIMER EXPIRATION to the owner')

    # 3rd STATUS: OPEN CHANNEL; the channel is the applet's (SEND DATA to another one refused)
    det, tl = stk_fetch(card, card.transmit(bytes.fromhex('80F2000C00'))[1])
    assert det[1] == 0x40, det.hex()
    assert stk_tr(card, det, 0x00, bytes.fromhex('B8028100' 'B50103' 'B902057B')) == 0x9000
    st = ev_state(card)
    assert st['chan'] == 1 and st['flags'] & 0x20, st
    assert envelope(card, bytes.fromhex('D60B' '99010A' '82028281' 'B8028100')) == (b'', 0x9000)
    assert envelope(card, bytes.fromhex('D60B' '99010A' '82028281' 'B8028200')) == (b'', 0x9000)  # channel 2
    assert ev_state(card)['chan_events'] == 1
    print('ok: toolkit events: OPEN CHANNEL assigns the channel; channel status only to its owner')

    # call control: the applet's response (BER-TLV), allowed with modification / not allowed
    d, sw = envelope(card, bytes.fromhex('D40A' '82028281' '860481214365'))
    assert sw == 0x9000 and d == bytes.fromhex('0205' '8603812143'), (hex(sw), d.hex())
    d, sw = envelope(card, bytes.fromhex('D409' '82028281' '8603811122'))
    assert sw == 0x9000 and d == bytes.fromhex('0100'), (hex(sw), d.hex())
    d, sw = envelope(card, bytes.fromhex('D409' '82028281' '8603819922'))
    assert sw == 0x9000 and d == bytes.fromhex('0000'), (hex(sw), d.hex())      # tag 00, post(false) ignored
    # an unrecognized envelope: response data, then the applet's DISPLAY TEXT; no EnvelopeResponseHandler after send()
    d, sw = envelope(card, bytes.fromhex('DB04' '82028281'))
    assert sw >> 8 == 0x91 and d == bytes.fromhex('0D01DB'), (hex(sw), d.hex())
    det, tl = stk_fetch(card, sw)
    assert stk_get(tl, 0x0D) == b'\x04Unrec', tl
    assert stk_tr(card, det) == 0x9000
    st = ev_state(card)
    assert st['calls'] == 3 and st['unrec'] == 1 and st['flags'] & 0x82 == 0x82, st     # + HandlerBuilder
    print('ok: toolkit events: call control (EnvelopeResponseHandler.postAsBERTLV), unrecognized envelope (post)')
    # CELL BROADCAST DOWNLOAD: one page; a two-page message joined (TS 31.130 6.2); USSD DATA DOWNLOAD
    page = lambda num, tot, fill: bytes.fromhex('1234' '1001' '0f') + bytes([num << 4 | tot]) + bytes([fill]) * 82
    cb = lambda pg: envelope(card, bytes([0xD2, 4 + 2 + 88]) + bytes.fromhex('82028381') + b'\x8c\x58' + pg)
    assert cb(page(1, 1, 0x41))[1] == 0x9000
    st = ev_state(card)
    assert st['cbs'] == 1 and st['cb_len'] == 88, st
    assert cb(page(2, 2, 0x42))[1] == 0x9000 and ev_state(card)['cbs'] == 1     # waiting for page 1
    # page 1 while the toolkit is busy (an applet's DISPLAY TEXT pending): '9300', and the page
    # repeated after it still completes the message
    d, sw = envelope(card, bytes.fromhex('DB04' '82028281'))
    assert sw >> 8 == 0x91, hex(sw)
    assert cb(page(1, 2, 0x43))[1] == 0x9300
    det, tl = stk_fetch(card, sw)
    assert stk_tr(card, det) == 0x9000
    assert cb(page(1, 2, 0x43))[1] == 0x9000
    st = ev_state(card)
    assert st['cbs'] == 2 and st['cb_len'] == 6 + 2 * 82, st
    assert envelope(card, bytes.fromhex('D90B' '82028381' '8A050F' 'AA55AA55'))[1] == 0x9000
    assert ev_state(card)['ussds'] == 1
    print('ok: toolkit events: cell broadcast (one page, two pages joined, a page refused while busy), '
          'USSD data download')

    # EVENT_EXTERNAL_FILE_UPDATE: the terminal updates EF.LOCI (registered), EF.PSLOCI (not)
    select_usim(card)
    card.transmit(bytes.fromhex('00A40004026F7E'))
    assert card.transmit(bytes.fromhex('00D6000307') + bytes(7)) == (b'', 0x9000)
    card.transmit(bytes.fromhex('00A40004026F73'))
    card.transmit(bytes.fromhex('00D6000001') + b'\x00')
    st = ev_state(card)
    assert st['ext'] == 1 and (st['pos'], st['len']) == (3, 7) and st['flags2'] & 0x07 == 0x07, st
    # EVENT_REMOTE_FILE_UPDATE: an RFM script updates EF.SPN (registered) and EF.LOCI
    aes = Ota(True)
    aes.cntr = 0x400
    spn = b'\x01' + b'Remote update'.ljust(15) + b'\xff'
    script = bytes.fromhex('00A40004026F46') + bytes.fromhex('00D6000011') + spn + \
        bytes.fromhex('00A40004026F7E') + bytes.fromhex('00D6000001') + b'\x00'
    d, sw = card.transmit(Ota.envelope(aes.command(bytes.fromhex('B00140'), script)))
    assert aes.decode_por(d)[1] == 0
    st = ev_state(card)
    assert st['rem'] == 1 and st['ext'] == 1 and st['flags2'] & 0x18 == 0x18, st
    print('ok: toolkit events: EXTERNAL_FILE_UPDATE (registerFileEvent: path, AID, File Update Information), '
          'REMOTE_FILE_UPDATE after an RFM script')
    # EVENT_APPLICATION_DESELECT: the USIM's session on a logical channel ends with the channel
    usim = select_usim(card)
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    ch = d[0]
    assert card.transmit(bytes([ch, 0xA4, 0x04, 0x04, len(usim)]) + usim)[1] == 0x9000
    assert card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))[1] == 0x9000
    st = ev_state(card)
    assert st['deselects'] == 1 and st['flags2'] & 0x60 == 0x60, st
    print('ok: toolkit events: PROACTIVE_HANDLER_AVAILABLE after the session, APPLICATION_DESELECT (AID, no '
          'ProactiveHandler)')

    # 4th STATUS: requestPollInterval(POLL_NO_DURATION) -> POLLING OFF
    det, tl = stk_fetch(card, card.transmit(bytes.fromhex('80F2000C00'))[1])
    assert det[1] == 0x04, det.hex()
    assert stk_tr(card, det) == 0x9000
    assert card.transmit(bytes.fromhex('80F2000C00'))[1] == 0x9000 and ev_state(card)['statuses'] == 4
    # a new card session: the channel is gone; the event list (no user activity) comes again, no polling
    card.reset()
    d, sw = card.transmit(bytes([0x80, 0x10, 0x00, 0x00, len(TP_FULL)]) + TP_FULL)
    det, tl = stk_fetch(card, sw)
    det, tl = stk_fetch(card, stk_tr(card, det))
    assert det[1] == 0x05 and stk_get(tl, 0x19) == bytes([0x03, 0x09, 0x0A]), tl
    assert stk_tr(card, det) == 0x9000
    assert envelope(card, bytes.fromhex('D60B' '99010A' '82028281' 'B8028100')) == (b'', 0x9000)
    st = ev_state(card)
    assert st['chan_events'] == 1 and st['firsts'] == 2, st
    print('ok: toolkit events: POLLING OFF; registrations kept across card sessions, channels not')
    # PROACTIVE_HANDLER_AVAILABLE registered from Applet.process(): triggered once process() returned
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    ch = d[0]
    assert applet_apdu(card, bytes([ch, 0xA4, 0x04, 0x00, len(EV_AID)]) + EV_AID, ch)[1] == 0x9000
    avail = st['avail']
    sw = applet_apdu(card, bytes([0x80 | ch, 0x02, 0x00, 0x00]), ch)[1]
    card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    det, tl = stk_fetch(card, sw)
    assert det[1] == 0x21 and stk_get(tl, 0x0D) == b'\x04Avail', tl
    assert stk_tr(card, det) == 0x9000 and ev_state(card)['avail'] == avail + 1
    print('ok: toolkit events: a registration from Applet.process() runs after the call (not inside it)')

    card.open_isdr()
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    # the profile is not presented any more: its events leave the terminal's list
    det, tl = stk_fetch(card, card.transmit(bytes.fromhex('80F2000C00'))[1])
    assert det[1] == 0x05 and stk_get(tl, 0x19) == b'', tl
    assert stk_tr(card, det) == 0x9000
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
    handle_notifications(card, dp)


FV_PKG = bytes.fromhex('F000000004')
FV_AID = bytes.fromhex('F00000000401')


def fileview_tests(card, dp, upp, testdata):
    """uicc.access (ETSI TS 102 241 7): FileView on the UICC and on the USIM ADF, with the access
    domains of the UICC Access Application specific parameters (TS 102 226 8.2.1.3.2.2.2)"""
    lf = jc_applet('FileTest.ijc')
    usim_rid = bytes.fromhex('A0000000871002')
    # UICC file system: full access; USIM: ADD = PIN1 + ALWAYS (no ADM)
    access = bytes.fromhex('00' '0100' '00') + bytes([len(usim_rid)]) + usim_rid + bytes.fromhex('0402010004' '00')
    bad = bytes.fromhex('00' '0105' '00')                                     # ADP '05': not supported
    (rt, rv), _ = download(card, dp, with_applet(upp, lf, FV_PKG, FV_AID, FV_AID, access=bad))
    assert rt == 0xA1, rv.hex()
    handle_notifications(card, dp)
    (rt, rv), _ = download(card, dp, with_applet(upp, lf, FV_PKG, FV_AID, FV_AID, access=access))
    assert rt == 0xA0, 'install with the FileView applet failed: %s' % rv.hex()
    iccid = dp.iccid
    card.open_isdr()
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)
    card.reset()
    usim_aid = select_usim(card)
    card.transmit(bytes.fromhex('00A40004026F07'))
    imsi, _ = card.transmit(bytes.fromhex('00B0000009'))
    card.transmit(bytes.fromhex('00A40004023F00'))
    d, sw = card.transmit(bytes.fromhex('00A40004022F00'))
    dir1, _ = card.transmit(bytes.fromhex('00B2010400'))
    dir_recs = []
    isim_aid = None
    for r in range(1, 9):
        d, sw = card.transmit(bytes([0x00, 0xB2, r, 0x04, 0x00]))
        if sw != 0x9000:
            break
        if d and d[0] == 0x61:
            dir_recs.append(r)
            aid = find(d[2:2 + d[1]], 0x4F)[0]
            if aid and aid[:7] == bytes.fromhex('A0000000871004'):
                isim_aid = aid

    d, sw = card.transmit(bytes.fromhex('0070000001'))
    ch = d[0]
    d, sw = applet_apdu(card, bytes([ch, 0xA4, 0x04, 0x00, len(FV_AID)]) + FV_AID, ch)
    assert sw == 0x9000, hex(sw)

    def cmd(ins, data=b'\x00', p1=0):   # the applet's INS 4x (1x are card-level commands)
        return applet_apdu(card, bytes([0x80 | ch, ins + 0x30, p1, 0x00, len(data)]) + data, ch)

    withaid = bytes([len(usim_aid)]) + usim_aid
    assert cmd(0x10) == (iccid, 0x9000)
    assert cmd(0x18) == (iccid, 0x9000)                                         # select by SFI
    assert cmd(0x11, withaid) == (imsi, 0x9000)
    assert cmd(0x12, withaid)[1] == 0x6F03                                      # IMSI update: needs ADM
    assert cmd(0x13, withaid)[1] == 0x6F04                                      # outside the ADF
    if isim_aid:   # no access parameters for the ISIM: no access, not even SELECT (ADP 'FF')
        assert cmd(0x11, bytes([len(isim_aid)]) + isim_aid)[1] == 0x6F03
    d, sw = cmd(0x14, p1=16)
    assert sw == 0x9000 and d == dir1[:16], (d.hex(), dir1.hex())
    d, sw = cmd(0x17)
    assert sw == 0x9000 and list(d) == dir_recs, (d.hex(), dir_recs)
    d, sw = cmd(0x16, withaid)
    assert sw == 0x9000 and d[0] == 0x62 and find(parse(d)[1], 0x84)[0] == usim_aid, d.hex()
    loci = bytes.fromhex('11223344' '42f618' '0001' 'ff' '00')
    assert cmd(0x15, withaid + loci) == (b'', 0x9000)                           # PIN1 in the domain
    card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    select_usim(card)
    card.transmit(bytes.fromhex('00A40004026F7E'))
    assert card.transmit(bytes.fromhex('00B000000B')) == (loci, 0x9000)
    card.open_isdr()
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
    handle_notifications(card, dp)
    print('ok: uicc.access FileView: UICC and ADF views, SFI, records, search, status; access domains '
          '(ADF view limited to the ADF, no ADM: SECURITY_STATUS_NOT_SATISFIED); bad ADP refused')


US_PKG = bytes.fromhex('F000000005')
US_AID = bytes.fromhex('F00000000501')


def usat_tests(card, dp, upp, testdata):
    """SMS-PP triggering of toolkit applets (3GPP TS 31.130 uicc.usim.toolkit): secured SMS to the
    applet's TAR (SCP80, the applet's MSL, PoR with its response), unformatted SMS"""
    lf = jc_applet('UsatTest.ijc')
    # priority 1, no timers or menu entries; no channels; MSL 12 (CC, counter higher); TAR C00001
    params = bytes.fromhex('01001000' '00' '020112' '03C00001' '00')
    (rt, rv), _ = download(card, dp, with_applet(upp, lf, US_PKG, US_AID, US_AID, toolkit=params))
    assert rt == 0xA0, 'install with the USAT applet failed: %s' % rv.hex()
    iccid = dp.iccid
    card.open_isdr()
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)
    stk_start(card)

    def state():
        d, sw = card.transmit(bytes.fromhex('0070000001'))
        ch = d[0]
        assert applet_apdu(card, bytes([ch, 0xA4, 0x04, 0x00, len(US_AID)]) + US_AID, ch)[1] == 0x9000
        d, sw = applet_apdu(card, bytes([0x80 | ch, 0x40, 0x00, 0x00, 0x08]), ch)
        card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
        assert sw == 0x9000 and len(d) == 8, hex(sw)
        return {'formatted': int.from_bytes(d[0:2], 'big'), 'unformatted': int.from_bytes(d[2:4], 'big'),
                'sd_len': d[4], 'sm_len': d[5], 'udl_off': d[6], 'udl': d[7]}

    aes = Ota(True)
    aes.cntr = 0x300
    tar = bytes.fromhex('C00001')
    env = Ota.envelope(aes.command(tar, b'PING'))
    d, sw = card.transmit(env)
    assert sw >> 8 == 0x91, hex(sw)
    rtar, st, data = aes.decode_por(d)
    assert rtar == tar and st == 0 and data == b'PONG', (rtar.hex(), st, data)      # the applet's response
    det, tl = stk_fetch(card, sw)
    assert det[1] == 0x21 and stk_get(tl, 0x0D) == b'\x04PING', tl                  # the deciphered data
    assert card.transmit(Ota.envelope(aes.command(tar, b'PING')))[1] == 0x9300      # busy: retried later
    assert stk_tr(card, det) == 0x9000
    st = state()
    udl = env[5 + 2 + 4 + 2 + 14]     # C2 header, D1 TL, 82 dev ids, 8B TL, the TPDU's first 14 bytes
    assert st['formatted'] == 1 and st['sd_len'] == 4 and st['udl_off'] == 14 and st['udl'] == udl, st
    # below the applet's minimum security level: PoR 0A, not triggered
    d, sw = card.transmit(Ota.envelope(aes.command(tar, b'PING', spi1=0x00, spi2=0x01)))
    assert aes.decode_por(d, spi2=0x01)[1] == 0x0A and state()['formatted'] == 1
    # unformatted SMS-PP (no UDH): the short message, the applet's response data
    ud = b'hello toolkit'
    tpdu = bytes([0x04, 0x04, 0x81, 0x21, 0x43, 0x7F, 0xF6]) + bytes(7) + bytes([len(ud)]) + ud
    e = tlv(0xD1, bytes.fromhex('82028381') + tlv(0x8B, tpdu))
    d, sw = card.transmit(bytes([0x80, 0xC2, 0x00, 0x00, len(e)]) + e)
    assert sw >> 8 == 0x91 and d == b'ACK', (hex(sw), d.hex())
    det, tl = stk_fetch(card, sw)
    assert stk_get(tl, 0x0D) == b'\x04' + ud, tl
    assert stk_tr(card, det) == 0x9000
    st = state()
    assert st['unformatted'] == 1 and st['sm_len'] == len(ud), st
    card.open_isdr()
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
    handle_notifications(card, dp)
    print('ok: USAT (TS 31.130): secured SMS-PP to the applet TAR (MSL, PoR with its response, '
          'USATEnvelopeHandler), unformatted SMS-PP')


SC_PKG = bytes.fromhex('F000000006')
SC_AID = bytes.fromhex('F00000000601')
SC_SUCI = bytes.fromhex('A10D0100F110F0FF00002143658709')


def suci_api_tests(card, dp, upp, testdata):
    """the SUCI interface (3GPP TS 31.130 uicc.usim.suci): GET IDENTITY answered by the applet
    registered as the USIM's SUCICalculator, else by the USIM itself"""
    lf = jc_applet('SuciTest.ijc')
    (rt, rv), _ = download(card, dp, with_applet(upp, lf, SC_PKG, SC_AID, SC_AID))
    assert rt == 0xA0, 'install with the SUCI applet failed: %s' % rv.hex()
    iccid = dp.iccid
    card.open_isdr()
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)
    card.reset()

    def get_identity():
        select_usim(card)
        return card.transmit(bytes.fromhex('8078000100'))

    def applet(ins, le=0):
        d, sw = card.transmit(bytes.fromhex('0070000001'))
        ch = d[0]
        assert applet_apdu(card, bytes([ch, 0xA4, 0x04, 0x00, len(SC_AID)]) + SC_AID, ch)[1] == 0x9000
        r = applet_apdu(card, bytes([0x80 | ch, ins, 0x00, 0x00, le]), ch)
        card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
        return r

    assert get_identity() == (SC_SUCI, 0x9000)                        # the applet's SUCI
    d, sw = applet(0x42, 3)
    assert sw == 0x9000 and d == b'\x00\x01\x01', d.hex()             # one call; ALREADY_REGISTERED
    assert applet(0x40)[1] == 0x9000                                   # deregistered: the USIM's own
    d, sw = get_identity()
    assert sw == 0x9000 and d[0] == 0xA1 and d != SC_SUCI and d[2 + 6:2 + 8] == b'\x00\x00', d.hex()
    assert applet(0x43)[1] == 0x9000 and applet(0x42, 3)[0][2] & 0x02  # deregistering again: NOT_REGISTERED
    assert applet(0x41)[1] == 0x9000
    assert get_identity() == (SC_SUCI, 0x9000)
    # an applet's channel stays open (after its process()): the calculator still answers
    d, sw = card.transmit(bytes.fromhex('0070000001'))
    ch = d[0]
    assert applet_apdu(card, bytes([ch, 0xA4, 0x04, 0x00, len(SC_AID)]) + SC_AID, ch)[1] == 0x9000
    assert applet_apdu(card, bytes([0x80 | ch, 0x42, 0x00, 0x00, 3]), ch)[1] == 0x9000
    assert get_identity() == (SC_SUCI, 0x9000)
    card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    card.open_isdr()
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
    handle_notifications(card, dp)
    print('ok: SUCI interface (uicc.usim.suci): GET IDENTITY from the registered SUCICalculator, '
          'USIM calculation after deregistration, ALREADY_REGISTERED / NOT_REGISTERED, with an applet '
          'channel open')


def toolkit_tests(card, dp, upp, testdata, restart):
    """a UICC toolkit applet (ETSI TS 102 241) in the profile: registry from the install
    parameters, menu entries in a submenu of the card's menu, proactive sessions"""
    lf = jc_applet('HelloToolkit.ijc')
    # priority 1, no timers, entry text <= 16, 2 entries: (position last, id by the runtime),
    # (position 1, id 0x11); no channels, MSL, TAR or services
    params = bytes.fromhex('01001002' '0000' '0111' '00' '00' '00' '00')
    (rt, rv), _ = download(card, dp, with_applet(upp, lf, TK_PKG, TK_AID, TK_AID, toolkit=params))
    assert rt == 0xA0, 'install with toolkit applet failed: %s' % rv.hex()
    iccid = dp.iccid
    card.open_isdr()
    assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    handle_notifications(card, dp)

    menu = stk_start(card)
    assert (3, 'TS.48 test') in menu, menu
    st = tk_state(card)
    assert st['downloads'] == 1 and st['flags'] & 0x07 == 0x07, st   # PROFILE_DOWNLOAD, no handler, TP
    print('ok: toolkit applet installed: SET UP MENU with its submenu %s; EVENT_PROFILE_DOWNLOAD' % menu)

    # the submenu: Echo (0x11, position 1) before Hello STK (id 128 from the runtime), help, next actions
    det, tl = stk_fetch(card, stk_menu_select(card, 3))
    assert det[1] == 0x24 and det[2] == 0x80, det.hex()              # SELECT ITEM, help available
    assert stk_items(tl) == [(0x11, 'Echo'), (0x80, 'Hello STK')], stk_items(tl)
    assert stk_get(tl, 0x18) == bytes([0x23, 0x21]), tl
    # Hello: DISPLAY TEXT, SELECT ITEM (several send()), DISPLAY TEXT of the choice
    sw = stk_tr(card, det, 0x00, bytes([0x90, 0x01, 0x80]))
    det, tl = stk_fetch(card, sw)
    assert det[1:] == b'\x21\x80' and stk_get(tl, 0x02) == b'\x81\x02', tl   # to the display
    assert stk_get(tl, 0x0D) == b'\x04Hello STK', tl
    det, tl = stk_fetch(card, stk_tr(card, det))
    assert det[1] == 0x24 and stk_get(tl, 0x05) == b'Colour', tl
    assert stk_items(tl) == [(1, 'Red'), (2, 'Green'), (3, 'Blue')]
    det, tl = stk_fetch(card, stk_tr(card, det, 0x00, bytes([0x90, 0x01, 0x02])))
    assert stk_get(tl, 0x0D) == b'\x04You chose Green', tl
    # Green disabled the Echo entry: the submenu changes, the card's menu (SET UP MENU) does not
    assert stk_tr(card, det) == 0x9000
    det, tl = stk_fetch(card, stk_menu_select(card, 3))
    assert stk_items(tl) == [(0x80, 'Hello STK')], stk_items(tl)
    st = tk_state(card)
    assert st['selections'] == 1 and st['item'] == 2 and st['flags'] & 0x10, st
    print('ok: Hello: DISPLAY TEXT, SELECT ITEM, DISPLAY TEXT across 3 send(); disableMenuEntry -> submenu')

    # Red enables Echo again; Blue: an applet must not send SET UP MENU
    for choice, want, flag in ((1, b'Red', 0), (3, b'Denied', 0x08)):
        if choice == 3:
            det, tl = stk_fetch(card, stk_menu_select(card, 3))
        det, tl = stk_fetch(card, stk_tr(card, det, 0x00, bytes([0x90, 0x01, 0x80])))
        det, tl = stk_fetch(card, stk_tr(card, det))
        det, tl = stk_fetch(card, stk_tr(card, det, 0x00, bytes([0x90, 0x01, choice])))
        assert stk_get(tl, 0x0D) == b'\x04You chose ' + want, tl
        assert stk_tr(card, det) == 0x9000                             # submenu only: no SET UP MENU
        assert not flag or tk_state(card)['flags'] & flag
    print('ok: enableMenuEntry; SET UP MENU from an applet -> COMMAND_NOT_ALLOWED')

    # Echo: GET INPUT, then the text displayed with the terminal's coding scheme
    det, tl = stk_fetch(card, stk_menu_select(card, 3))
    assert stk_items(tl) == [(0x11, 'Echo'), (0x80, 'Hello STK')]
    det, tl = stk_fetch(card, stk_tr(card, det, 0x00, bytes([0x90, 0x01, 0x11])))
    assert det[1:] == b'\x23\x01' and stk_get(tl, 0x11) == bytes([1, 20]), tl
    assert stk_get(tl, 0x0D) == b'\x04Say something'
    text = b'\x08' + 'éa!'.encode('utf-16-be')                     # UCS-2 from the terminal
    det, tl = stk_fetch(card, stk_tr(card, det, 0x00, bytes([0x8D, len(text)]) + text))
    assert stk_get(tl, 0x0D) == text, tl
    assert stk_tr(card, det) == 0x9000
    assert tk_state(card)['echo'] == 6
    print('ok: Echo: GET INPUT -> ProactiveResponseHandler text (UCS-2) -> DISPLAY TEXT')

    # help request for an entry with help; the user ends a session; a reset in the middle
    det, tl = stk_fetch(card, stk_menu_select(card, 3))
    det, tl = stk_fetch(card, stk_tr(card, det, 0x13, bytes([0x90, 0x01, 0x80])))
    assert stk_get(tl, 0x0D) == b'\x04Help: hello', tl
    assert stk_tr(card, det) == 0x9000
    det, tl = stk_fetch(card, stk_menu_select(card, 3))
    det, tl = stk_fetch(card, stk_tr(card, det, 0x00, bytes([0x90, 0x01, 0x80])))
    assert stk_tr(card, det, 0x10) == 0x9000                          # ended by the user
    assert tk_state(card)['result'] == 0x10
    det, tl = stk_fetch(card, stk_menu_select(card, 3))
    det, tl = stk_fetch(card, stk_tr(card, det, 0x00, bytes([0x90, 0x01, 0x80])))
    menu = stk_start(card)                                            # reset: the session is gone
    assert (3, 'TS.48 test') in menu
    assert stk_tr(card, det) == 0x9000                                # a late response is ignored
    st = tk_state(card)
    assert st['downloads'] == 2 and st['selections'] == 6, st     # help requests are not selections
    print('ok: help request (EVENT_MENU_SELECTION_HELP_REQUEST), user abort, reset during a session')

    # persistent: registry, menu entries and the applet's state survive a restart
    card.cmd('FLUSH')
    card.close()
    card = restart()
    menu = stk_start(card)
    assert (3, 'TS.48 test') in menu, menu
    det, tl = stk_fetch(card, stk_menu_select(card, 3))
    assert stk_items(tl) == [(0x11, 'Echo'), (0x80, 'Hello STK')]
    det, tl = stk_fetch(card, stk_tr(card, det, 0x00, bytes([0x90, 0x01, 0x80])))
    assert stk_get(tl, 0x0D) == b'\x04Hello STK'
    assert stk_tr(card, det, 0x10) == 0x9000
    st = tk_state(card)
    assert st['downloads'] == 3 and st['selections'] == 7, st
    print('ok: toolkit registry and applet state persisted across restart')

    # disabled profile: no toolkit item; deleted profile: registry gone
    card.open_isdr()
    assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00'))) == b'\x00'
    menu = stk_start(card)
    assert all(i != 3 for i, _ in menu), menu
    card.open_isdr()
    assert es10_result(card, tlv(0xBF33, tlv(0x5A, iccid))) == b'\x00'
    handle_notifications(card, dp)
    menu = stk_start(card)
    assert all(i != 3 for i, _ in menu), menu
    print('ok: toolkit submenu only for the enabled profile; deleted with the profile')
    card.open_isdr()
    return card


def es10_result(card, req):
    r = card.es10(req)
    return find(parse(r)[1], 0x80)[0]


def trace_tests(card):
    """the APDU trace on the console ("trace usb on"): the T: lines of the console's own
    card reset and APDUs (source 3), in order, and what Wireshark makes of them"""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'tools'))
    import trace_pcap
    out = card.console('trace usb on')
    assert any(l.startswith('trace: usb on') for l in out), out
    card.traced = []
    atr = card.reset()
    select = '00A4040410A0000005591010FFFFFFFF8900000100'
    r_select = card.cmd(select)
    get_eid = '80E2910006BF3E035C015A00'
    r_eid = card.cmd(get_eid)
    while r_eid.startswith('61'):
        get_response = '00C00000' + r_eid[2:4]
        r_eid = card.cmd(get_response)
    # again without Le, as a phone sends it over T=0: the pcapng adds the Le Wireshark wants
    r_eid = card.cmd(get_eid[:-2])
    while r_eid.startswith('61'):
        r_eid = card.cmd('00C00000' + r_eid[2:4])
    time.sleep(1)  # the trace task writes after the answers
    card.console('trace')
    out = card.console('trace usb off')
    assert any(l.startswith('trace: usb off') for l in out), out
    recs = [trace_pcap.parse(l) for l in card.traced]
    assert all(recs), card.traced
    assert [r[0] for r in recs] == list(range(recs[0][0], recs[0][0] + len(recs))), 'sequence gap: %s' % card.traced
    assert all(r[2] == 3 for r in recs), 'source'
    assert recs[0][3] == 1 and recs[0][5] == atr and recs[0][6] == 0, 'ATR record (from the card)'
    assert recs[1][3] == 0 and recs[1][5] == bytes.fromhex(select + r_select), 'SELECT record'
    assert recs[1][6] == len(bytes.fromhex(select)), 'SELECT record: the command to the card, the SW from it'
    assert recs[2][5].startswith(bytes.fromhex(get_eid)), 'GET EID record'
    decoded = ''
    if shutil.which('tshark'):
        pcap = os.path.join(tempfile.mkdtemp(prefix='trace_'), 'trace.pcapng')
        with open(pcap, 'wb') as f:
            conv = trace_pcap.Converter(f)
            for r in recs:
                conv.record(r)
        # -n: the addresses as numbers, whatever the user's name resolution preferences
        decoded = subprocess.run(['tshark', '-n', '-r', pcap], capture_output=True, text=True).stdout
        assert 'ATR' in decoded and 'SELECT' in decoded and 'STORE DATA' in decoded, decoded
        assert 'Malformed' not in decoded, decoded
        # two packets an exchange: terminal (10.0.3.1, the console) -> card (10.0.3.2) and back
        rows = [l.split('\t') for l in subprocess.run(
            ['tshark', '-n', '-r', pcap, '-T', 'fields', '-e', '_ws.col.Source', '-e', '_ws.col.Destination',
             '-e', 'frame.comment'], capture_output=True, text=True).stdout.splitlines()]
        assert rows[0] == ['10.0.3.2', '10.0.3.1', '#%d console' % recs[0][0]], rows   # the ATR, from the card
        assert rows[1][:2] == ['10.0.3.1', '10.0.3.2'] and rows[2][:2] == ['10.0.3.2', '10.0.3.1'], rows  # SELECT
        assert any(r[2].endswith(', Le 00 added (none was sent)') for r in rows), rows
    print('ok: APDU trace on the console (%d records: ATR, SELECT, STORE DATA%s)'
          % (len(recs), ', decoded by tshark' if decoded else ''))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('shell')
    ap.add_argument('testdata')
    ap.add_argument('--curve', default='NIST')
    ap.add_argument('--profile', default='TS48v5_SAIP2.3_NoBERTLV.der')
    ap.add_argument('--keep', action='store_true')
    ap.add_argument('--qemu', metavar='FLASH_IMAGE',
                    help='run against the firmware in QEMU (pristine merged flash image: ESP32-S3, or ESP32-C3 for the RISC-V build)')
    ap.add_argument('--board', metavar='COMMAND',
                    help='run against a freshly flashed board: COMMAND restarts it and connects its console to '
                         'standard input and output (tools/serial_pipe.py PORT --reset --reset-at-eof, maybe over ssh)')
    args = ap.parse_args()

    state = tempfile.mkdtemp(prefix='euicc_e2e_')
    global Card
    if args.qemu:
        flash = os.path.join(state, 'flash.bin')
        efuse = os.path.join(state, 'efuse.bin')
        shutil.copy(args.qemu, flash)
        efuse_src = os.path.join(os.path.dirname(os.path.abspath(args.qemu)), 'qemu_efuse.bin')
        if os.path.exists(efuse_src):
            shutil.copy(efuse_src, efuse)
        else:
            with open(efuse, 'wb') as f:
                f.write(bytes(1024))
        Card = lambda shell, st: QemuCard(flash, efuse)  # noqa: E731
        print('running against the %s firmware in QEMU' % qemu_chip(flash)[0])
    elif args.board:
        log = os.environ.get('EUICC_QEMU_LOG') or os.path.join(state, 'board.log')
        Card = lambda shell, st: BoardCard(args.board, log)  # noqa: E731
        print('running against the firmware on the board (%s); console log %s' % (args.board, log))
    upp_a = open(os.path.join(args.testdata, args.profile), 'rb').read()
    upp_b = make_milenage_variant(upp_a, bytes.fromhex('465b5ce8b199b49faa5f0a2ee238a6bc'),
                                  bytes.fromhex('cd63cb71954a9f4e48a5994e37a02baf'))
    dp = SmDp(args.testdata, args.curve)
    ok = False
    try:
        card = Card(args.shell, state)
        atr = card.reset()
        print('ATR', atr.hex())
        assert atr[0] == 0x3B

        # negative: bad server signature / stale challenge
        download(card, dp, upp_a, tamper='server_sig', expect_auth_error=2)
        download(card, dp, upp_a, tamper='challenge', expect_auth_error=6)
        print('ok: AuthenticateServer rejects bad signature and stale challenge')
        assert download(card, dp, upp_a, tamper='prep_sig') is None
        print('ok: PrepareDownload with a bad signature ends the RSP session (retry -> noSession)')

        # negative: corrupted BPP segment -> PIR with scp03tSecurityError(8)
        (rt, rv), _ = download(card, dp, upp_a, tamper='mac')
        assert rt == 0xA1 and find(rv, 0x81)[0] == b'\x08', rv.hex()
        # negative: bad ISC signature -> invalidSignature(2)
        (rt, rv), _ = download(card, dp, upp_a, tamper='sig')
        assert rt == 0xA1 and find(rv, 0x81)[0] == b'\x02', rv.hex()
        assert list_profiles(card) == []
        print('ok: corrupted BPP rejected with signed error results')
        assert handle_notifications(card, dp) == ['install', 'install']
        # negative: the profile without its End PE, or with a PE after it -> peProcessingError(12)
        pes, o = [], 0
        while o < len(upp_a):
            t, v, raw, o = parse(upp_a, o)
            pes.append((t, raw))
        assert pes[-1][0] == 0xAA
        for bad in (b''.join(r for t, r in pes[:-1]), upp_a + pes[-2][1]):
            (rt, rv), _ = download(card, dp, bad)
            assert rt == 0xA1 and find(rv, 0x81)[0] == b'\x0c', rv.hex()
        assert list_profiles(card) == []
        assert handle_notifications(card, dp) == ['install', 'install']
        print('ok: a profile without its End PE, or with data after it, is refused')

        # download profile A (TS.48, test algorithm) and B (MILENAGE variant)
        iccids = []
        for upp in (upp_a, upp_b):
            card.apdus = 0
            (rt, rv), _ = download(card, dp, upp)
            assert rt == 0xA0, 'install failed: %s' % rv.hex()
            iccids.append(dp.iccid)
            print('ok: profile installed, ISD-P', find(rv, 0x4F)[0].hex(), 'in %d APDUs' % card.apdus)
        ia, ib = iccids
        profs = list_profiles(card)
        assert [p['0x5a'] for p in profs] == [ia, ib] and all(p['0x9f70'] == b'\x00' for p in profs)
        assert handle_notifications(card, dp) == ['install', 'install']

        # duplicate ICCID -> installFailedDueToIccidAlreadyExistsOnEuicc(9)
        (rt, rv), _ = download(card, dp, upp_a)
        assert rt == 0xA1 and find(rv, 0x81)[0] == b'\x09'
        handle_notifications(card, dp)
        print('ok: duplicate ICCID refused')

        assert es10_result(card, tlv(0xBF29, tlv(0x5A, ia) + tlv(0x90, 'my esp32 eSIM'.encode()))) == b'\x00'

        # enable A (no refresh, like lpac over PC/SC)
        assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, ia)) + tlv(0x81, b'\x00'))) == b'\x00'
        profs = list_profiles(card)
        assert profs[0]['0x9f70'] == b'\x01' and profs[0]['0x90'] == b'my esp32 eSIM'
        assert es10_result(card, tlv(0xBF31, tlv(0xA0, tlv(0x5A, ia)) + tlv(0x81, b'\x00'))) == b'\x02'
        assert handle_notifications(card, dp) == ['enable']
        card.reset()
        imsi, algo = usim_tests(card, upp_a, ia)
        print('ok: profile A enabled; USIM file access + AUTHENTICATE (%s), IMSI %s' % (algo, imsi.hex()))
        card.reset()
        impi = phone_tests(card)
        print('ok: phone-style access (SFI/path/next record/STATUS, ISIM on channel), IMPI', impi)
        pin_tests(card, upp_a)
        print('ok: PIN status template, PIN1 enable/verify/disable, ADM-protected update (EF.ARR)')
        card.reset()
        rfm_tests(card, ia)
        suci_tests(card, upp_a)
        print('ok: RFM over SMS-PP/SCP80 (AES + 3DES, compact + expanded, concatenated SMS, PoR CC/ciphering, '
              'PoR by SMS-SUBMIT, replay/CC/TAR/MSL checks)')
        ota_script_tests(card)

        # enable B with refreshFlag: A is disabled, REFRESH is requested via 91xx
        # (only after a TERMINAL PROFILE in this card session)
        assert terminal_profile(card) == 0x9000
        card.open_isdr()
        d, sw = card.transmit(bytes([0x80 | card.channel, 0xE2, 0x91, 0x00, 0x00]))
        assert sw == 0x6700, 'empty STORE DATA must be rejected (6700, as commercial eUICCs): %04X' % sw
        req = tlv(0xBF31, tlv(0xA0, tlv(0x5A, ib)) + tlv(0x81, b'\xFF'))
        d, sw = card.transmit(bytes([0x80 | card.channel, 0xE2, 0x91, 0x00, len(req)]) + req)
        assert sw >> 8 == 0x91 and find(parse(d)[1], 0x80)[0] == b'\x00', (hex(sw), d.hex())
        d, sw = card.transmit(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
        assert sw == 0x9000 and d[0] == 0xD0 and bytes.fromhex('8103010104') in d, d.hex()
        d, sw = card.transmit(bytes.fromhex('801400000C810301010482028281830100'))
        assert sw == 0x9000
        # until the terminal resets the card, profile A is still presented
        d, sw = card.transmit(bytes.fromhex('00A40004023F00'))
        d, sw = card.transmit(bytes.fromhex('00A40004022FE2'))
        d, sw = card.transmit(bytes.fromhex('00B000000A'))
        assert d == ia
        assert [p['0x9f70'] for p in list_profiles(card)] == [b'\x00', b'\x01']
        assert handle_notifications(card, dp) == ['disable', 'enable']
        card.reset()
        print('ok: REFRESH proactive command after enable with refreshFlag')
        imsi, algo = usim_tests(card, upp_b, ib)
        print('ok: profile B enabled; AUTHENTICATE (%s) incl. SQN resync' % algo)
        card.cmd('FLUSH')
        card.close()

        # persistence: restart the card process
        card = Card(args.shell, state)
        card.reset()
        d, sw = card.transmit(bytes.fromhex('00A40004026F7E'))
        assert sw == 0x6A82  # MF context
        card.open_isdr()
        assert [p['0x9f70'] for p in list_profiles(card)] == [b'\x00', b'\x01']
        card.reset()
        select_usim(card)
        card.transmit(bytes.fromhex('00A40004026F7E'))
        d, sw = card.transmit(bytes.fromhex('00B000000B'))
        assert d == bytes.fromhex('11223344556677889900AA'), 'EF.LOCI update not persisted'
        print('ok: state persisted across restart')
        # power loss right after an AUTHENTICATE, before the file system is written back:
        # the accepted SQN is kept (AKA state journal), its replay refused after the restart
        algo, k, opc = get_aka(upp_b)
        if algo == 1:
            card.reset()
            select_usim(card)
            rand, sqn, amf = os.urandom(16), (0x30 << 5 | 3).to_bytes(6, 'big'), b'\x80\x00'
            m = milenage(k, opc, rand, sqn, amf)
            autn = bytes(a ^ b for a, b in zip(sqn, m['ak'])) + amf + m['mac_a']
            d, sw = authenticate(card, rand, autn)
            assert sw == 0x9000 and d[0] == 0xDB, (hex(sw), d.hex())
            card.power_loss()  # no flush
            card = Card(args.shell, state)
            card.reset()
            select_usim(card)
            d, sw = authenticate(card, rand, autn)
            assert sw == 0x9000 and d[0] == 0xDC, (hex(sw), d.hex())
            print('ok: accepted SQN durable across a power loss (replay after restart: sync failure)')

        # delete while enabled must fail; disable; delete both
        card.open_isdr()
        assert es10_result(card, tlv(0xBF33, tlv(0x5A, ib))) == b'\x02'
        assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, ib)) + tlv(0x81, b'\x00'))) == b'\x00'
        assert es10_result(card, tlv(0xBF32, tlv(0xA0, tlv(0x5A, ib)) + tlv(0x81, b'\x00'))) == b'\x02'
        assert es10_result(card, tlv(0xBF33, tlv(0x5A, ib))) == b'\x00'
        assert es10_result(card, tlv(0xBF33, tlv(0x4F, bytes.fromhex('A0000005591010FFFFFFFF8900001000')))) == b'\x00'
        assert es10_result(card, tlv(0xBF33, tlv(0x5A, ia))) == b'\x01'
        assert list_profiles(card) == []
        assert handle_notifications(card, dp) == ['disable', 'delete', 'delete']
        print('ok: disable + delete with signed notifications')

        device_change_tests(card, dp, upp_a)
        jc = card.javacard()
        if jc:
            card = javacard_tests(card, dp, upp_a, args.testdata, lambda: Card(args.shell, state))
            card = toolkit_tests(card, dp, upp_a, args.testdata, lambda: Card(args.shell, state))
            toolkit_event_tests(card, dp, upp_a, args.testdata)
            fileview_tests(card, dp, upp_a, args.testdata)
            usat_tests(card, dp, upp_a, args.testdata)
            suci_api_tests(card, dp, upp_a, args.testdata)
        else:
            print('skip: Java Card applets, toolkit applets, FileView, USAT, SUCI API and RAM tests '
                  '(no Java Card runtime: the rjcvm/ submodule)')
        tuak_tests(card, dp, upp_a)
        auth_counter_tests(card, dp, upp_a)
        gba_tests(card, dp, upp_a)
        df_link_tests(card, dp, upp_a)
        if jc:
            card = ram_tests(card, dp, upp_a, args.testdata, lambda: Card(args.shell, state))
        bertlv_tests(card, dp, args.testdata)
        ppr_tests(card, dp, upp_a)
        crl_tests(card, dp, upp_a, args.testdata, args.curve)

        # other ES10 functions
        r = card.es10(tlv(0xBF22, b''))
        assert parse(r)[0] == 0xBF22
        # the build's default SM-DP+ (CONFIG_EUICC_DEFAULT_SMDP; none if it is empty)
        default_dp = find(parse(card.es10(tlv(0xBF3C, b'')))[1], 0x80)[0]
        assert es10_result(card, tlv(0xBF3F, tlv(0x80, b'smdp.example.com'))) == b'\x00'
        r = card.es10(tlv(0xBF3C, b''))
        assert find(parse(r)[1], 0x80)[0] == b'smdp.example.com'
        r = card.es10(tlv(0xBF43, b''))
        assert parse(r)[0] == 0xBF43
        r = card.es10(tlv(0xBF3E, tlv(0x5C, b'\x5A')))
        assert find(parse(r)[1], 0x5A)[0] == dp.eid
        assert es10_result(card, tlv(0xBF34, tlv(0x82, b'\x05\xE0'))) == b'\x00'
        r = card.es10(tlv(0xBF3C, b''))
        assert find(parse(r)[1], 0x80)[0] == default_dp, 'the memory reset restores the default SM-DP+'
        print('ok: EUICCInfo2, addresses, RAT, EID, memory reset')
        if isinstance(card, QemuCard):
            trace_tests(card)
        card.close()
        ok = True
    finally:
        if args.keep:
            print('state kept in', state)
        else:
            shutil.rmtree(state, ignore_errors=True)
    print(('E2E PASSED (%s)' if ok else 'E2E FAILED (%s)') % args.curve)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
