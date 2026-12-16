#!/usr/bin/env python3
"""Provision the freeEUICC-HW card's identity over its serial console.

The identity is one to four credential sets (CI, EUM and eUICC certificate plus
the eUICC private key, one curve per set).  The EID is the subject
serialNumber of the eUICC certificates, so a new EID means a new eUICC
certificate, signed by an EUM key you hold.  The SGP.26 test identity stays
built in (`default`).

  euicc_prov.py -p PORT id
  euicc_prov.py -p PORT issue [DIR] [--eid E | --eid-prefix P]
        key generated on the card, eUICC certificate signed with an EUM key: by
        default the SGP.26 test EUM (certs/sgp26-v3.0, EIN 89049032, under the
        SGP.26 test CI every SGP.26 test SM-DP+ trusts), or DIR's (pki-init);
        without --eid the EID is the EUM's EIN + the board's MAC address
  euicc_prov.py pki-init DIR                  # your own test CI + EUM + SM-DP+ certs
  euicc_prov.py -p PORT import --set ci.der,eum.der,euicc.der,sk.pem [--set ...]
  euicc_prov.py -p PORT default               # back to the SGP.26 identity
  euicc_prov.py -p PORT ble [protocol P | name N | password W]   # BLE settings

The identity can only be changed while the card holds no profiles and no
pending notifications (delete them, or run `factory-reset` on the console).
Requires `cryptography`; the serial commands need `pyserial`.
"""
import argparse
import datetime
import os
import re
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

ROLE = {name: ObjectIdentifier('2.23.146.1.2.1.%d' % n)
        for name, n in (('ci', 0), ('euicc', 1), ('eum', 2), ('dp_tls', 3), ('dp_auth', 4), ('dp_pb', 5))}
CURVES = {'nist': (ec.SECP256R1, 'NIST'), 'brp': (ec.BrainpoolP256R1, 'BRP')}
# EID prefix the test EUM may issue: 89 + "country code" 999 (reserved in ITU-T
# E.164, assigned to nobody) + 000, so test EIDs cannot collide with GSMA's
# SGP.26 range (89049032) or with real EIDs
DEFAULT_EIN = '89999000'
EUM_ORG = 'esp32-euicc Test EUM'
# the GSMA SGP.26 test CI and EUM (certificates and the published keys), flat: the
# default EUM of `issue` and of flash_euicc.py; the eUICC certificates issued with it
# are written to BOARDS_DIR, not into the repository
SGP26_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'certs', 'sgp26-v3.0')
BOARDS_DIR = os.path.join(os.path.expanduser('~'), '.esp32-euicc', 'boards')
SMDP_OID = '2.999.10'                    # registeredID of the test SM-DP+ (as in SGP.26)
CHUNK = 500                              # certificate bytes per console line


# ------------------------------------------------------------------ EID ----

def write_file(path, data, private=True):
    """Write a file whole: a new temporary file of its own (O_EXCL, owner-only for
    secrets from the first byte; no symlink followed, no old mode kept), then
    renamed over the path."""
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.' + os.path.basename(path) + '.')
    try:
        os.fchmod(fd, 0o600 if private else 0o644)
        with os.fdopen(fd, 'wb' if isinstance(data, bytes) else 'w') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def eid_complete(digits30):
    """30 digits -> 32-digit EID with ISO 7064 MOD 97-10 check digits"""
    assert len(digits30) == 30 and digits30.isdigit(), digits30
    return digits30 + '%02d' % (98 - int(digits30 + '00') % 97)


def eid_valid(eid):
    return len(eid) == 32 and eid.isdigit() and int(eid) % 97 == 1


def eid_from_mac(mac, prefix=DEFAULT_EIN):
    """a stable EID per board: prefix (up to 15 digits, zero-padded) + the 48-bit
    MAC in decimal (15 digits) + check digits"""
    assert len(prefix) <= 15 and prefix.isdigit(), 'the EID prefix must be at most 15 digits'
    return eid_complete(prefix.ljust(15, '0') + '%015d' % int.from_bytes(mac, 'big'))


# ----------------------------------------------------------------- PKI -----

def _name(cn, org='esp32-euicc test', serial=None):
    """O, [serialNumber,] CN: the layout of the SGP.26 certificates"""
    attrs = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)]
    if serial:
        attrs.append(x509.NameAttribute(NameOID.SERIAL_NUMBER, serial))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def _ski(cert):
    return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value


def _key_usage(sign=False, cert_sign=False):
    return x509.KeyUsage(digital_signature=sign, content_commitment=False, key_encipherment=False,
                         data_encipherment=False, key_agreement=False, key_cert_sign=cert_sign,
                         crl_sign=cert_sign, encipher_only=False, decipher_only=False)


def _build(subject, pub, issuer_cert, issuer_key, role, years=None, ca=False, pathlen=None, sign=False,
           cert_sign=False, rid=None, extra=()):
    now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    not_after = (datetime.datetime(9999, 12, 31, 23, 59, 59, tzinfo=datetime.timezone.utc) if years is None
                 else now + datetime.timedelta(days=365 * years))
    b = (x509.CertificateBuilder().subject_name(subject)
         .issuer_name(issuer_cert.subject if issuer_cert else subject)
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(now).not_valid_after(not_after)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
         .add_extension(_key_usage(sign, cert_sign), critical=True)
         .add_extension(x509.CertificatePolicies([x509.PolicyInformation(ROLE[role], None)]), critical=True))
    if issuer_cert is not None:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(_ski(issuer_cert)),
                            critical=False)
    if ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=pathlen), critical=True)
    if rid:
        b = b.add_extension(x509.SubjectAlternativeName([x509.RegisteredID(ObjectIdentifier(rid))]),
                            critical=False)
    for ext, critical in extra:
        b = b.add_extension(ext, critical=critical)
    return b.sign(issuer_key, hashes.SHA256())


def make_ci(curve):
    key = ec.generate_private_key(CURVES[curve][0]())
    cert = _build(_name('esp32-euicc Test CI'), key.public_key(), None, key, 'ci', years=30, ca=True,
                  cert_sign=True)
    return key, cert


def make_eum(ci_key, ci_cert, curve, ein=DEFAULT_EIN):
    """EUM certificate, permitted to issue EIDs starting with `ein` (8 digits),
    expressed as in SGP.26 (variant O): nameConstraints with O + serialNumber"""
    assert len(ein) == 8 and ein.isdigit(), 'the EIN must be 8 digits'
    key = ec.generate_private_key(CURVES[curve][0]())
    nc = x509.NameConstraints(permitted_subtrees=[x509.DirectoryName(x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, EUM_ORG),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, ein)]))], excluded_subtrees=None)
    cert = _build(_name('esp32-euicc Test EUM', org=EUM_ORG), key.public_key(), ci_cert, ci_key, 'eum', years=20,
                  ca=True, pathlen=0, cert_sign=True, extra=[(nc, True)])
    return key, cert


def eum_ein(eum_cert):
    """the EID prefix an EUM certificate permits (nameConstraints), or None"""
    try:
        nc = eum_cert.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return None
    for sub in nc.permitted_subtrees or []:
        if isinstance(sub, x509.DirectoryName):
            for a in sub.value:
                if a.oid == NameOID.SERIAL_NUMBER:
                    return a.value
    return None


def make_euicc_cert(eum_key, eum_cert, pub, eid):
    """eUICC certificate for a public key (e.g. generated on the card)"""
    assert eid_valid(eid), 'invalid EID (32 digits with check digits)'
    org = eum_cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    return _build(_name('esp32-euicc', org=org[0].value if org else EUM_ORG, serial=eid), pub, eum_cert, eum_key,
                  'euicc', years=None, sign=True)


def make_dp(ci_key, ci_cert, curve, role, rid=SMDP_OID):
    key = ec.generate_private_key(CURVES[curve][0]())
    cert = _build(_name('testsmdpplus1.example.com'), key.public_key(), ci_cert, ci_key, role, years=10,
                  sign=True, rid=rid)
    return key, cert


def _der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def _pem_key(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())


def pki_init(d, curves=('nist', 'brp'), ein=DEFAULT_EIN, force=False):
    """CI + EUM + SM-DP+ (DPauth, DPpb) per curve.  Layout:
    DIR/eum/  CI and EUM certificate + key (keep the keys private)
    DIR/certs/{CertificateIssuer,DPauth,DPpb}/  as osmo-smdpp's smdpp-data/certs
    DIR/smdp/ the SM-DP+ files flat, as host/testdata/smdp"""
    for sub in ('eum', 'smdp', 'certs/CertificateIssuer', 'certs/DPauth', 'certs/DPpb'):
        os.makedirs(os.path.join(d, sub), exist_ok=True)

    def w(path, data):
        # private keys readable by the owner only, from the start (no window at 0644)
        write_file(os.path.join(d, path), data, private=path.endswith('.pem'))
    # an existing hierarchy is not replaced: its CI / EUM keys are the only way to
    # issue more boards for it, and its boards trust its CI (--force to start over)
    # any certificate or key of the layout, of any curve (a new CI for one curve
    # beside the other's old hierarchy would mix two PKIs)
    existing = sorted(os.path.join(sub, f) for sub in ('eum', 'smdp', 'certs/CertificateIssuer', 'certs/DPauth',
                                                       'certs/DPpb')
                      for f in os.listdir(os.path.join(d, sub)) if f.startswith(('CERT_', 'SK_')))
    if existing and not force:
        raise SystemExit('%s: a PKI is there already (%s); --force replaces it' % (d, ', '.join(existing)))
    for c in curves:
        tag = CURVES[c][1]
        ci_key, ci = make_ci(c)
        eum_key, eum = make_eum(ci_key, ci, c, ein)
        w('eum/CERT_CI_ECDSA_%s.der' % tag, _der(ci))
        w('eum/SK_CI_ECDSA_%s.pem' % tag, _pem_key(ci_key))
        w('eum/CERT_EUM_ECDSA_%s.der' % tag, _der(eum))
        w('eum/SK_EUM_ECDSA_%s.pem' % tag, _pem_key(eum_key))
        w('certs/CertificateIssuer/CERT_CI_ECDSA_%s.der' % tag, _der(ci))
        for role, name in (('dp_auth', 'DPauth'), ('dp_pb', 'DPpb')):
            k, cert = make_dp(ci_key, ci, c, role)
            for sub in ('certs/%s/' % name, 'smdp/'):
                w(sub + 'CERT_S_SM_%s_ECDSA_%s.der' % (name, tag), _der(cert))
                w(sub + 'SK_S_SM_%s_ECDSA_%s.pem' % (name, tag), _pem_key(k))


def _eum_dir(d):
    """where a PKI keeps its CI and EUM: DIR/eum (pki-init), or DIR itself (certs/sgp26-v3.0)"""
    return os.path.join(d, 'eum') if os.path.isdir(os.path.join(d, 'eum')) else d


def load_pki(d, curve):
    tag = CURVES[curve][1]
    r = lambda n: open(os.path.join(_eum_dir(d), n), 'rb').read()  # noqa: E731
    return (x509.load_der_x509_certificate(r('CERT_CI_ECDSA_%s.der' % tag)),
            x509.load_der_x509_certificate(r('CERT_EUM_ECDSA_%s.der' % tag)),
            serialization.load_pem_private_key(r('SK_EUM_ECDSA_%s.pem' % tag), None))


def pki_curves(d):
    return [c for c, (_, tag) in CURVES.items()
            if os.path.exists(os.path.join(_eum_dir(d), 'SK_EUM_ECDSA_%s.pem' % tag))]


def is_sgp26(d):
    return os.path.realpath(d) == os.path.realpath(SGP26_DIR)


# ------------------------------------------------------------- console -----

class ConsoleError(RuntimeError):
    pass


class SerialConsole:
    """The firmware's serial console (UART0; the ESP32-C6: its USB port).  Opening does not
    reset the board (nor does it over USB Serial/JTAG: RTS is never raised while DTR is low)."""
    LOG = re.compile(r'^\s*(\x1b\[[0-9;]*m)?[IWEDV] \(\d+\)')

    def __init__(self, port, baud=115200):
        import serial
        self.s = serial.Serial()
        self.s.port, self.s.baudrate, self.s.timeout = port, baud, 0.2
        self.s.dtr = self.s.rts = True   # Linux raises both on open: no EN pulse
        self.s.open()
        self.s.rts = False
        self.s.dtr = False
        self.s.reset_input_buffer()

    def run(self, line, timeout=30):
        import time
        self.s.write(line.encode() + b'\r')
        self.s.flush()
        out, buf, end = [], b'', time.time() + timeout
        echo = line.strip()   # the console echoes the line first
        while time.time() < end:
            buf += self.s.read(4096)
            while b'\n' in buf:
                l, buf = buf.split(b'\n', 1)
                l = l.decode('utf-8', 'replace').strip()
                if not l or self.LOG.match(l):
                    continue
                if echo is not None and l == echo:
                    echo = None
                    continue
                if l == 'OK':
                    return out
                if l.startswith('ERR '):
                    raise ConsoleError(l[4:])
                out.append(l)
        raise ConsoleError('no reply to %r' % line.split(' ')[0])

    def close(self):
        self.s.close()


def card_mac(con):
    for l in con.run('id'):
        if l.startswith('MAC '):
            return bytes.fromhex(l[4:].replace(':', ''))
    raise ConsoleError('no MAC in "id"')


def _put(con, s, field, data):
    for o in range(0, len(data), CHUNK):
        con.run('prov put %d %s %s' % (s, field, data[o:o + CHUNK].hex()))


def provision(con, sets):
    """sets: [(ci_der, eum_der, euicc_der, sk_bytes_or_None)].  sk None means the key
    was generated with 'prov keygen' in this same session."""
    for s, (ci, eum, euicc, sk) in enumerate(sets):
        _put(con, s, 'ci', ci)
        _put(con, s, 'eum', eum)
        _put(con, s, 'euicc', euicc)
        if sk is not None:
            con.run('prov put %d sk %s' % (s, sk.hex()))
    return con.run('prov commit')


def issue(con, pki_dir=SGP26_DIR, eid=None, eid_prefix=None, out_dir=None):
    """generate the keys on the card and sign its eUICC certificates with the EUM key;
    the certificates are written to out_dir (default: the PKI's directory, BOARDS_DIR
    for the SGP.26 EUM)"""
    curves = pki_curves(pki_dir)
    if not curves:
        raise SystemExit('no EUM key in %s (an EUM: pki-init)' % pki_dir)
    ein = eum_ein(load_pki(pki_dir, curves[0])[1]) or ''
    if eid is None:
        eid = eid_from_mac(card_mac(con), eid_prefix or ein or DEFAULT_EIN)
    if not eid_valid(eid):
        raise SystemExit('invalid EID %s (32 digits, check digits mod 97)' % eid)
    if ein and not eid.startswith(ein):
        raise SystemExit('EID %s is outside the EUM\'s permitted range %s*' % (eid, ein))
    con.run('prov begin')
    sets, certs = [], []
    try:
        for s, c in enumerate(curves):
            ci, eum, eum_key = load_pki(pki_dir, c)
            pub_hex = [l for l in con.run('prov keygen %d %s' % (s, c)) if l.startswith('PUB ')][0][4:]
            pub = ec.EllipticCurvePublicKey.from_encoded_point(CURVES[c][0](), bytes.fromhex(pub_hex))
            cert = make_euicc_cert(eum_key, eum, pub, eid)
            sets.append((_der(ci), _der(eum), _der(cert), None))
            certs.append((c, cert))
        reply = provision(con, sets)
    except Exception:
        con.run('prov abort')
        raise
    out_dir = out_dir or (BOARDS_DIR if is_sgp26(pki_dir) else pki_dir)
    os.makedirs(out_dir, exist_ok=True)
    for c, cert in certs:
        with open(os.path.join(out_dir, 'CERT_EUICC_%s_%s.der' % (eid, CURVES[c][1])), 'wb') as f:
            f.write(_der(cert))
    return eid, reply


def import_sets(con, specs):
    sets = []
    for spec in specs:
        ci, eum, euicc, sk = spec.split(',')
        key = serialization.load_pem_private_key(open(sk, 'rb').read(), None)
        raw = key.private_numbers().private_value.to_bytes(32, 'big')
        sets.append((open(ci, 'rb').read(), open(eum, 'rb').read(), open(euicc, 'rb').read(), raw))
    con.run('prov begin')
    try:
        return provision(con, sets)
    except Exception:
        con.run('prov abort')
        raise


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('-p', '--port', help='serial port of the board (console UART)')
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('id', help='show the identity')
    p = sub.add_parser('pki-init', help='create a test CI, EUM and SM-DP+ certificates')
    p.add_argument('--force', action='store_true', help='replace an existing PKI in DIR (its boards stop working)')
    p.add_argument('dir')
    p.add_argument('--curves', default='nist,brp')
    p.add_argument('--ein', default=DEFAULT_EIN, help='8-digit EID prefix the EUM may issue')
    p = sub.add_parser('issue', help='new key on the card + eUICC certificate from an EUM')
    p.add_argument('dir', nargs='?', default=SGP26_DIR,
                   help='the EUM: a pki-init directory (default: the SGP.26 test EUM, certs/sgp26-v3.0)')
    p.add_argument('--eid', help='32-digit EID (default: derived from the MAC address)')
    p.add_argument('--eid-prefix', help='up to 15 digits before the MAC part (default: the EUM\'s EIN)')
    p = sub.add_parser('import', help='import complete credential sets')
    p.add_argument('--set', action='append', required=True, metavar='CI,EUM,EUICC,SK.pem')
    sub.add_parser('default', help='back to the built-in SGP.26 test identity')
    p = sub.add_parser('ble', help='show or change the BLE state, protocol, name and password')
    p.add_argument('setting', nargs='*',
                   metavar='on|off / protocol P[,P...]|- / name [P] N|- / password [P] W|- '
                           '(P: 9esim linklan estk estkred beesim)')
    p = sub.add_parser('stk', help='show the SIM Toolkit menu state, or turn the menu on/off')
    p.add_argument('setting', nargs='?', choices=('on', 'off'))
    a = ap.parse_args()

    if a.cmd == 'pki-init':
        pki_init(a.dir, [c.strip() for c in a.curves.split(',')], a.ein, a.force)
        print('test PKI written to %s (keep %s/eum/SK_*.pem private)' % (a.dir, a.dir))
        print('osmo-smdpp: use %s/certs as its smdpp-data/certs' % a.dir)
        return 0
    if not a.port:
        ap.error('--port is required for %s' % a.cmd)
    con = SerialConsole(a.port)
    try:
        if a.cmd == 'id':
            out = con.run('id')
        elif a.cmd == 'issue':
            eid, out = issue(con, a.dir, a.eid, a.eid_prefix)
        elif a.cmd == 'import':
            out = import_sets(con, a.set)
        elif a.cmd == 'ble':
            out = con.run(' '.join(['ble'] + a.setting))
        elif a.cmd == 'stk':
            out = con.run('stk %s' % a.setting if a.setting else 'stk')
        else:
            out = con.run('prov default')
        print('\n'.join(out))
    except ConsoleError as e:
        print('error:', e, file=sys.stderr)
        return 1
    finally:
        con.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
