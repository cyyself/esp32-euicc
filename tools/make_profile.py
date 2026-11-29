#!/usr/bin/env python3
"""Make a profile package (SAIP UPP, DER) for your own network from a TS.48
test profile, e.g. for Open5GS / free5GC / srsRAN subscribers.

  make_profile.py --csv 'msisdn,imsi,iccid,ki,opc' --csv-line '1005,00101...,8900...,<ki>,<opc>' -o p.der
  make_profile.py --imsi 001010000000001 --iccid 8900... --ki <32 hex> --opc <32 hex> [--msisdn 1005] -o p.der

Sets: ICCID (header + EF.ICCID), IMSI (EF.IMSI + EF.ACC), MILENAGE with Ki/OPc
(USIM and ISIM authentication), EF.MSISDN, and the ISIM identities derived
from the IMSI as in 3GPP TS 23.003 (IMPI <imsi>@ims.mnc<mnc>.mcc<mcc>.3gppnetwork.org,
IMPU sip:<imsi>@<domain> and tel:<msisdn>, home domain).  The MNC length is
taken from the template's EF.AD (2 digits in the TS.48 profiles, MCC 001/MNC 01).

SUCI concealment (5G SA): the USIM calculates the SUCI (services 124 and 125,
GET IDENTITY).  Give the home network public keys, as configured in the core
(Open5GS udm.yaml "hnet"), highest priority first:

  --suci A:1:curve25519-1.key --suci B:2:secp256r1-2.key [--routing-indicator 0]

Each key is the core's private key file (PEM, the public key is derived from
it), or the public key in hex.  Without --suci the template's null scheme is
kept.

Serve the result from an SM-DP+ (osmo-smdpp: smdpp-data/upp/<matchingId>.der)
and download it with lpac.  The file contains Ki and OPc: keep it private.
Needs pySim (https://gitea.osmocom.org/sim-card/pysim): --pysim <checkout> or PYTHONPATH.
"""
import argparse
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TEMPLATE = os.path.join(HERE, '..', 'host', 'testdata', 'TS48v5_SAIP2.3_NoBERTLV.der')


def write_private(path, data):
    """path, owner-only from the first byte: a new temporary file of its own
    (O_EXCL: no symlink followed, no old mode kept), renamed over it"""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix='.' + os.path.basename(path) + '.')
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def tlv80(text):
    b = text.encode()
    assert len(b) < 128, text
    return bytes([0x80, len(b)]) + b


def set_records(f, recs, clear_rest=False):
    """replace the first records of a linear fixed file; keep the others, or
    empty them (all FF) with clear_rest"""
    rl = f.rec_len
    nb = f.nb_rec or (f.file_size or len(f.body)) // rl   # the body may omit trailing records
    body = f.body + b'\xFF' * (nb * rl - len(f.body))
    if clear_rest:
        recs = list(recs) + [b''] * (nb - len(recs))
    for i, r in enumerate(recs):
        assert len(r) <= rl, 'record %d too long for the file (%d > %d)' % (i, len(r), rl)
        body = body[:i * rl] + r + b'\xFF' * (rl - len(r)) + body[(i + 1) * rl:]
    f.body = body


def msisdn_record(number, rec_len):
    """EF.MSISDN record (TS 31.102 4.2.26): alpha id (padding), length, TON/NPI, BCD number"""
    intl = number.startswith('+')
    digits = number.lstrip('+')
    assert digits.isdigit() and len(digits) <= 20, number
    bcd = bytearray()
    padded = digits + ('F' if len(digits) % 2 else '')
    for i in range(0, len(padded), 2):
        bcd.append(int(padded[i + 1], 16) << 4 | int(padded[i]))
    num = bytes([len(bcd) + 1, 0x91 if intl else 0x81]) + bytes(bcd) + b'\xFF' * (10 - len(bcd))
    return b'\xFF' * (rec_len - 14) + num + b'\xFF\xFF'   # + CCP2 id, EXT5 id


def suci_key(spec):
    """'A:<id>:<key>' / 'B:<id>:<key>' -> (scheme, id, public key bytes)"""
    try:
        scheme, kid, key = spec.split(':', 2)
        scheme, kid = {'A': 1, 'B': 2}[scheme.upper()], int(kid, 0)
    except (ValueError, KeyError):
        raise SystemExit('--suci: expected A:<id>:<key> or B:<id>:<key>, got %r' % spec)
    if not 0 <= kid <= 255:
        raise SystemExit('--suci: key identifier 0..255')
    if os.path.exists(key):
        from cryptography.hazmat.primitives import serialization as S
        pem = open(key, 'rb').read()
        try:
            sk = S.load_pem_private_key(pem, None)
            pk = sk.public_key()
        except ValueError:
            pk = S.load_pem_public_key(pem)
        if scheme == 1:
            pub = pk.public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
        else:
            pub = pk.public_bytes(S.Encoding.X962, S.PublicFormat.UncompressedPoint)
    else:
        pub = bytes.fromhex(key)
    if scheme == 2 and len(pub) == 33:   # SAIP 12.2: profile B keys in uncompressed form
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization as S
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub).public_bytes(
            S.Encoding.X962, S.PublicFormat.UncompressedPoint)
    if len(pub) != (32 if scheme == 1 else 65):
        raise SystemExit('--suci: bad %s public key length %d' % ('A (X25519)' if scheme == 1 else 'B (P-256)', len(pub)))
    return scheme, kid, pub


def suci_calc_info(keys):
    """EF.SUCI_Calc_Info_USIM (SAIP 12.2, TS 31.102 4.4.11.8): A0 scheme list, A1 key list"""
    def tlv(t, v):
        n = len(v)
        ln = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 0xFF])
        return bytes([t]) + ln + v
    schemes = b''.join(bytes([s, i + 1]) for i, (s, _, _) in enumerate(keys))
    klist = b''.join(tlv(0x80, bytes([kid])) + tlv(0x81, pub) for _, kid, pub in keys)
    return tlv(0xA0, schemes) + (tlv(0xA1, klist) if keys else b'')


def set_transparent(pe, name, content):
    f = pe.files[name]
    size = f.file_size or len(f.body)
    assert len(content) <= size, '%s: %d bytes > file size %d' % (name, len(content), size)
    f.body = content + b'\xFF' * (size - len(content))
    pe.file2pe(f)


def make(template, imsi, iccid, ki, opc, msisdn=None, ims=True, suci=None, routing_indicator=None, ota_key=None,
         mnc_len=None):
    from pySim.esim.saip import ProfileElementSequence
    from pySim.esim.saip import personalization as P

    pes = ProfileElementSequence.from_der(open(template, 'rb').read())
    for cls, val in ((P.Iccid, iccid), (P.Imsi, imsi), (P.AlgorithmID, 'Milenage'), (P.K, ki), (P.Opc, opc)):
        p = cls(val)
        p.validate()
        p.apply(pes)

    # the header names the algorithms the card must have: MILENAGE now, not the TS.48
    # template's test algorithm (a card without it would refuse the profile)
    for hdr in pes.get_pes_for_type('header'):
        ms = hdr.decoded.setdefault('eUICC-Mandatory-services', {})
        ms.pop('usim-test-algorithm', None)
        ms['milenage'] = None  # the profile's AKA is Milenage, whatever the template said

    usim = pes.get_pes_for_type('usim')[0]
    ad = bytearray(usim.files['ef-ad'].body)
    if len(ad) >= 4:
        # UE operation mode: normal (the TS.48 template says 80, type approval); the MNC
        # length as given, else the template's
        ad[0] = 0x00
        if mnc_len is not None:
            ad[3] = (ad[3] & 0xF0) | mnc_len
        set_transparent(usim, 'ef-ad', bytes(ad))
    mnc_len = ad[3] & 0x0F if len(ad) >= 4 else (mnc_len or 2)
    mcc, mnc = imsi[:3], imsi[3:3 + mnc_len]
    domain = 'ims.mnc%03d.mcc%s.3gppnetwork.org' % (int(mnc), mcc)

    if msisdn:
        for pe in pes.get_pes_for_type('opt-usim') + pes.get_pes_for_type('usim'):
            f = pe.files.get('ef-msisdn')
            if f is not None:
                set_records(f, [msisdn_record(msisdn, f.rec_len)])
                pe.file2pe(f)
                break

    if suci is not None or routing_indicator is not None:
        ust = bytearray(usim.files['ef-ust'].body)
        for n in (124, 125):                  # SUCI calculation by the USIM
            ust[(n - 1) // 8] |= 1 << ((n - 1) % 8)
        set_transparent(usim, 'ef-ust', bytes(ust))
        if suci is not None:
            saip = pes.get_pes_for_type('df-saip')
            if not saip:
                raise SystemExit('the template has no DF.SAIP (EF.SUCI_Calc_Info_USIM)')
            set_transparent(saip[0], 'ef-suci-calc-info-usim', suci_calc_info(suci) if suci else bytes.fromhex('A0020000'))
        if routing_indicator is not None:
            ri = routing_indicator
            if not (ri.isdigit() and 1 <= len(ri) <= 4):
                raise SystemExit('--routing-indicator: 1 to 4 digits')
            ri = ri + 'F' * (4 - len(ri))
            df5gs = pes.get_pes_for_type('df-5gs')
            if not df5gs:
                raise SystemExit('the template has no DF.5GS')
            set_transparent(df5gs[0], 'ef-routing-indicator',
                            bytes([int(ri[1], 16) << 4 | int(ri[0]), int(ri[3], 16) << 4 | int(ri[2], 16)]) + b'\xFF\xFF')

    if ims:
        for pe in pes.get_pes_for_type('isim'):
            impi = pe.files['ef-impi']
            impi.body = tlv80('%s@%s' % (imsi, domain))
            pe.file2pe(impi)
            dom = pe.files['ef-domain']
            dom.body = tlv80(domain)
            pe.file2pe(dom)
            impu = pe.files['ef-impu']
            recs = [tlv80('sip:%s@%s' % (imsi, domain))]
            if msisdn and len(impu.body) // impu.rec_len >= 2:
                recs.append(tlv80('tel:%s' % msisdn))
            set_records(impu, recs, clear_rest=True)   # no template identities left behind
            pe.file2pe(impu)
    if ota_key:
        # the MNO-SD's SCP80 key sets (KIc, KID, DEK of KVN 1 3DES and KVN 2 AES): the template has the
        # published TS.48 test keys, with which anyone who can send the card an SMS-PP manages it
        for pe in pes.get_pes_for_type('securityDomain'):
            for k in getattr(pe, 'keys', None) or []:   # pySim rebuilds keyList from these
                for comp in k.key_components:
                    comp.key_data = ota_key
    return pes.to_der(), domain


TS48_OTA_KEY = bytes(range(16))


def summary(der):
    from pySim.esim.saip import ProfileElementSequence
    from pySim.esim.saip import personalization as P
    pes = ProfileElementSequence.from_der(der)
    out = {}
    for cls in (P.Iccid, P.Imsi, P.AlgorithmID):
        for d in cls.get_values_from_pes(pes):
            out.update(d)
    for pe in pes.get_pes_for_type('df-saip'):
        f = pe.files.get('ef-suci-calc-info-usim')
        if f is not None:
            b = f.body
            sl = b[1] if b[:1] == b'\xa0' else 0
            out['SUCI'] = ', '.join({0: 'null', 1: 'A', 2: 'B'}.get(b[2 + i], hex(b[2 + i])) + '/key%d' % b[3 + i]
                                    for i in range(0, sl, 2)) or 'none'
    for pe in pes.get_pes_for_type('securityDomain'):
        keys = {c['keyData'] for k in pe.decoded.get('keyList', []) for c in k['keyComponents']}
        out['OTA keys'] = 'the TS.48 test keys (set --ota-key)' if keys == {TS48_OTA_KEY} else 'own'
    for pe in pes.get_pes_for_type('isim'):
        out['IMPI'] = pe.files['ef-impi'].body[2:2 + pe.files['ef-impi'].body[1]].decode()
        f = pe.files['ef-impu']
        out['IMPU'] = [f.body[i + 2:i + 2 + f.body[i + 1]].decode() for i in range(0, len(f.body), f.rec_len)
                       if f.body[i] == 0x80]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--template', default=DEFAULT_TEMPLATE, help='TS.48 profile package (DER)')
    ap.add_argument('--csv', help='column names, e.g. "msisdn,imsi,iccid,ki,opc"')
    ap.add_argument('--csv-line', help='the values, in the order of --csv')
    ap.add_argument('--imsi')
    ap.add_argument('--iccid')
    ap.add_argument('--ki')
    ap.add_argument('--opc')
    ap.add_argument('--msisdn')
    ap.add_argument('--no-ims', action='store_true', help='leave the template\'s ISIM identities')
    ap.add_argument('--suci', action='append', metavar='A|B:<id>:<key>',
                    help='SUCI protection scheme with a home network key (repeat; first = highest priority); '
                         '"null" for the null scheme')
    ap.add_argument('--routing-indicator', metavar='DIGITS', help='5G routing indicator (1-4 digits)')
    ap.add_argument('--ota-key', metavar='HEX', help='16-byte key for all the OTA (SCP80: RFM, RAM) key sets, '
                    'instead of the TS.48 test keys (tools/ota_ram.py --kic/--kid use it)')
    ap.add_argument('--pysim', help='pySim checkout (if not on PYTHONPATH)')
    ap.add_argument('--mnc-len', type=int, choices=(2, 3),
                    help='MNC digits of the IMSI (EF.AD; default: the template\'s, 2)')
    ap.add_argument('-o', '--output', required=True)
    a = ap.parse_args()
    if a.pysim:
        sys.path.insert(0, a.pysim)
    v = {}
    if a.csv:
        names = [n.strip().lower() for n in a.csv.split(',')]
        vals = [x.strip() for x in (a.csv_line or '').split(',')]
        if len(names) != len(vals):
            ap.error('--csv and --csv-line differ in length')
        v = dict(zip(names, vals))
    for k in ('imsi', 'iccid', 'ki', 'opc', 'msisdn'):
        if getattr(a, k):
            v[k] = getattr(a, k)
    missing = [k for k in ('imsi', 'iccid', 'ki', 'opc') if not v.get(k)]
    if missing:
        ap.error('missing: %s' % ', '.join(missing))
    suci = None
    if a.suci:
        suci = [] if a.suci == ['null'] else [suci_key(s) for s in a.suci]
    ota_key = None
    if a.ota_key:
        ota_key = bytes.fromhex(a.ota_key)
        if len(ota_key) != 16:
            ap.error('--ota-key: 16 bytes (32 hex digits)')
    der, domain = make(a.template, v['imsi'], v['iccid'], v['ki'], v['opc'], v.get('msisdn'), not a.no_ims,
                       suci, a.routing_indicator, ota_key, a.mnc_len)
    # Ki / OPc inside: readable by the owner only from the first byte on, then moved
    # over the output (no window with the umask's 0644, no half-written file)
    write_private(a.output, der)
    print('wrote %s (%d bytes)' % (a.output, len(der)))
    for k, val in summary(der).items():
        print('  %-10s %s' % (k, val))
    return 0


if __name__ == '__main__':
    sys.exit(main())
