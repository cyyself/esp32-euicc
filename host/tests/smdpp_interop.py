#!/usr/bin/env python3
"""Interoperability test: eUICC core <-> pySim's osmo-smdpp over real ES9+.

This is the LPA part only (ES9+ JSON/HTTP client + ES10 over euicc_shell);
the SM-DP+ is the unmodified osmo-smdpp from pySim, so the bound profile
package, its BSP protection and all signatures are produced by an
independent implementation.

  cd pysim && ./osmo-smdpp.py -H 127.0.0.1 -p 8000 --nossl -m
  smdpp_interop.py host/euicc_shell.py --url http://127.0.0.1:8000 \
      --matching-id TS48v5_SAIP2.3_NoBERTLV
"""
import argparse
import base64
import json
import os
import shutil
import sys
import tempfile
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rsp_e2e  # noqa: E402
from rsp_e2e import Card, QemuCard, children, find, handle_notifications_raw, list_profiles, load_bpp, parse, tlv  # noqa: E402

SMDP_ADDRESS = 'testsmdpplus1.example.com'
b64 = lambda b: base64.b64encode(b).decode()
unb64 = base64.b64decode


class Es9Client:
    def __init__(self, url):
        self.url = url.rstrip('/')

    def call(self, fn, body):
        req = urllib.request.Request(self.url + '/gsma/rsp2/es9plus/' + fn, data=json.dumps(body).encode(),
                                     method='POST',
                                     headers={'Content-Type': 'application/json',
                                              'X-Admin-Protocol': 'gsma/rsp/v2.2.0',
                                              'User-Agent': 'gsma-rsp-lpad'})
        with urllib.request.urlopen(req, timeout=30) as r:
            data = r.read()
            if r.status == 204 or not data:
                return None
        js = json.loads(data)
        st = js.get('header', {}).get('functionExecutionStatus', {})
        if st.get('status') != 'Executed-Success':
            raise RuntimeError('%s failed: %s' % (fn, json.dumps(st)))
        return js


def download(card, es9, matching_id):
    card.open_isdr()
    info1 = card.es10(tlv(0xBF20, b''))
    chal = find(parse(card.es10(tlv(0xBF2E, b'')))[1], 0x80)[0]
    ia = es9.call('initiateAuthentication', {'euiccChallenge': b64(chal), 'euiccInfo1': b64(info1),
                                              'smdpAddress': SMDP_ADDRESS})
    tid = ia['transactionId']
    ctx = tlv(0xA0, tlv(0x80, matching_id.encode()) +
              tlv(0xA1, tlv(0x80, bytes.fromhex('35290611')) + tlv(0xA1, b'')))
    req = tlv(0xBF38, unb64(ia['serverSigned1']) + unb64(ia['serverSignature1']) + unb64(ia['euiccCiPKIdToBeUsed']) +
              unb64(ia['serverCertificate']) + ctx)
    auth = card.es10(req)
    assert parse(parse(auth)[1])[0] == 0xA0, 'AuthenticateServer failed: %s' % auth.hex()
    card.euicc_cert = children(parse(parse(auth)[1])[1])[2][2]
    ac = es9.call('authenticateClient', {'transactionId': tid, 'authenticateServerResponse': b64(auth)})
    md = unb64(ac['profileMetadata'])
    req = tlv(0xBF21, unb64(ac['smdpSigned2']) + unb64(ac['smdpSignature2']) + unb64(ac['smdpCertificate']))
    prep = card.es10(req)
    assert parse(parse(prep)[1])[0] == 0xA0, 'PrepareDownload failed: %s' % prep.hex()
    gb = es9.call('getBoundProfilePackage', {'transactionId': tid, 'prepareDownloadResponse': b64(prep)})
    bpp = unb64(gb['boundProfilePackage'])
    pir = load_bpp(card, bpp)
    t, v, _, _ = parse(pir)
    assert t == 0xBF37, pir.hex()
    fr = find(find(v, 0xBF27)[0], 0xA2)[0]
    return md, parse(fr)[0], parse(fr)[1], len(bpp)


def verify_pir_like_osmo_smdpp(pysim_dir, pir, euicc_cert_der):
    """osmo-smdpp's handleNotification cannot find the session of a PIR
    (it stores transactionIds upper case and looks them up lower case), so it
    answers 204 without checking.  Repeat its exact verification here with
    pySim's own ASN.1 module: decode PendingNotification, re-encode
    ProfileInstallationResultData and verify euiccSignPIR over it."""
    sys.path.insert(0, pysim_dir)
    from pySim.esim import rsp
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    pn = rsp.asn1.decode('PendingNotification', pir)
    assert pn[0] == 'profileInstallationResult', pn[0]
    pird = pn[1]['profileInstallationResultData']
    pird_bin = rsp.asn1.encode('ProfileInstallationResultData', pird)
    raw = find(parse(pir)[1], 0xBF27)[1]
    assert pird_bin == raw, 'DER re-encoding differs:\n%s\n%s' % (pird_bin.hex(), raw.hex())
    sig = pn[1]['euiccSignPIR']
    r, s_ = int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')
    x509.load_der_x509_certificate(euicc_cert_der).public_key().verify(
        encode_dss_signature(r, s_), pird_bin, ec.ECDSA(hashes.SHA256()))
    return pird['finalResult'][0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('shell')
    ap.add_argument('--url', default='http://127.0.0.1:8000')
    ap.add_argument('--matching-id', default='TS48v5_SAIP2.3_NoBERTLV')
    ap.add_argument('--pysim', help='pySim checkout: additionally verify the PIR exactly like osmo-smdpp')
    ap.add_argument('--qemu', metavar='FLASH_IMAGE', help='use the firmware in QEMU (ESP32-S3, or ESP32-C3 for the RISC-V build)')
    args = ap.parse_args()
    es9 = Es9Client(args.url)
    state = tempfile.mkdtemp(prefix='euicc_interop_')
    ok = False
    try:
        if args.qemu:
            flash, efuse = os.path.join(state, 'flash.bin'), os.path.join(state, 'efuse.bin')
            shutil.copy(args.qemu, flash)
            efuse_src = os.path.join(os.path.dirname(os.path.abspath(args.qemu)), 'qemu_efuse.bin')
            if os.path.exists(efuse_src):
                shutil.copy(efuse_src, efuse)
            else:   # firmware/esp32/mkimage.sh makes no eFuse image: a blank one
                with open(efuse, 'wb') as f:
                    f.write(bytes(1024))
            card = QemuCard(flash, efuse)
            print('running against the firmware in QEMU')
        else:
            card = Card(args.shell, state)
        card.reset()
        md, rt, rv, bpp_len = download(card, es9, args.matching_id)
        assert rt == 0xA0, 'installation failed: %s' % rv.hex()
        iccid = find(parse(md)[1], 0x5A)[0]
        print('ok: osmo-smdpp BPP (%d bytes) installed, ISD-P %s, ICCID %s' % (
            bpp_len, find(rv, 0x4F)[0].hex(), iccid.hex()))
        # install notification
        pirs = []

        def send_pir(pn):
            pirs.append(pn)
            es9.call('handleNotification', {'pendingNotification': b64(pn)})
        sent = handle_notifications_raw(card, send_pir)
        assert sent == 1
        print('ok: ProfileInstallationResult delivered (HTTP 204)')
        if args.pysim:
            res = verify_pir_like_osmo_smdpp(args.pysim, pirs[0], card.euicc_cert)
            print('ok: PIR decoded/re-encoded by pySim, euiccSignPIR valid, finalResult=%s' % res)
        r = card.es10(tlv(0xBF31, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00')))
        assert find(parse(r)[1], 0x80)[0] == b'\x00'
        r = card.es10(tlv(0xBF32, tlv(0xA0, tlv(0x5A, iccid)) + tlv(0x81, b'\x00')))
        assert find(parse(r)[1], 0x80)[0] == b'\x00'
        r = card.es10(tlv(0xBF33, tlv(0x5A, iccid)))
        assert find(parse(r)[1], 0x80)[0] == b'\x00'
        # enable/disable/delete notifications (otherSignedNotification with cert chain)
        sent = handle_notifications_raw(card, lambda pn: es9.call('handleNotification', {'pendingNotification': b64(pn)}))
        assert sent == 3, sent
        print('ok: enable/disable/delete notifications verified by osmo-smdpp (certificate chain + signature)')
        assert list_profiles(card) == []
        card.close()
        ok = True
    finally:
        shutil.rmtree(state, ignore_errors=True)
    print('INTEROP PASSED' if ok else 'INTEROP FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
