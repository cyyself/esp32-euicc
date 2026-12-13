#!/usr/bin/env python3
"""Identity provisioning through the console commands.

A test PKI (CI, EUM, SM-DP+ certificates) is created; the card generates its
own keys, the eUICC certificates are signed with the test EUM, and the EID is
derived from the board's MAC address.  Checked: validation failures, downloads
with the new identity on both curves, persistence, and the way back to the
SGP.26 identity.

  provisioning_test.py host/euicc_shell.py host/testdata [--qemu FLASH]
"""
import argparse
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, '..', '..', 'tools'))
try:
    import euicc_prov as P
    import rsp_e2e as E
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError as e:
    print('SKIP: %s' % e)
    sys.exit(77)

MAC = bytes.fromhex('0200001A2B3C')


class Con:
    """euicc_prov's console interface on top of a test card"""

    def __init__(self, card):
        self.card = card

    def run(self, line, timeout=None):
        try:
            return self.card.console(line)
        except E.ConsoleError as e:
            raise P.ConsoleError(str(e))


def expect_err(con, line, text):
    try:
        con.run(line)
    except P.ConsoleError as e:
        assert text in str(e), 'expected %r, got %r' % (text, str(e))
        return
    raise AssertionError('%r succeeded, expected an error with %r' % (line, text))


def stage(con, sets):
    """stage complete sets [(ci, eum, euicc, sk)] after 'prov begin'"""
    con.run('prov begin')
    for s, (ci, eum, euicc, sk) in enumerate(sets):
        P._put(con, s, 'ci', ci)
        P._put(con, s, 'eum', eum)
        P._put(con, s, 'euicc', euicc)
        if sk is not None:
            con.run('prov put %d sk %s' % (s, sk.hex()))


def raw_key(key):
    return key.private_numbers().private_value.to_bytes(32, 'big')


def get_eid(card):
    card.open_isdr()
    r = card.es10(E.tlv(0xBF3E, E.tlv(0x5C, b'\x5A')))
    return E.find(E.parse(r)[1], 0x5A)[0].hex()


def ci_lists(card):
    card.open_isdr()
    info1 = E.parse(card.es10(E.tlv(0xBF20, b'')))[1]
    return [v.hex() for t, v, r in E.children(E.find(info1, 0xA9)[0])]


def negative_tests(con, pki, other):
    ci, eum, eum_key = P.load_pki(pki, 'nist')
    ci_o, eum_o, eum_key_o = P.load_pki(other, 'nist')
    der = P._der
    key = ec.generate_private_key(ec.SECP256R1())
    eid = P.eid_from_mac(MAC)
    good = P.make_euicc_cert(eum_key, eum, key.public_key(), eid)

    stage(con, [(der(ci), der(eum), der(good), raw_key(ec.generate_private_key(ec.SECP256R1())))])
    expect_err(con, 'prov commit', 'private key does not match')
    stage(con, [(der(ci), der(eum_o), der(P.make_euicc_cert(eum_key_o, eum_o, key.public_key(), eid)),
                 raw_key(key))])
    expect_err(con, 'prov commit', 'EUM certificate is not signed by the CI')
    stage(con, [(der(ci), der(eum), der(P.make_euicc_cert(eum_key_o, eum_o, key.public_key(), eid)),
                 raw_key(key))])
    expect_err(con, 'prov commit', 'eUICC certificate is not signed by the EUM')
    bad_eid = eid[:-1] + str((int(eid[-1]) + 1) % 10)
    bad = P._build(P._name('esp32-euicc', serial=bad_eid), key.public_key(), eum, eum_key, 'euicc', sign=True)
    stage(con, [(der(ci), der(eum), der(bad), raw_key(key))])
    expect_err(con, 'prov commit', 'not a valid 32-digit EID')
    # two sets with different EIDs
    ci_b, eum_b, eum_key_b = P.load_pki(pki, 'brp')
    kb = ec.generate_private_key(ec.BrainpoolP256R1())
    other_eid = P.eid_from_mac(bytes(6))
    stage(con, [(der(ci), der(eum), der(good), raw_key(key)),
                (der(ci_b), der(eum_b), der(P.make_euicc_cert(eum_key_b, eum_b, kb.public_key(), other_eid)),
                 raw_key(kb))])
    expect_err(con, 'prov commit', 'EID differs from set 0')
    # a gap in the set numbers, a truncated certificate
    con.run('prov begin')
    P._put(con, 1, 'ci', der(ci))
    expect_err(con, 'prov commit', 'numbered from 0')
    stage(con, [(der(ci)[:-10], der(eum), der(good), raw_key(key))])
    expect_err(con, 'prov commit', 'CI certificate does not parse')
    con.run('prov abort')
    expect_err(con, 'prov commit', 'no provisioning in progress')
    expect_err(con, 'prov put 0 sk 0011', 'no provisioning in progress')
    print('ok: rejected: wrong key, broken chains, bad EID check digits, EIDs differing, gaps, bad DER')


def multi_ci(new_card, testdata, pki, eid, upp):
    """One EID under several CIs: the SGP.26 test sets (their keys are public)
    and a test PKI whose EUM may issue the SGP.26 EIN. SM-DP+s of either PKI
    authenticate the card, each through its own credential set."""
    sgp26 = os.path.join(HERE, '..', '..', 'certs', 'sgp26-v3.0')
    rd = lambda *p: open(os.path.join(*p), 'rb').read()  # noqa: E731
    P.pki_init(pki, ein=eid[:8])
    sets = []
    for tag in ('NIST', 'BRP'):
        sk = P.serialization.load_pem_private_key(rd(sgp26, 'SK_EUICC_ECDSA_%s.pem' % tag), None)
        sets.append((rd(sgp26, 'CERT_CI_ECDSA_%s.der' % tag), rd(sgp26, 'CERT_EUM_ECDSA_%s.der' % tag),
                     rd(sgp26, 'CERT_EUICC_ECDSA_%s.der' % tag), raw_key(sk)))
    for curve in ('nist', 'brp'):
        ci, eum, eum_key = P.load_pki(pki, curve)
        key = ec.generate_private_key(P.CURVES[curve][0]())
        euicc = P.make_euicc_cert(eum_key, eum, key.public_key(), eid)
        sets.append((P._der(ci), P._der(eum), P._der(euicc), raw_key(key)))
    card = new_card()
    card.reset()
    con = Con(card)
    stage(con, sets)
    out = con.run('prov commit')
    assert 'identity: provisioned' in out and ('EID ' + eid) in out, out
    assert get_eid(card) == eid
    skis = ci_lists(card)
    assert len(skis) == 4 and len(set(skis)) == 4, skis
    for dp in (E.SmDp(testdata, 'NIST'), E.SmDp(testdata, 'BRP'), E.SmDp(pki, 'NIST'), E.SmDp(pki, 'BRP')):
        (rt, rv), _ = E.download(card, dp, upp)
        assert rt == 0xA0, 'install failed: %s' % rv.hex()
        assert dp.eid.hex() == eid
        assert E.es10_result(card, E.tlv(0xBF33, E.tlv(0x5A, dp.iccid))) == b'\x00'
        assert E.handle_notifications(card, dp) == ['install', 'delete']
    card.cmd('FLUSH')
    card.close()
    card = new_card()
    card.reset()
    assert get_eid(card) == eid and sorted(ci_lists(card)) == sorted(skis)
    card.close()
    print('ok: one EID under 4 CIs (SGP.26 + a test PKI, both curves): every SM-DP+ downloads (persisted)')


def sgp26_eum(new_card, testdata, out_dir, sgp26_eid, upp):
    """flash_euicc.py's default: a random EID of its own, the key generated on the card,
    the eUICC certificates signed by the SGP.26 test EUM (its published key in
    certs/sgp26-v3.0). The SGP.26 SM-DP+ downloads to it on both curves."""
    import secrets
    card = new_card()
    card.reset()
    con = Con(card)
    eid = P.eid_complete('89049032' + ''.join(secrets.choice('0123456789') for _ in range(22)))
    assert eid != sgp26_eid
    _, out = P.issue(con, P.SGP26_DIR, eid, out_dir=out_dir)
    assert 'identity: provisioned' in out and ('EID ' + eid) in out, out
    assert get_eid(card) == eid
    assert os.path.exists(os.path.join(out_dir, 'CERT_EUICC_%s_NIST.der' % eid))
    for curve in ('NIST', 'BRP'):
        dp = E.SmDp(testdata, curve)
        (rt, rv), _ = E.download(card, dp, upp)
        assert rt == 0xA0, 'install failed: %s' % rv.hex()
        assert dp.eid.hex() == eid
        assert E.es10_result(card, E.tlv(0xBF33, E.tlv(0x5A, dp.iccid))) == b'\x00'
        assert E.handle_notifications(card, dp) == ['install', 'delete']
    out = con.run('prov default')
    assert get_eid(card) == sgp26_eid
    card.cmd('FLUSH')
    card.close()
    print('ok: random EID %s under the SGP.26 test EUM: the SGP.26 SM-DP+ downloads (NIST, BRP)' % eid)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('shell')
    ap.add_argument('testdata')
    ap.add_argument('--qemu', metavar='FLASH_IMAGE')
    args = ap.parse_args()
    os.environ.setdefault('EUICC_LOG', '0')
    os.environ['EUICC_MAC'] = MAC.hex()
    tmp = tempfile.mkdtemp(prefix='euicc_prov_')
    state, pki, other = (os.path.join(tmp, n) for n in ('state', 'pki', 'other'))
    os.makedirs(state)
    if args.qemu:
        flash, efuse = os.path.join(tmp, 'flash.bin'), os.path.join(tmp, 'efuse.bin')
        shutil.copy(args.qemu, flash)
        with open(efuse, 'wb') as f:
            f.write(bytes(1024))
        new_card = lambda: E.QemuCard(flash, efuse)  # noqa: E731
    else:
        new_card = lambda: E.Card(args.shell, state)  # noqa: E731
    upp = open(os.path.join(args.testdata, 'TS48v5_SAIP2.3_NoBERTLV.der'), 'rb').read()
    ok = False
    try:
        P.pki_init(pki)
        P.pki_init(other, ['nist'])
        card = new_card()
        card.reset()
        con = Con(card)
        out = con.run('id')
        assert any('SGP.26' in l for l in out), out
        mac = P.card_mac(con)
        if not args.qemu:
            assert mac == MAC, mac.hex()
        sgp26_eid = get_eid(card)
        assert sgp26_eid == '89049032123451234512345678901235'

        negative_tests(con, pki, other)
        assert get_eid(card) == sgp26_eid, 'a failed commit changed the identity'

        eid, out = P.issue(con, pki)
        assert eid == P.eid_from_mac(mac) and P.eid_valid(eid)
        ein = P.eum_ein(P.load_pki(pki, 'nist')[1])
        assert ein == P.DEFAULT_EIN and eid.startswith(ein), (ein, eid)   # as osmo-smdpp checks
        assert 'identity: provisioned' in out and ('EID ' + eid) in out, out
        assert get_eid(card) == eid
        skis = ci_lists(card)
        for c in ('nist', 'brp'):
            ci = P.load_pki(pki, c)[0]
            assert P._ski(ci).digest.hex() in skis
        print('ok: provisioned, EID %s from MAC %s, keys generated on the card' % (eid, mac.hex(':')))

        for curve in ('NIST', 'BRP'):
            dp = E.SmDp(pki, curve)
            (rt, rv), _ = E.download(card, dp, upp)
            assert rt == 0xA0, 'install failed: %s' % rv.hex()
            assert dp.eid.hex() == eid
            assert E.handle_notifications(card, dp) == ['install']
            if curve == 'NIST':
                expect_err(con, 'prov default', 'profiles are installed')
            assert E.es10_result(card, E.tlv(0xBF33, E.tlv(0x5A, dp.iccid))) == b'\x00'
            expect_err(con, 'prov default', 'notifications are pending')
            assert E.handle_notifications(card, dp) == ['delete']
            print('ok: download + install/delete notifications with the provisioned identity (%s)' % curve)
        # the SGP.26 CI is no longer offered, so the SGP.26 SM-DP+ cannot authenticate
        try:
            E.download(card, E.SmDp(args.testdata, 'NIST'), upp)
            accepted = True
        except AssertionError as e:
            assert 'does not support CI' in str(e), e
            accepted = False
        assert not accepted, 'the SGP.26 CI is still offered'
        assert sorted(ci_lists(card)) == sorted(skis)
        print('ok: only the provisioned CIs are offered')

        card.cmd('FLUSH')
        card.close()
        card = new_card()
        card.reset()
        con = Con(card)
        out = con.run('id')
        assert 'identity: provisioned' in out and ('EID ' + eid) in out, out
        assert get_eid(card) == eid
        print('ok: provisioned identity persisted across restart')

        out = con.run('prov default')
        assert any('SGP.26' in l for l in out), out
        assert get_eid(card) == sgp26_eid
        dp = E.SmDp(args.testdata, 'NIST')
        (rt, rv), _ = E.download(card, dp, upp)
        assert rt == 0xA0
        assert E.es10_result(card, E.tlv(0xBF33, E.tlv(0x5A, dp.iccid))) == b'\x00'
        assert E.handle_notifications(card, dp) == ['install', 'delete']
        card.cmd('FLUSH')
        card.close()
        card = new_card()
        card.reset()
        assert get_eid(card) == sgp26_eid
        card.close()
        print('ok: back to the SGP.26 identity (persisted); SGP.26 SM-DP+ works again')

        sgp26_eum(new_card, args.testdata, os.path.join(tmp, 'boards'), sgp26_eid, upp)
        multi_ci(new_card, args.testdata, os.path.join(tmp, 'multi'), sgp26_eid, upp)
        ok = True
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print('PROVISIONING PASSED' if ok else 'PROVISIONING FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
