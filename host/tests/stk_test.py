#!/usr/bin/env python3
"""SIM Toolkit menu: the phone's side of SET UP MENU, menu selection, SELECT
ITEM, GET INPUT, DISPLAY TEXT and REFRESH against the eUICC core.

  stk_test.py <euicc_shell.py> <testdata dir>
"""
import hashlib
import hmac
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
try:
    import rsp_e2e as E
except ImportError as e:  # pragma: no cover
    print('SKIP: %s' % e)
    sys.exit(77)

TP_FULL = bytes.fromhex('FFFFFFFF7F9F00DFFF00')


def stk_tlvs(b):
    """simple TLVs with one-byte tags (comprehension bit cleared)"""
    out = []
    i = 0
    while i < len(b):
        t = b[i] & 0x7F
        n = b[i + 1]
        o = 2
        if n == 0x81:
            n = b[i + 2]
            o = 3
        out.append((t, b[i + o:i + o + n]))
        i += o + n
    return out


def alpha(v):
    return v[1:].decode('utf-16-be') if v[:1] == b'\x80' else v.decode('ascii')


def text(v):
    return v[1:].decode('utf-16-be') if v[0] == 0x08 else v[1:].decode('ascii')


class Cmd:
    def __init__(self, d):
        assert d[0] == 0xD0, d.hex()
        body = d[3:] if d[1] == 0x81 else d[2:]
        self.tlvs = stk_tlvs(body)
        det = self.get(0x01)
        self.num, self.type, self.qual = det
        self.items = [(v[0], alpha(v[1:])) for t, v in self.tlvs if t == 0x0F and v]   # empty: null item

    def get(self, tag):
        for t, v in self.tlvs:
            if t == tag:
                return v
        return None

    def title(self):
        return alpha(self.get(0x05))

    def text(self):
        return text(self.get(0x0D))


def fetch(card, sw):
    assert sw >> 8 == 0x91, 'no proactive command pending: %04X' % sw
    d, sw2 = card.transmit(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
    assert sw2 == 0x9000, hex(sw2)
    return Cmd(d)


def terminal_response(card, cmd, result=0x00, extra=b''):
    tr = (bytes([0x81, 0x03, cmd.num, cmd.type, cmd.qual, 0x82, 0x02, 0x82, 0x81, 0x83, 0x01, result]) + extra)
    d, sw = card.transmit(bytes([0x80, 0x14, 0x00, 0x00, len(tr)]) + tr)
    return sw


def item(i):
    return bytes([0x90, 0x01, i])


def select_menu(card, i):
    env = bytes([0xD3, 0x07, 0x82, 0x02, 0x01, 0x81, 0x90, 0x01, i])
    d, sw = card.transmit(bytes([0x80, 0xC2, 0x00, 0x00, len(env)]) + env)
    return sw


def terminal_profile(card, tp=TP_FULL):
    d, sw = card.transmit(bytes([0x80, 0x10, 0x00, 0x00, len(tp)]) + tp)
    return sw


def menu_start(card):
    """reset + TERMINAL PROFILE + SET UP MENU, as a phone does"""
    card.reset()
    sw = terminal_profile(card)
    c = fetch(card, sw)
    assert c.type == 0x25 and c.title() == 'freeEUICC-HW', c.tlvs
    assert terminal_response(card, c) == 0x9000
    return c


def pack7(s):
    """GSM 7-bit packing (ASCII letters/digits are the same code points)"""
    bits = 0
    nbits = 0
    out = bytearray()
    for ch in s.encode():
        bits |= ch << nbits
        nbits += 7
        while nbits >= 8:
            out.append(bits & 0xFF)
            bits >>= 8
            nbits -= 8
    if nbits:
        if nbits == 1:                # 7 spare bits: pad with CR (TS 23.038)
            bits |= 0x0D << 1
        out.append(bits & 0xFF)
    return bytes(out)


def luhn(digits):
    s = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            d -= 9 if d > 9 else 0
        s += d
    return str((10 - s % 10) % 10)


def dummy_ids(mac):
    """ICCID / IMSI of the dummy profile: digits of HMAC-SHA256(key=MAC)"""
    h = hmac.new(mac, b'esp32-euicc dummy profile ICCID/IMSI', hashlib.sha256).digest()
    a, b = int.from_bytes(h[:8], 'big'), int.from_bytes(h[8:16], 'big')
    iccid = '89999' + ''.join(str(a // 10 ** i % 10) for i in range(13))
    return iccid + luhn(iccid), '00101' + ''.join(str(b // 10 ** i % 10) for i in range(10))


def read_ids(card):
    """(ICCID, IMSI) the phone reads, IMSI None without a USIM"""
    card.transmit(bytes.fromhex('00A40004023F00'))
    card.transmit(bytes.fromhex('00A40004022FE2'))
    d, sw = card.transmit(bytes.fromhex('00B000000A'))
    iccid = ''.join('%x%x' % (x & 15, x >> 4) for x in d).rstrip('f') if sw == 0x9000 else None
    d, sw = card.transmit(bytes.fromhex('00A40004022F00'))
    if sw == 0x9000:
        d, sw = card.transmit(bytes.fromhex('00B2010400'))
    if sw != 0x9000 or not d or d[0] != 0x61:
        return iccid, None                 # no application in EF.DIR
    E.select_usim(card)
    card.transmit(bytes.fromhex('00A40004026F07'))
    d, sw = card.transmit(bytes.fromhex('00B0000009'))
    digits = ''.join('%x%x' % (x & 15, x >> 4) for x in d[1:1 + d[0]])
    return iccid, digits[1:].rstrip('f')


def ble_state(card):
    return {l.split(' ', 1)[0]: l.split(' ', 1)[1] for l in card.console('ble')}


def ble_dialog(card, choice, answer=None, result=0x00):
    """Bluetooth -> choice; returns the command that follows"""
    c = fetch(card, select_menu(card, 2))
    assert c.type == 0x24, c.type
    sw = terminal_response(card, c, result, item(choice))
    if answer is None:
        return fetch(card, sw) if sw >> 8 == 0x91 else None
    g = fetch(card, sw)
    assert g.type == 0x23, g.type
    return fetch(card, terminal_response(card, g, 0x00, answer))


def main():
    shell, testdata = sys.argv[1], sys.argv[2]
    state = tempfile.mkdtemp(prefix='euicc_stk_')
    ok = False
    try:
        card = E.Card(shell, state)

        # without a TERMINAL PROFILE there is no menu; a terminal without SET UP MENU gets none
        card.reset()
        assert terminal_profile(card, bytes(10)) == 0x9000
        print('ok: no menu for a terminal without SET UP MENU / SELECT ITEM')

        menu = menu_start(card)
        assert menu.items == [(1, 'Switch profile'), (2, 'Bluetooth')], menu.items
        print('ok: SET UP MENU after TERMINAL PROFILE:', menu.items)

        c = fetch(card, select_menu(card, 1))
        assert c.type == 0x21 and c.text().startswith('No profiles installed'), (c.type, c.tlvs)
        assert terminal_response(card, c) == 0x9000
        print('ok: no profiles -> DISPLAY TEXT')

        # no profile: the dummy profile, a USIM with ICCID / IMSI from the MAC
        st = dict(l.split(' ', 1) for l in card.console('stk'))
        mac = bytes.fromhex([l for l in card.console('id') if l.startswith('MAC ')][0][4:].replace(':', ''))
        iccid, imsi = dummy_ids(mac)
        assert st['dummy'].startswith('presented') and st['dummy-iccid'] == iccid and st['dummy-imsi'] == imsi, st
        assert iccid.startswith('89999') and len(iccid) == 19 and imsi.startswith('00101') and len(imsi) == 15
        card.reset()
        assert read_ids(card) == (iccid, imsi), (read_ids(card), iccid, imsi)
        k = hashlib.sha256(b'esp32-euicc dummy profile: K').digest()[:16]
        opc = hashlib.sha256(b'esp32-euicc dummy profile: OPc').digest()[:16]
        rand, sqn, amf = os.urandom(16), (1 << 5).to_bytes(6, 'big'), b'\x80\x00'
        m = E.milenage(k, opc, rand, sqn, amf)
        d, sw = E.authenticate(card, rand, bytes(a ^ b for a, b in zip(sqn, m['ak'])) + amf + m['mac_a'])
        assert sw == 0x9000 and d[0] == 0xDB and d[2:2 + d[1]] == m['res'][:d[1]], (hex(sw), d.hex())
        card.open_isdr()
        assert E.list_profiles(card) == []          # not an installed profile
        print('ok: dummy profile: USIM, ICCID %s / IMSI %s from the MAC, AUTHENTICATE, not listed' % (iccid, imsi))

        # two profiles: A enabled, B with a nickname
        upp_a = open(os.path.join(testdata, 'TS48v5_SAIP2.3_NoBERTLV.der'), 'rb').read()
        upp_b = E.make_milenage_variant(upp_a, bytes(16), bytes(16))
        dp = E.SmDp(testdata, 'NIST')
        iccids = []
        for upp in (upp_a, upp_b):
            (rt, rv), _ = E.download(card, dp, upp)
            assert rt == 0xA0, rv.hex()
            iccids.append(dp.iccid)
        ia, ib = iccids
        assert E.es10_result(card, E.tlv(0xBF29, E.tlv(0x5A, ib) + E.tlv(0x90, 'Röntgen ✓'.encode()))) == b'\x00'
        assert E.es10_result(card, E.tlv(0xBF31, E.tlv(0xA0, E.tlv(0x5A, ia)) + E.tlv(0x81, b'\x00'))) == b'\x00'
        E.handle_notifications(card, dp)

        menu_start(card)
        c = fetch(card, select_menu(card, 1))
        assert c.type == 0x24 and c.title() == 'Switch profile', c.tlvs
        assert c.items == [(1, '* TS.48 test'), (2, 'Röntgen ✓'), (3, 'No profile')], c.items
        assert c.get(0x10) == b'\x01', 'default item: the enabled profile'
        print('ok: SELECT ITEM with the profiles:', c.items)

        # the enabled one again: nothing changes
        d = fetch(card, terminal_response(card, c, 0x00, item(1)))
        assert d.type == 0x21 and 'already in use' in d.text(), d.text()
        assert terminal_response(card, d) == 0x9000

        # back out: nothing follows
        c = fetch(card, select_menu(card, 1))
        assert terminal_response(card, c, 0x11) == 0x9000
        print('ok: selecting the enabled profile / backward move')

        # switch to B: REFRESH (UICC reset), then B after the reset
        c = fetch(card, select_menu(card, 1))
        r = fetch(card, terminal_response(card, c, 0x00, item(2)))
        assert r.type == 0x01 and r.qual == 0x04, (r.type, r.qual)
        assert terminal_response(card, r) == 0x9000
        card.open_isdr()
        assert [p['0x9f70'] for p in E.list_profiles(card)] == [b'\x00', b'\x01']
        assert E.handle_notifications(card, dp) == ['disable', 'enable']
        menu_start(card)
        card.transmit(bytes.fromhex('00A40004022FE2'))
        d, sw = card.transmit(bytes.fromhex('00B000000A'))
        assert sw == 0x9000 and d == ib, d.hex()
        print('ok: profile switched with REFRESH; the card presents B after the reset')

        # "No profile": B is disabled with a REFRESH, the dummy follows; and back to B
        c = fetch(card, select_menu(card, 1))
        assert c.items[-1] == (3, 'No profile') and c.get(0x10) == b'\x02', (c.items, c.get(0x10))
        r = fetch(card, terminal_response(card, c, 0x00, item(3)))
        assert r.type == 0x01 and r.qual == 0x04, (r.type, r.qual)
        assert terminal_response(card, r) == 0x9000
        card.open_isdr()
        assert [p['0x9f70'] for p in E.list_profiles(card)] == [b'\x00', b'\x00']
        assert E.handle_notifications(card, dp) == ['disable']
        menu_start(card)
        assert read_ids(card) == (iccid, imsi), read_ids(card)
        c = fetch(card, select_menu(card, 1))
        assert c.items == [(1, 'TS.48 test'), (2, 'Röntgen ✓'), (3, '* No profile')], c.items
        assert c.get(0x10) == b'\x03'
        d = fetch(card, terminal_response(card, c, 0x00, item(3)))
        assert d.type == 0x21 and 'already' in d.text(), d.text()
        terminal_response(card, d)
        c = fetch(card, select_menu(card, 1))
        r = fetch(card, terminal_response(card, c, 0x00, item(2)))
        assert r.type == 0x01 and terminal_response(card, r) == 0x9000
        card.open_isdr()
        assert E.handle_notifications(card, dp) == ['enable']
        menu_start(card)
        assert read_ids(card)[0] == ''.join('%x%x' % (x & 15, x >> 4) for x in ib).rstrip('f')
        print('ok: "No profile" disables the profile (REFRESH, dummy presented), and back')

        # Bluetooth: off and on again (BLE-eSIM; the host simulator defaults to 9eSIM)
        card.console('ble protocol linklan')
        c = fetch(card, select_menu(card, 2))
        assert c.title() == 'Bluetooth: on' and c.items[0] == (1, 'Turn Bluetooth off'), c.items
        assert [i for i, _ in c.items] == [1, 2, 3, 4, 5, 6] and c.items[5] == (6, 'Protocols: BLE-eSIM'), c.items
        d = fetch(card, terminal_response(card, c, 0x00, item(1)))
        assert d.type == 0x21 and d.text().startswith('Bluetooth is off.'), d.text()
        assert terminal_response(card, d) == 0x9000
        assert ble_state(card)['state'] == 'off'
        c = fetch(card, select_menu(card, 2))
        assert c.title() == 'Bluetooth: off' and c.items[0] == (1, 'Turn Bluetooth on'), c.items
        assert terminal_response(card, c, 0x10) == 0x9000   # session ended by the user
        print('ok: Bluetooth turned off; the menu shows it')

        # still off after a restart (stored)
        card.cmd('FLUSH')
        card.close()
        card = E.Card(shell, state)
        assert ble_state(card)['state'] == 'off'
        menu_start(card)
        d = ble_dialog(card, 1)
        assert 'Bluetooth is on.' in d.text() and ble_state(card)['state'] == 'on'
        terminal_response(card, d)
        print('ok: the setting survives a restart; turned on again')

        # show name and password
        st = ble_state(card)
        d = ble_dialog(card, 2)
        assert d.qual == 0x80 and d.get(0x02) == b'\x81\x02'   # to the display, wait for the user
        assert ('Name: %s' % st['name'].split(' ')[0]) in d.text() and ('Password: %s' % st['password'].split(' ')[0]) in d.text(), d.text()
        terminal_response(card, d)
        print('ok: name and password shown:', d.text().replace('\n', ' | '))

        # set a password: 8-bit, 7-bit packed and UCS-2 answers
        c = fetch(card, select_menu(card, 2))
        g = fetch(card, terminal_response(card, c, 0x00, item(3)))
        assert g.type == 0x23 and g.qual == 0x01 and g.get(0x11) == bytes([4, 32]), g.tlvs
        d = fetch(card, terminal_response(card, g, 0x00, bytes([0x8D, 9, 0x04]) + b'abc12345'))
        assert d.text().startswith('Password set.') and ble_state(card)['password'] == 'abc12345', d.text()
        terminal_response(card, d)
        d = ble_dialog(card, 3, bytes([0x8D, 1 + len(pack7('Zz98765'))]) + b'\x00' + pack7('Zz98765'))
        assert ble_state(card)['password'] == 'Zz98765', ble_state(card)
        terminal_response(card, d)
        # GSM characters outside ASCII-identical ones: '@' (00), '$' (02), '_' (11), and
        # '^' via the escape table (1B 14); a 7-character packed answer ending in '@'
        d = ble_dialog(card, 3, bytes([0x8D, 1 + 9, 0x04]) + bytes([0x00, 0x02, 0x11, 0x1B, 0x14]) + b'a1b2')
        assert ble_state(card)['password'] == '@$_^a1b2', ble_state(card)
        terminal_response(card, d)
        septets = [ord(ch) for ch in 'abcdef'] + [0x00]          # 'abcdef@'
        bits, nb, raw = 0, 0, bytearray()
        for c7 in septets:
            bits |= c7 << nb
            nb += 7
            while nb >= 8:
                raw.append(bits & 0xFF)
                bits >>= 8
                nb -= 8
        if nb:
            if nb == 1:
                bits |= 0x0D << 1                                 # 7 spare bits: CR (TS 23.038)
            raw.append(bits & 0xFF)
        d = ble_dialog(card, 3, bytes([0x8D, 1 + len(raw), 0x00]) + bytes(raw))
        assert ble_state(card)['password'] == 'abcdef@', ble_state(card)
        terminal_response(card, d)
        u = 'Pass-2026'.encode('utf-16-be')
        d = ble_dialog(card, 3, bytes([0x8D, 1 + len(u), 0x08]) + u)
        assert ble_state(card)['password'] == 'Pass-2026', ble_state(card)
        terminal_response(card, d)
        print('ok: password set via GET INPUT (8-bit, 7-bit packed, UCS-2)')

        # refused: too short, a space, non-ASCII; the password stays
        for bad in (bytes([0x8D, 4, 0x04]) + b'abc', bytes([0x8D, 9, 0x04]) + b'abc 1234',
                    bytes([0x8D, 5, 0x08]) + 'éé'.encode('utf-16-be')):
            d = ble_dialog(card, 3, bad)
            assert d.type == 0x21 and d.text().startswith('Not set'), d.text()
            terminal_response(card, d)
        assert ble_state(card)['password'] == 'Pass-2026'
        # GET INPUT cancelled
        c = fetch(card, select_menu(card, 2))
        g = fetch(card, terminal_response(card, c, 0x00, item(3)))
        assert terminal_response(card, g, 0x10) == 0x9000 and ble_state(card)['password'] == 'Pass-2026'
        print('ok: bad passwords refused, cancel keeps the password')

        # new random password
        d = ble_dialog(card, 4)
        pw = ble_state(card)['password']
        assert len(pw) == 8 and pw.isdigit() and ('Password: %s' % pw) in d.text(), (pw, d.text())
        terminal_response(card, d)
        print('ok: random password', pw)

        # transmit power: the lowest by default; the menu and the console set it
        assert ble_state(card)['txpower'] == '-24 dBm (default)', ble_state(card)
        c = fetch(card, select_menu(card, 2))
        assert c.items[4] == (5, 'Transmit power: -24 dBm'), c.items
        t = fetch(card, terminal_response(card, c, 0x00, item(5)))
        assert t.type == 0x24 and t.title() == 'Transmit power' and t.get(0x10) == b'\x01', t.tlvs
        levels = [x for _, x in t.items[1:]]
        assert t.items[0] == (1, 'Default (-24 dBm)') and len(levels) == 16, t.items
        assert levels[0] == '-24 dBm' and '0 dBm' in levels and levels[-1] == '+20 dBm', levels
        d = fetch(card, terminal_response(card, t, 0x00, item(2 + levels.index('-12 dBm'))))
        assert d.text() == 'Transmit power: -12 dBm.', d.text()
        terminal_response(card, d)
        assert ble_state(card)['txpower'] == '-12 dBm'
        c = fetch(card, select_menu(card, 2))
        t = fetch(card, terminal_response(card, c, 0x00, item(5)))
        assert t.get(0x10) == bytes([2 + levels.index('-12 dBm')])    # the current one preselected
        d = fetch(card, terminal_response(card, t, 0x00, item(1)))
        assert d.text() == 'Transmit power: -24 dBm (default).', d.text()
        terminal_response(card, d)
        assert ble_state(card)['txpower'] == '-24 dBm (default)'
        for bad in ('5', '21', 'x', '9999999999'):
            try:
                card.console('ble txpower ' + bad)
                raise AssertionError('txpower %s accepted' % bad)
            except E.ConsoleError as e:
                assert 'one of -24 -21' in str(e), e
        card.console('ble txpower 20')
        assert ble_state(card)['txpower'] == '+20 dBm'
        card.console('ble txpower -12')          # kept: checked after the restart below
        d = ble_dialog(card, 2)
        assert 'Transmit power: -12 dBm' in d.text(), d.text()
        terminal_response(card, d)
        print('ok: transmit power from the menu (17 choices, current preselected) and "ble txpower"')

        # protocols: "* " marks the advertised ones, the primary preselected; choosing one adds or removes it
        def protocols_menu():
            c = fetch(card, select_menu(card, 2))
            t = fetch(card, terminal_response(card, c, 0x00, item(6)))
            assert t.type == 0x24 and t.title() == 'Bluetooth protocols' and len(t.items) == 5, t.items
            return t

        def choose(i):
            d = fetch(card, terminal_response(card, protocols_menu(), 0x00, item(i)))
            terminal_response(card, d)
            return d.text()

        t = protocols_menu()
        assert t.items == [(1, '9eSIM'), (2, '* BLE-eSIM'), (3, 'ESTKme (no password)'),
                           (4, 'ESTKme RED (no password)'), (5, 'BeeSIM (no password)')], t.items
        assert t.get(0x10) == b'\x02', t.tlvs                        # the primary
        terminal_response(card, t, 0x10)                             # back
        x = choose(4)
        assert x.startswith('ESTKme RED on, as ESTKme RED freeEUICC-') and 'no password' in x, x
        assert ble_state(card)['protocol'] == 'linklan,estkred', ble_state(card)
        x = choose(1)
        assert x.startswith('9eSIM on, as 9eSIM') and 'no password' not in x, x
        assert choose(5).startswith('BeeSIM on')
        assert ble_state(card)['protocol'] == 'linklan,estkred,9esim,beesim', ble_state(card)
        assert 'at most 4' in choose(3), 'a fifth protocol accepted'
        x = choose(2)                                                # the primary off: the next one is
        assert x == 'BLE-eSIM off.', x
        assert choose(3).startswith('ESTKme on')
        assert ble_state(card)['protocol'] == 'estkred,9esim,beesim,estk', ble_state(card)
        for i in (4, 1, 5):
            choose(i)
        assert ble_state(card)['protocol'] == 'estk', ble_state(card)
        assert 'at least one' in choose(3)
        c = fetch(card, select_menu(card, 2))
        assert c.items[-1] == (6, 'Protocols: ESTKme') and [i for i, _ in c.items] == [1, 2, 5, 6], c.items
        terminal_response(card, c, 0x10)
        assert choose(2).startswith('BLE-eSIM on') and choose(3) == 'ESTKme off.'
        assert ble_state(card)['protocol'] == 'linklan', ble_state(card)
        print('ok: protocols from the menu: added (no-password warning), removed, at most 4, at least one')

        # 9eSIM protocol: 6 hex digits
        card.console('ble password -')
        card.console('ble protocol 9esim')
        c = fetch(card, select_menu(card, 2))
        g = fetch(card, terminal_response(card, c, 0x00, item(3)))
        assert g.get(0x11) == bytes([6, 6])
        d = fetch(card, terminal_response(card, g, 0x00, bytes([0x8D, 7, 0x04]) + b'a1b2c3'))
        assert ble_state(card)['password'] == 'A1B2C3', ble_state(card)
        terminal_response(card, d)
        d = ble_dialog(card, 4)
        pw = ble_state(card)['password']
        assert len(pw) == 6 and all(ch in '0123456789ABCDEF' for ch in pw)
        terminal_response(card, d)
        card.console('ble password -')
        card.console('ble protocol linklan')
        print('ok: 9eSIM passwords (6 hex digits)')

        # a stale TERMINAL RESPONSE (other command number) is ignored
        c = fetch(card, select_menu(card, 2))
        c.num ^= 0x40
        assert terminal_response(card, c, 0x00, item(1)) == 0x9000
        assert ble_state(card)['state'] == 'on'
        c.num ^= 0x40                                       # ... and the real response still counts
        d = fetch(card, terminal_response(card, c, 0x00, item(1)))
        assert d.type == 0x21 and d.text().startswith('Bluetooth is off'), d.text()
        terminal_response(card, d)
        card.console('ble on')
        print('ok: stale terminal response ignored, the real one afterwards processed')

        # console: ble on/off
        assert card.console('ble off')[0] == 'state off'
        assert card.console('ble on')[0] == 'state on'
        print('ok: console "ble on/off"')

        # a settings record of exactly 12 bytes (BLE-eSIM, 5-character password, off)
        # is the current format, not the old 12-byte one: it survives a restart
        card.console('ble protocol linklan')
        card.console('ble password abcde')
        card.console('ble off')
        card.console('ble txpower -')
        card.cmd('FLUSH')
        card.close()
        card = E.Card(shell, state)
        st = ble_state(card)
        assert st['password'] == 'abcde' and st['state'] == 'off', st
        card.console('ble on')
        card.console('ble password -')
        card.console('ble txpower -12')                   # as before this check
        menu_start(card)                                  # the phone's session again
        print('ok: a 12-byte settings record is read as the current format')

        # console: stk off while the phone shows the menu -> SET UP MENU with a
        # null item at its next poll (removes the menu); stk on -> the menu again
        st = card.console('stk')
        assert st[:2] == ['menu on', 'items "Switch profile" "Bluetooth"'] and st[2] == 'dummy on (presented while no profile is enabled)', st
        assert card.console('stk off')[0] == 'menu off'
        d, sw = card.transmit(bytes.fromhex('80F2000C00'))   # STATUS poll
        c = fetch(card, sw)
        assert c.type == 0x25 and (0x0F, b'') in c.tlvs and c.items == [], c.tlvs
        assert terminal_response(card, c) == 0x9000
        assert select_menu(card, 2) == 0x9000                # a stale selection does nothing
        card.reset()
        assert terminal_profile(card) == 0x9000               # no menu after a reset
        card.cmd('FLUSH')
        card.close()
        card = E.Card(shell, state)
        assert card.console('stk')[0] == 'menu off'          # stored
        assert ble_state(card)['txpower'] == '-12 dBm'        # stored
        card.reset()
        assert terminal_profile(card) == 0x9000
        assert card.console('stk on')[0] == 'menu on'
        d, sw = card.transmit(bytes.fromhex('80F2000C00'))
        c = fetch(card, sw)
        assert c.type == 0x25 and c.items == [(1, 'Switch profile'), (2, 'Bluetooth')], c.items
        assert terminal_response(card, c) == 0x9000
        try:
            card.console('stk maybe')
            raise AssertionError('bad argument accepted')
        except E.ConsoleError:
            pass
        print('ok: console "stk off/on": menu removed and restored live, setting stored')

        # every profile disabled: the dummy again; "stk off" removes it with a REFRESH, "stk on" brings it back
        card.open_isdr()
        assert E.es10_result(card, E.tlv(0xBF32, E.tlv(0xA0, E.tlv(0x5A, ib)) + E.tlv(0x81, b'\x00'))) == b'\x00'
        card.reset()
        assert read_ids(card) == (iccid, imsi)
        menu_start(card)
        assert card.console('stk off')[0] == 'menu off'
        d, sw = card.transmit(bytes.fromhex('80F2000C00'))
        r = fetch(card, sw)
        assert r.type == 0x01 and r.qual == 0x04, (r.type, r.qual)       # REFRESH: UICC reset
        assert terminal_response(card, r) == 0x9000
        card.reset()
        assert read_ids(card)[1] is None, read_ids(card)                 # no USIM: the empty card
        assert terminal_profile(card) == 0x9000
        card.console('stk on')
        d, sw = card.transmit(bytes.fromhex('80F2000C00'))
        r = fetch(card, sw)
        assert r.type == 0x01 and terminal_response(card, r) == 0x9000
        menu_start(card)
        assert read_ids(card) == (iccid, imsi)
        print('ok: dummy profile back when all profiles are disabled; removed/restored with "stk off/on"')
        card.close()
        ok = True
    finally:
        if ok:
            shutil.rmtree(state, ignore_errors=True)
        else:
            print('state kept in', state)
    print('STK TEST PASSED')
    return 0


if __name__ == '__main__':
    sys.exit(main())
