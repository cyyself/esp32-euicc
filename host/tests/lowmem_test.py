#!/usr/bin/env python3
"""Profiles installed and switched within the internal RAM of a board without
PSRAM: the core's heap is held to a budget (the host library counts every
allocation, a growing realloc as a move: the worst case of a real heap), and
a download that does not fit fails cleanly.

The budget follows what such a board has left with BLE and USB running: some
66-70 KB beyond what is in use, fragmented (the largest free blocks 20-31 KB).
So each step may use HEADROOM bytes beyond what was in use before it, in blocks
of at most BLOCK bytes.

usage: lowmem_test.py host/euicc_shell.py host/testdata
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rsp_e2e as E  # noqa: E402

HEADROOM = 48 * 1024   # beyond what is in use before a step
BLOCK = 16 * 1024      # largest single allocation


def main():
    shell, td = sys.argv[1], sys.argv[2]
    state = tempfile.mkdtemp(prefix='euicc_lowmem_')
    card = None
    try:
        card = E.Card(shell, state)
        card.reset()
        dp = E.SmDp(td, 'NIST')

        def heap(limit=None, block=BLOCK):
            if limit is not None:
                card.cmd('HEAP %d %d' % (limit, block))
            return [int(x) for x in card.cmd('HEAP').split()]   # in use, peak, largest, failures

        def budget(headroom=HEADROOM):
            """allow headroom beyond what is in use now; returns what is in use"""
            cur = heap()[0]
            heap(cur + headroom)
            return cur

        def install(upp, variant):
            if variant:
                upp = E.make_aka_variant(upp, E.tlv(0x80, b'\x01') + E.tlv(0x81, b'\x00') + E.tlv(0x82, bytes(16)) +
                                         E.tlv(0x83, bytes(16)), variant)
            return E.download(card, dp, upp)[0]

        def enable(iccid):
            card.open_isdr()
            r = E.es10_result(card, E.tlv(0xBF31, E.tlv(0xA0, E.tlv(0x5A, iccid)) + E.tlv(0x81, b'\x00')))
            E.handle_notifications(card, dp)
            card.reset()
            return r

        v5 = open(os.path.join(td, 'TS48v5_SAIP2.3_NoBERTLV.der'), 'rb').read()
        v4 = open(os.path.join(td, 'TS48v4_SAIP2.3_BERTLV.der'), 'rb').read()
        steps = []
        # TS.48 v5 while the dummy profile is presented, enabled
        base = budget()
        rt, rv = install(v5, 0)
        assert rt == 0xA0, rv.hex()
        iccid_a = dp.iccid
        steps.append(('download (dummy shown)', base, heap()))
        base = budget()
        assert enable(iccid_a) == b'\x00'
        steps.append(('enable', base, heap()))
        # TS.48 v4 (BER-TLV files, a 34 KB file system) while v5 is enabled, then switched to
        base = budget()
        rt, rv = install(v4, 0x41)
        assert rt == 0xA0, rv.hex()
        iccid_b = dp.iccid
        steps.append(('download (a TS.48 profile enabled)', base, heap()))
        base = budget()
        assert enable(iccid_b) == b'\x00'
        steps.append(('switch', base, heap()))
        for label, base, (cur, peak, big, fails) in steps:
            assert peak - base <= HEADROOM and big <= BLOCK and fails == 0, (label, peak - base, big, fails)
            print('   %-36s %6d bytes beyond the %6d in use, largest block %6d' % (label, peak - base, base, big))
        print('ok: TS.48 profiles downloaded, enabled and switched within %d KB beyond what is in use '
              '(blocks up to %d KB)' % (HEADROOM // 1024, BLOCK // 1024))

        # too little left: the download fails as insufficientMemory, nothing stays allocated
        before = budget(24 * 1024)
        rt, rv = install(v5, 0x42)
        assert rt == 0xA1 and E.find(rv, 0x81)[0] == b'\x0a', rv.hex()   # installFailedDueToInsufficientMemory
        E.handle_notifications(card, dp)
        after = heap()[0]
        assert after == before, (before, after)
        # the enabled profile still works, and the profile list did not change
        aid = E.select_usim(card)
        imsi, sw = card.transmit(bytes.fromhex('00A40004026F07'))
        d, sw = card.transmit(bytes.fromhex('00B0000009'))
        assert sw == 0x9000 and len(d) == 9, hex(sw)
        card.open_isdr()
        assert len(E.list_profiles(card)) == 2
        # with the memory back, the same download goes through
        base = budget()
        rt, rv = install(v5, 0x43)
        assert rt == 0xA0, rv.hex()
        cur, peak, big, fails = heap()
        assert peak - base <= HEADROOM and big <= BLOCK and fails == 0, (peak - base, big, fails)
        print('ok: a download without enough memory fails cleanly (insufficient memory, no leak, the enabled '
              'profile unharmed), then succeeds')

        # images of earlier firmware (one blob "p<slot>f"): converted to chunks at start-up
        card.open_isdr()
        profiles = E.list_profiles(card)
        card.cmd('FLUSH')
        card.p.stdin.write('QUIT\n')
        card.p.stdin.flush()
        card.p.wait(timeout=10)
        card = None
        files = sorted(os.listdir(state))
        for slot in range(8):
            man = os.path.join(state, 'p%dF.bin' % slot)
            if not os.path.exists(man):
                continue
            gen = open(man, 'rb').read()[4]
            chunks = sorted(f for f in files if f.startswith('p%d%s' % (slot, 'AB'[gen])) and len(f) == 9)
            blob = b''.join(open(os.path.join(state, f), 'rb').read() for f in chunks)
            assert blob[:4] == b'UFS1', blob[:4]
            with open(os.path.join(state, 'p%df.bin' % slot), 'wb') as f:
                f.write(blob)
            for f in chunks + ['p%dF.bin' % slot]:
                os.remove(os.path.join(state, f))
        legacy = sorted(f for f in os.listdir(state) if len(f) == 7 and f[2] == 'f')
        assert len(legacy) == len(profiles) >= 2, (legacy, len(profiles))
        card = E.Card(shell, state)
        card.reset()
        left = sorted(f for f in os.listdir(state) if len(f) == 7 and f[2] == 'f')
        assert not left, left
        assert sorted(f for f in os.listdir(state) if len(f) == 7 and f[2] == 'F') == \
            ['p%dF.bin' % i for i in range(len(profiles))], os.listdir(state)
        card.open_isdr()
        assert E.list_profiles(card) == profiles
        E.select_usim(card)
        card.transmit(bytes.fromhex('00A40004026F07'))
        d, sw = card.transmit(bytes.fromhex('00B0000009'))
        assert sw == 0x9000 and len(d) == 9, hex(sw)
        print('ok: file systems stored as one blob by earlier firmware converted to chunks at start-up, '
              'the enabled profile working')

        # deleting a profile leaves nothing of its file system behind
        card.open_isdr()
        gone = [i for i, p in enumerate(profiles) if p.get('0x9f70') != b'\x01'][-1]
        assert gone == len(profiles) - 1   # the last slot: list index and slot stay the same below
        assert E.es10_result(card, E.tlv(0xBF33, E.tlv(0x5A, profiles[gone]['0x5a']))) == b'\x00'
        E.handle_notifications(card, dp)
        card.cmd('FLUSH')
        left = [f for f in os.listdir(state) if f.startswith('p%d' % gone) and f[2] in 'ABFf']
        assert not left, left
        profiles = E.list_profiles(card)
        print('ok: a deleted profile leaves no stored file system')

        # a damaged chunk of the enabled profile: refused (CRC), the dummy profile presented instead
        card.cmd('FLUSH')
        card.p.stdin.write('QUIT\n')
        card.p.stdin.flush()
        card.p.wait(timeout=10)
        card = None
        en = [i for i, p in enumerate(profiles) if p.get('0x9f70') == b'\x01'][0]
        man = open(os.path.join(state, 'p%dF.bin' % en), 'rb').read()
        ch = os.path.join(state, 'p%d%s01.bin' % (en, 'AB'[man[4]]))
        data = bytearray(open(ch, 'rb').read())
        data[100] ^= 0x40
        open(ch, 'wb').write(bytes(data))
        card = E.Card(shell, state)
        card.reset()
        card.transmit(bytes.fromhex('00A40004023F00'))
        d, sw = card.transmit(bytes.fromhex('00A40004022FE2'))
        assert sw == 0x9000 or sw >> 8 == 0x61, hex(sw)
        iccid, sw = card.transmit(bytes.fromhex('00B000000A'))
        assert sw == 0x9000 and iccid != bytes.fromhex(profiles[en]['0x5a'].hex()), iccid.hex()
        print('ok: a damaged stored chunk is refused (CRC): the dummy profile is presented, nothing crashes')
        print('LOWMEM PASSED')
        return 0
    finally:
        if card:
            try:
                card.p.stdin.write('QUIT\n')
                card.p.stdin.flush()
                card.p.wait(timeout=10)
            except Exception:
                pass
        shutil.rmtree(state, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
