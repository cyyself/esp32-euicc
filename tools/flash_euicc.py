#!/usr/bin/env python3
"""Flash an ESP32-S3 or ESP32-C6 with the esp32-euicc firmware and give it its
own identity.

  tools/flash_euicc.py -p /dev/ttyUSB0                  # ESP32-S3
  tools/flash_euicc.py -p /dev/ttyUSB0 --chip esp32c6   # ESP32-C6

1. erases the eUICC state and the system NVS (not phy_init; --keep-data skips this),
   and the card data where the board's own partition table has it, if the new layout
   has it elsewhere (its keys would stay behind outside the new table),
2. flashes bootloader, partition table and app (firmware/esp32/mkimage.sh: bootloader.bin,
   partitions.bin, esp32-euicc-fw.bin in firmware/esp32/<chip>/target/<Rust target>/release,
   or the directory given with --build),
3. issues a random EID (89049032...): key generated on the card, eUICC certificates
   signed by the GSMA SGP.26 test EUM (certs/sgp26-v3.0: its key is published with
   SGP.26), so the board chains to the SGP.26 test CI that every SGP.26 test SM-DP+
   trusts, with an EID and a key of its own,
4. sets a random BLE password for each advertised BLE protocol that has one
   (9eSIM, BLE-eSIM; ESTKme, ESTKme RED and BeeSIM have none),
5. prints and saves the result (~/.esp32-euicc/boards/<EID>.json).

--keep-data keeps the board as it is: nothing erased (a board whose card data sits
elsewhere in the new layout, standard or large-app, gets it moved there, and its old
place erased; a board whose partition table has no card data is refused), its BLE passwords stay
(unless --password is given), and so does its identity (unless --eid /
--eid-from-mac / --sgp26 is given; replacing an identity the board was given
needs --replace-identity: its key exists only on the board).  The board's record
is updated, not replaced.

--sgp26 gives the board the built-in SGP.26 test identity instead: the SGP.26
EID and the key published with SGP.26, the same on every board.  --pki DIR signs with the EUM of your own PKI (tools/euicc_prov.py
pki-init; never created here): such a board only works with an SM-DP+ that trusts
that PKI (osmo-smdpp: copy DIR/certs to pysim/smdpp-data/<name>, start it with
-c <name>); its records go to DIR/boards.

Needs esptool, pyserial and cryptography (pip install esptool pyserial cryptography).
Use the board's console port: on the ESP32-S3 its USB-UART port (UART0; the native
USB port is the card reader), on the ESP32-C6 its own USB port (USB Serial/JTAG).
"""
import argparse
import datetime
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import euicc_prov as P  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def data_partitions(table_bin):
    """(label, offset, size) of the data partitions in an ESP-IDF partition table"""
    out = []
    data = open(table_bin, 'rb').read()
    for o in range(0, len(data) - 31, 32):
        magic, ptype, _, off, size = struct.unpack_from('<HBBII', data, o)
        if magic != 0x50AA:   # 0xEBEB = MD5 entry, 0xFFFF = end
            break
        label = data[o + 12:o + 28].split(b'\0')[0].decode()
        if ptype == 1:
            out.append((label, off, size))
    return out


# the chips with a board build: their Rust target (firmware/esp32/<chip>/.cargo/config.toml)
CHIPS = {'esp32s3': 'xtensa-esp32s3-espidf', 'esp32c6': 'riscv32imac-esp-espidf'}
# their chip ID in an image header (ESP-IDF esp_chip_id_t)
CHIP_IDS = {'esp32s3': 9, 'esp32c6': 13}


def image_chip_id(path):
    """the chip ID of an ESP image (header: magic 0xE9, the chip ID at offset 12), None if
    the file is no ESP image"""
    with open(path, 'rb') as f:
        header = f.read(16)
    if len(header) < 16 or header[0] != 0xE9:
        return None
    return int.from_bytes(header[12:14], 'little')


def release_build(chip):
    """the release build of a chip folder (firmware/esp32/mkimage.sh writes the images there)"""
    return os.path.join(HERE, '..', 'firmware', 'esp32', chip, 'target', CHIPS[chip], 'release')

FILES = (('0x0', 'bootloader.bin'), ('0x8000', 'partitions.bin'), ('0x10000', 'esp32-euicc-fw.bin'))


def partition(table, label):
    """(offset, size) of partition `label` in an ESP-IDF partition table (its bytes), None
    if it has none (or the bytes are no table, e.g. a blank board)"""
    for o in range(0, len(table) - 31, 32):
        magic, _, _, off, size = struct.unpack_from('<HBBII', table, o)
        if magic != 0x50AA:
            break
        if table[o + 12:o + 28].split(b'\0')[0] == label.encode():
            return off, size
    return None


def app_partition(table_bin):
    """(offset, size) of the first app partition (the factory app)"""
    data = open(table_bin, 'rb').read()
    for o in range(0, len(data) - 31, 32):
        magic, ptype, subtype, off, size = struct.unpack_from('<HBBII', data, o)
        if magic != 0x50AA:
            break
        if ptype == 0:
            return off, size
    return None


def esptool(chip, port, baud, *args):
    cmd = [sys.executable, '-m', 'esptool', '-p', port, '--chip', chip, '-b', str(baud)] + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        sys.stderr.write(r.stdout[-2000:] + r.stderr[-2000:])
        raise SystemExit('esptool failed: %s' % ' '.join(args[:3]))
    return r.stdout


def wait_console(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            con = P.SerialConsole(port)
        except Exception:
            time.sleep(0.5)
            continue
        try:
            con.run('id', timeout=3)
            return con
        except (P.ConsoleError, OSError):  # OSError (pyserial's too): the USB port dropped
            try:
                con.close()
            except OSError:
                pass
            time.sleep(0.5)
    raise SystemExit('no answer on the console of %s (the S3: its USB-UART port; the C6: its USB port)' % port)


def random_eid(ein):
    return P.eid_complete(ein + ''.join(secrets.choice('0123456789') for _ in range(30 - len(ein))))


BLE_LABEL = {'9esim': '9eSIM', 'linklan': 'BLE-eSIM', 'estk': 'ESTKme', 'estkred': 'ESTKme RED', 'beesim': 'BeeSIM'}


def ble_value(v):
    """a "ble" console value without its note ("(default, ...)", "(... has no authentication ...)")"""
    return re.sub(r' \((default|[^()]* has no authentication)[^()]*\)$', '', v)


def random_password(protocol):
    if protocol == '9esim':   # the 9eSIM protocol: 6 hex digits
        return '%06X' % secrets.randbelow(1 << 24)
    return '%08d' % secrets.randbelow(10 ** 8)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('-p', '--port', required=True, help='console port of the board (S3: USB-UART; C6: its USB port), e.g. /dev/ttyUSB0')
    ap.add_argument('--chip', choices=sorted(CHIPS), default='esp32s3', help='the board\'s chip (default esp32s3)')
    ap.add_argument('--build',
                    help='directory with bootloader.bin, partitions.bin and esp32-euicc-fw.bin '
                         '(default: the chip\'s release build, firmware/esp32/mkimage.sh <chip>)')
    ap.add_argument('--pki', default=P.SGP26_DIR,
                    help='the EUM that signs the board\'s certificate: a directory from euicc_prov.py pki-init '
                         '(default: the SGP.26 test EUM, certs/sgp26-v3.0)')
    ap.add_argument('-b', '--baud', type=int, default=460800)
    ap.add_argument('--keep-data', action='store_true', help='do not erase the eUICC state')
    ap.add_argument('--no-flash', action='store_true', help='only provision an already flashed board')
    g = ap.add_mutually_exclusive_group()
    g.add_argument('--sgp26', action='store_true',
                   help='the built-in SGP.26 test identity (one EID for every board) instead of an EID of its own')
    g.add_argument('--eid', help='this EID instead of a random one')
    g.add_argument('--eid-from-mac', action='store_true', help='EID = EIN + MAC instead of random')
    ap.add_argument('--password', help='this BLE password instead of a random one '
                    '(BLE-eSIM: 4 to 32 printable characters, no spaces; 9eSIM: 6 hex digits)')
    ap.add_argument('--replace-identity', action='store_true',
                    help='with --keep-data or --no-flash: allow replacing an identity the board was given')
    a = ap.parse_args()

    # the arguments, before anything is erased or flashed
    if a.password and not re.fullmatch(r'[!-~]{4,32}', a.password):
        raise SystemExit('--password: 4 to 32 printable characters without spaces (BLE-eSIM), '
                         'or 6 hex digits (9eSIM)')
    if a.eid and not P.eid_valid(a.eid):
        raise SystemExit('--eid: not a valid EID (32 digits, ISO 7064 MOD 97-10 check digits)')
    own_pki = not P.is_sgp26(a.pki)
    if not a.sgp26:
        if not P.pki_curves(a.pki):
            raise SystemExit('--pki %s: no EUM key there (SK_EUM_ECDSA_NIST.pem / _BRP.pem; a PKI of your own: '
                             'tools/euicc_prov.py pki-init)' % a.pki)
        ein = P.eum_ein(P.load_pki(a.pki, P.pki_curves(a.pki)[0])[1])
        if a.eid and ein and not a.eid.startswith(ein):
            raise SystemExit('--eid: the EUM of %s only issues EIDs starting with %s' % (a.pki, ein))
    records = os.path.join(a.pki, 'boards') if own_pki else P.BOARDS_DIR

    build = os.path.abspath(a.build or release_build(a.chip))
    if not a.no_flash:
        # everything checked before anything is erased
        missing = [f for _, f in FILES if not os.path.exists(os.path.join(build, f))]
        if missing:
            raise SystemExit('%s: %s not found (build the firmware, then firmware/esp32/mkimage.sh)'
                             % (build, ', '.join(missing)))
        # images of another chip would be refused only after the erase below
        for name in ('bootloader.bin', 'esp32-euicc-fw.bin'):
            chip_id = image_chip_id(os.path.join(build, name))
            if chip_id != CHIP_IDS[a.chip]:
                raise SystemExit('%s: %s is not an image for the %s (chip ID %s, expected %d): '
                                 'check --chip and --build' % (build, name, a.chip, chip_id, CHIP_IDS[a.chip]))
        table = os.path.join(build, 'partitions.bin')
        app = os.path.join(build, 'esp32-euicc-fw.bin')
        part = app_partition(table)
        if not part:
            raise SystemExit('%s: no app partition' % table)
        files = [(hex(part[0]) if f == 'esp32-euicc-fw.bin' else off, f) for off, f in FILES]
        write = ['write_flash'] + [x for off, f in files for x in (off, os.path.join(build, f))]
        lim = part[1]
        if os.path.getsize(app) > lim:
            raise SystemExit('%s is %d bytes, the app partition %d: it would overwrite the data after it'
                             % (app, os.path.getsize(app), lim))
        moved = None
        # where the board has its card data (its partition table), and where the new layout has it
        new = partition(open(table, 'rb').read(), 'euicc')
        if not new:
            raise SystemExit('%s: no "euicc" partition' % table)
        fd, board_table = tempfile.mkstemp(prefix='partitions-', suffix='.bin')
        os.close(fd)
        esptool(a.chip, a.port, a.baud, '--after', 'no_reset', 'read_flash', '0x8000', '0xC00', board_table)
        board_bytes = open(board_table, 'rb').read()
        os.remove(board_table)
        old = partition(board_bytes, 'euicc')
        if a.keep_data and not old:
            raise SystemExit('--keep-data: the board\'s partition table (0x8000) %s, so where its card '
                             'data is is not known: nothing flashed'
                             % ('is blank' if board_bytes.strip(b'\xff') == b'' else 'has no "euicc" partition'))
        if old and old != new:
            if a.keep_data:
                # the card data where the new layout has it
                if old[1] != new[1]:
                    raise SystemExit('the card data is 0x%X bytes on the board, 0x%X in the new layout: '
                                     'not moved' % (old[1], new[1]))
                fd, moved = tempfile.mkstemp(prefix='euicc-data-', suffix='.bin')  # mode 0600: card secrets
                os.close(fd)
                print('moving the card data from 0x%06X to 0x%06X (the new layout) ...' % (old[0], new[0]))
                esptool(a.chip, a.port, a.baud, '--after', 'no_reset', 'read_flash', hex(old[0]), hex(old[1]), moved)
                write += [hex(new[0]), moved]
            # the old place of the card data (its keys) does not stay behind outside the new
            # table or in the new app slot: erased (once read, with --keep-data), then written over
            print('erasing the card data at its old place 0x%06X +0x%X' % old)
            esptool(a.chip, a.port, a.baud, '--after', 'no_reset', 'erase_region', hex(old[0]), hex(old[1]))
        if not a.keep_data:
            for label, off, size in data_partitions(table):
                if label == 'phy_init':
                    continue  # RF calibration: nothing of the eUICC
                print('erasing %-10s 0x%06X +0x%X' % (label, off, size))
                esptool(a.chip, a.port, a.baud, '--after', 'no_reset', 'erase_region', hex(off), hex(size))
        print('flashing the firmware from %s ...' % build)
        try:
            esptool(a.chip, a.port, a.baud, '--before', 'default_reset', '--after', 'hard_reset', *write)
        except SystemExit:
            if moved:
                print('the card data read from the board is in %s (it holds its keys: delete it once restored)'
                      % moved)
            raise
        if moved:
            os.remove(moved)
    keep_identity = a.keep_data and not (a.eid or a.eid_from_mac or a.sgp26)
    keep_board = a.keep_data or a.no_flash  # its stored state is still there

    con = wait_console(a.port)
    try:
        mac = P.card_mac(con)
        if keep_board and not keep_identity and not a.replace_identity:
            ident = con.run('id')
            if any(l.startswith('identity: provisioned') for l in ident):
                old = [l[4:] for l in ident if l.startswith('EID ')]
                raise SystemExit('the board has its own identity (EID %s), whose key exists only on the board: '
                                 'add --replace-identity to replace it' % (old[0] if old else '?'))
        if a.sgp26 or keep_identity:
            if a.sgp26:
                con.run('prov default')  # the built-in SGP.26 identity (refused if profiles are installed)
            ident = con.run('id')
            eid = [l[4:] for l in ident if l.startswith('EID ')][0]
        else:
            ein = ein or P.DEFAULT_EIN
            eid = a.eid or (P.eid_from_mac(mac, ein) if a.eid_from_mac else random_eid(ein))
            print('issuing EID %s (key generated on the card, certificate from the %s) ...'
                  % (eid, 'EUM of %s' % a.pki if own_pki else 'SGP.26 test EUM'))
            P.issue(con, a.pki, eid, out_dir=records)
        def ble_settings():
            return {l.split(' ', 1)[0]: l.split(' ', 1)[1] for l in con.run('ble') if ' ' in l}
        # every advertised protocol (the primary first): a random password where it has one
        protocols = ble_value(ble_settings()['protocol']).split(',')
        if a.password and protocols[0] == '9esim' and not re.fullmatch(r'[0-9A-Fa-f]{6}', a.password):
            raise SystemExit('--password: the primary protocol is 9eSIM, which takes 6 hex digits')
        for i, p in enumerate(protocols):
            if a.keep_data and not (i == 0 and a.password):
                continue  # --keep-data: the board's passwords stay
            if p in ('9esim', 'linklan'):
                con.run('ble password %s %s' % (p, a.password if i == 0 and a.password else random_password(p)))
        st = ble_settings()
        ble = []
        for i, p in enumerate(protocols):
            key = '' if i == 0 else p + '.'
            pw = ble_value(st[key + 'password'])
            ble.append({'protocol': p, 'name': ble_value(st[key + 'name']), 'password': None if pw == 'none' else pw})
        protocol, name, password = ble[0]['protocol'], ble[0]['name'], ble[0]['password']
    except P.ConsoleError as e:
        raise SystemExit('provisioning failed: %s' % e)
    finally:
        con.close()

    board = {'eid': eid, 'mac': mac.hex(':'), 'ble_protocol': protocol, 'ble_name': name, 'ble_password': password,
             'ble': ble,
             'identity': ('SGP.26' if a.sgp26 else 'test PKI %s' % os.path.abspath(a.pki) if own_pki
                          else 'own EID, SGP.26 test EUM'),
             'date': datetime.datetime.now().isoformat(timespec='seconds')}
    if keep_identity:
        board['identity'] = 'kept (as on the board)'
    if not a.sgp26:
        os.makedirs(records, exist_ok=True)
        rec = os.path.join(records, '%s.json' % eid)
        if keep_identity and os.path.exists(rec):
            # the board's record: its identity entry stays, the BLE settings are refreshed
            try:
                with open(rec) as f:
                    old = json.load(f)
                board = dict(old, **{k: v for k, v in board.items() if k not in ('identity', 'date')},
                             updated=board['date'])
            except (OSError, ValueError):
                pass
        P.write_file(rec, json.dumps(board, indent=2), private=True)  # holds BLE passwords
    print()
    print('  EID           %s' % eid)
    print('  MAC           %s' % board['mac'])
    for b in ble:
        print('  BLE           %s (%s)' % (b['name'], BLE_LABEL.get(b['protocol'], b['protocol'])))
        print('  BLE password  %s' % (b['password'] or 'none (the protocol has no authentication)'))
    if not a.sgp26:
        print('  record        %s' % rec)
    if not a.sgp26 and own_pki:
        print('  SM-DP+ certs  %s/certs (osmo-smdpp: smdpp-data/<name> + -c <name>)' % os.path.abspath(a.pki))
    return 0


if __name__ == '__main__':
    sys.exit(main())
