#!/usr/bin/env python3
# Portions ported from NekokoLPA2 (https://github.com/iebb/NekokoLPA2):
# Copyright (c) 2026 Nekoko, MIT License (third_party/NekokoLPA2.LICENSE).
"""Client side of the ESTKme, ESTKme RED and BeeSIM BLE protocols, ported from
NekokoLPA2 (lib/adapter/ble/red_ble_adapter.dart, red_ble2_adapter.dart,
bee_sim_adapter.dart), so the ESP32's implementation can be tested the way the
app talks to it.  None of the three has authentication or encryption.

Transports: host/nble_shell.py (the protocol engine the firmware runs behind
its GATT server), or the real card over Bluetooth LE (needs `bleak`).

  bleapdu_client.py --proto estk|estkred|beesim (--shell host/nble_shell.py --state DIR | --ble ADDRESS)
                    [--apdu HEX ...]
    connects as the app does, prints the ATR and the EID (ISD-R GetEID), then
    the answer to each --apdu.
"""
import argparse
import collections
import os
import struct
import subprocess
import sys

ESTK_SERVICE = '00004553-0000-1000-8000-00805f9b34fb'
ESTK_WRITE = '00006d65-0000-1000-8000-00805f9b34fb'
ESTK_NOTIFY = '0000544b-0000-1000-8000-00805f9b34fb'
BEE_SERVICE = '0000ae30-0000-1000-8000-00805f9b34fb'
BEE_WRITE = '0000ae01-0000-1000-8000-00805f9b34fb'
BEE_NOTIFY = '0000ae02-0000-1000-8000-00805f9b34fb'
ISDR_AID = 'A0000005591010FFFFFFFF8900000100'


def chunk_size(mtu, max_chunk=240):
    """calculateBleWriteChunkSize"""
    return min(max_chunk, max(20, mtu - 3))


class ShellLink:
    """host/nble_shell.py; each write returns the notifications it caused."""

    def __init__(self, shell, state, proto=None, mtu=185, env_extra=None):
        env = dict(os.environ, EUICC_STATE_DIR=state, **(env_extra or {}))
        self.p = subprocess.Popen([shell], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
        self.mtu = mtu
        self.rx = collections.deque()
        if proto:
            self.connect(proto)

    def connect(self, proto, mtu=None):
        """a new connection to the card's advertising set of proto"""
        self.mtu = mtu or self.mtu
        self.rx.clear()
        out = self._cmd('CONNECT %d %s' % (self.mtu - 3, proto))
        if ('REFUSED', '') in out:
            raise ConnectionRefusedError('%s is not advertised' % proto)

    def _cmd(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        out = []
        while True:
            l = self.p.stdout.readline().strip()
            if not l:
                raise RuntimeError('nble_shell exited')
            if l == 'END':
                return out
            k, _, v = l.partition(' ')
            out.append((k, v))
            if k == 'N':
                self.rx.append(bytes.fromhex(v))

    def console(self, line):
        """a console command: its reply lines"""
        k, v = self._cmd('CONSOLE ' + line)[0]
        return (k + ' ' + v if v else k).split('|')

    def write(self, data):
        self._cmd('W ' + data.hex())

    def recv(self, timeout=None):
        if not self.rx:
            raise TimeoutError('no notification')
        return self.rx.popleft()

    def close(self):
        try:
            self._cmd('DISCONNECT')
            self.p.stdin.write('QUIT\n')
            self.p.stdin.flush()
        except (BrokenPipeError, RuntimeError):
            pass
        self.p.wait(timeout=10)


class BleLink:
    """The card over Bluetooth LE (bleak); its event loop runs in a thread."""

    def __init__(self, address, service, write_uuid, notify_uuid, timeout=15.0):
        import asyncio
        import queue
        import threading
        from bleak import BleakClient
        self.timeout = timeout
        self.rx = queue.Queue()
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        self.write_uuid = write_uuid

        async def open_():
            from bleak import BleakScanner
            dev = await BleakScanner.find_device_by_address(address, timeout=5.0)
            if dev is None and sys.platform.startswith('linux'):
                # not advertising because a link already exists (e.g. made with
                # `hcitool lecc` when the host controller cannot connect itself):
                # BlueZ's device object directly
                from bleak.backends.device import BLEDevice
                path = '/org/bluez/hci0/dev_' + address.upper().replace(':', '_')
                dev = BLEDevice(address, None, {'path': path, 'props': {}})
            if dev is None:
                raise RuntimeError('BLE device %s not found' % address)
            self.client = BleakClient(dev)
            await self.client.connect()
            self.mtu = self.client.mtu_size
            await self.client.start_notify(notify_uuid, lambda _, d: self.rx.put(bytes(d)))
        self._run(open_())

    def _run(self, coro):
        import asyncio
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(self.timeout + 10)

    def write(self, data):
        self._run(self.client.write_gatt_char(self.write_uuid, data, response=True))

    def recv(self, timeout=None):
        import queue
        try:
            return self.rx.get(timeout=timeout or self.timeout)
        except queue.Empty:
            raise TimeoutError('no notification')

    def close(self):
        try:
            self._run(self.client.disconnect())
        except Exception:
            pass


def write_chunks(link, data, max_chunk=240):
    """writeBleChunks"""
    n = chunk_size(link.mtu, max_chunk)
    for o in range(0, len(data), n):
        link.write(data[o:o + n])


class EstkCard:
    """RedBleAdapter: cmd | length (LE16) | data"""

    def __init__(self, link):
        self.link = link

    def _transmit(self, cmd, payload=b''):
        write_chunks(self.link, bytes([cmd]) + struct.pack('<H', len(payload)) + payload)
        buf = b''
        while len(buf) < 3 or len(buf) < 3 + buf[1] + (buf[2] << 8):
            buf += self.link.recv()
        return buf

    def connect(self):
        self._transmit(0x02, b'ESTKme')               # claim
        self.atr = self._transmit(0x03, b'\x01\x01')[3:]   # power on
        return self.atr

    def transmit(self, apdu):
        r = self._transmit(0x04, apdu)
        assert len(r) >= 3, r.hex()
        return r[3:]


class RedCard:
    """RedBle2Adapter: USB CCID messages"""

    def __init__(self, link):
        self.link = link
        self.last = None

    def _exchange(self, msg_type, payload):
        req = bytes([msg_type]) + struct.pack('<I', len(payload)) + bytes(5) + payload
        write_chunks(self.link, req)
        buf = b''
        while True:
            d = self.link.recv()
            if len(d) >= 10 and d[7] & 0x80 and d[1:5] == bytes(4):
                continue   # time extension
            buf += d
            if len(buf) >= 10 and len(buf) >= 10 + struct.unpack('<I', buf[1:5])[0]:
                break
        self.last = buf
        n = struct.unpack('<I', buf[1:5])[0]
        return buf[10:10 + n]

    def connect(self):
        r = self._exchange(0x6F, bytes.fromhex('FFFFFF00020000'))   # negotiation (non-critical)
        if r and r[0] == 0x61:
            self._exchange(0x6F, bytes([0xFF, 0xFF, 0xFF, 0x01, r[1]]))
        self.atr = self._exchange(0x62, b'\x01')                     # IccPowerOn
        return self.atr

    def transmit(self, apdu):
        return self._exchange(0x6F, apdu)


class BeeCard:
    """BeeSimAdapter: total | index | part frames both ways"""

    def __init__(self, link):
        self.link = link

    def _frame_payload(self):
        return max(18, chunk_size(self.link.mtu, 244) - 2)

    def _send(self, data):
        part = self._frame_payload()
        total = max(1, -(-len(data) // part))
        for i in range(total):
            f = bytes([total, i + 1]) + data[i * part:(i + 1) * part]
            write_chunks(self.link, f, part + 2)
        buf = b''
        while True:
            d = self.link.recv()
            if len(d) < 2:
                continue
            if d[1] == 1:
                buf = b''
            buf += d[2:]
            if d[0] == d[1]:
                return buf

    def connect(self):
        self.atr = b''
        return self._send(bytes.fromhex('A03E040000'))   # set power

    def reset(self):
        return self._send(bytes.fromhex('A03F000000'))

    def transmit(self, apdu):
        return self._send(apdu)


CARDS = {'estk': EstkCard, 'estkred': RedCard, 'beesim': BeeCard}


def cla(base, ch):
    """CLA of logical channel ch (ISO 7816-4 5.4.1): 0-3 in b2-b1, 4-19 as 0x40 | ch - 4"""
    return base | ch if ch < 4 else (base & 0x80) | 0x40 | (ch - 4)


def chan_bits(c):
    """the channel bits of a CLA, to repeat in GET RESPONSE"""
    return c & (0x4F if c & 0x40 else 0x03)


def xmit(card, apdu):
    """an APDU as the app sends it (euicc_adapter.dart): GET RESPONSE on 61xx, Le from 6Cxx"""
    r = card.transmit(apdu)
    data = b''
    while len(r) >= 2:
        if r[-2] == 0x61:
            data += r[:-2]
            r = card.transmit(bytes([chan_bits(apdu[0]) | (apdu[0] & 0x80), 0xC0, 0, 0, r[-1]]))
        elif r[-2] == 0x6C:
            r = card.transmit(apdu[:4] + bytes([r[-1]]))
        else:
            break
    return data + r


def open_logical_channel(card):
    r = xmit(card, bytes.fromhex('0070000001'))
    assert r[-2:] == b'\x90\x00', r.hex()
    ch = r[0]
    r = xmit(card, bytes([cla(0x00, ch), 0xA4, 0x04, 0x00, 16]) + bytes.fromhex(ISDR_AID))
    assert r[-2:] == b'\x90\x00', r.hex()
    return ch


def get_eid(card, ch):
    r = xmit(card, bytes([cla(0x80, ch), 0xE2, 0x91, 0x00, 0x06]) + bytes.fromhex('BF3E035C015A'))
    assert r[-2:] == b'\x90\x00', r.hex()
    i = r.find(b'\x5A\x10')
    return r[i + 2:i + 18].hex().upper()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--proto', choices=sorted(CARDS), required=True)
    ap.add_argument('--shell')
    ap.add_argument('--state')
    ap.add_argument('--ble', metavar='ADDRESS')
    ap.add_argument('--apdu', action='append', default=[])
    a = ap.parse_args()
    if a.ble:
        svc = (BEE_SERVICE, BEE_WRITE, BEE_NOTIFY) if a.proto == 'beesim' else (ESTK_SERVICE, ESTK_WRITE, ESTK_NOTIFY)
        link = BleLink(a.ble, *svc)
    elif a.shell and a.state:
        link = ShellLink(a.shell, a.state)
        link.console('ble protocol %s' % a.proto)   # the simulator advertises it
        link.connect(a.proto)
    else:
        ap.error('--ble ADDRESS, or --shell and --state')
    card = CARDS[a.proto](link)
    try:
        atr = card.connect()
        print('ATR', atr.hex().upper() if atr else '-')
        ch = open_logical_channel(card)
        print('EID', get_eid(card, ch))
        for x in a.apdu:
            print(xmit(card, bytes.fromhex(x)).hex().upper())
        card.transmit(bytes([0x00, 0x70, 0x80, ch, 0x00]))
    finally:
        link.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
