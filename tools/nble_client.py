#!/usr/bin/env python3
# Portions ported from NekokoLPA2 (https://github.com/iebb/NekokoLPA2):
# Copyright (c) 2026 Nekoko, MIT License (third_party/NekokoLPA2.LICENSE).
"""Client side of the 9eSIM "NBLE" BLE protocol, ported from NekokoLPA2
(lib/adapter/ble/nble_sim_adapter.dart) so the ESP32's implementation can be
tested exactly as the app talks to it.  Transports: host/nble_shell.py (the same
protocol engine the firmware runs behind its GATT server), or the real device
over Bluetooth LE with BleCard (needs `bleak`; on Linux it uses BlueZ).
"""
import subprocess
import sys

from Cryptodome.Cipher import DES3

NATIVE_FRAME_WRITE_SIZE = 101


def calculate_password_hex(value):
    v = value.strip()
    if len(v) == 6 and all(c in '0123456789abcdefABCDEF' for c in v):
        return v.upper()
    crc = 0xB704CE
    for b in value.encode():
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return '%06X' % (crc & 0xFFFFFF)


def default_password_for_device_name(name):
    clean = name.strip().upper()
    suffix = clean if len(clean) <= 6 else clean[-6:]
    return suffix[::-1]


def build_auth_key(device_name, password):
    base = device_name[-2:] + calculate_password_hex(password)
    return bytes.fromhex(base * 3 + '00000000')


def sum16(b):
    return sum(b) & 0xFFFF


def encode_frames(counter, apdu, max_write=NATIVE_FRAME_WRITE_SIZE):
    body = bytes([counter & 0xFF]) + apdu
    s = sum16(body)
    full = body + bytes([s >> 8, s & 0xFF])
    frames, seq, chunk = [], 0, max_write - 1
    for off in range(0, len(full), chunk):
        part = full[off:off + chunk]
        last = off + chunk >= len(full)
        frames.append(bytes([(0x20 if last else 0) | (seq & 0x1F)]) + part)
        seq = (seq + 1) & 0x1F
    return frames


def decode_frames(frames):
    expected = 0
    buf = b''
    for f in frames:
        assert (f[0] & 0x1F) == expected, 'frame sequence mismatch'
        expected = (expected + 1) & 0x1F
        buf += f[1:]
    raw, checksum = buf[:-2], int.from_bytes(buf[-2:], 'big')
    assert sum16(raw) == checksum, 'checksum mismatch'
    return raw[0], raw[1:]


class AuthError(Exception):
    pass


class NbleCard:
    """Talks to host/nble_shell.py like NekokoLPA2 talks to a 9eSIM card."""

    def __init__(self, shell, state, env_extra=None, mtu=185):
        import os
        env = dict(os.environ, EUICC_STATE_DIR=state, **(env_extra or {}))
        self.p = subprocess.Popen([shell], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
        self.mtu = mtu
        self.counter = 0
        self.name = self._cmd('NAME')[0][1]

    def _cmd(self, line):
        """send a line, collect ('N'|'RENAMED'|'NAME', value) until END"""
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

    def _notifications(self, items):
        return [bytes.fromhex(v) for k, v in items if k == 'N']

    def _write(self, frame):
        """write one frame to RX, return the notifications it triggered"""
        return self._notifications(self._cmd('W ' + frame.hex()))

    def connect(self, password=None):
        frames = self._notifications(self._cmd('CONNECT %d' % (self.mtu - 3)))
        challenge = frames[0]
        return self.handshake(challenge, password)

    def handshake(self, challenge, password=None):
        assert len(challenge) >= 17 and challenge[0] == 0xE0, challenge.hex()
        if password is None:
            password = default_password_for_device_name(self.name)
        key = build_auth_key(self.name, password)
        des = DES3.new(key, DES3.MODE_ECB)
        plain = bytearray(des.decrypt(challenge[1:17]))
        counter = (plain[7] | (plain[8] << 8)) & 0xFFFF
        counter = (counter + 1) & 0xFFFF
        plain[7], plain[8] = counter & 0xFF, counter >> 8
        resp = b'\xE0' + des.encrypt(bytes(plain))
        notes = self._write(resp)
        ack = notes[0]
        if ack[:3] == b'\xE0\x6A\x86':
            self.retry_challenge = notes[1] if len(notes) > 1 else None
            raise AuthError('wrong password')
        assert ack[:3] == b'\xE0\x90\x00', ack.hex()
        self.counter = 0
        return True

    def transmit(self, apdu):
        counter = self.counter
        self.counter = (self.counter + 1) & 0xFF
        notes = []
        for f in encode_frames(counter, apdu):
            notes += self._write(f)
        got_counter, resp = decode_frames(notes)
        assert got_counter == counter, 'response counter mismatch'
        return resp

    def disconnect(self):
        self._cmd('DISCONNECT')

    def close(self):
        try:
            self.p.stdin.write('QUIT\n')
            self.p.stdin.flush()
        except Exception:
            pass
        self.p.wait(timeout=10)


NUS_SERVICE = '6e400001-b5a3-f393-e0a9-e50e24dcca9e'
NUS_RX = '6e400002-b5a3-f393-e0a9-e50e24dcca9e'   # client writes
NUS_TX = '6e400003-b5a3-f393-e0a9-e50e24dcca9e'   # card notifies
GAP_DEVICE_NAME = '00002a00-0000-1000-8000-00805f9b34fb'


class BleCard(NbleCard):
    """The ESP32 (or a 9eSIM card) over Bluetooth LE, same API as NbleCard.

    bleak is asynchronous; its event loop runs in a background thread and the
    synchronous methods wait for it."""

    def __init__(self, address, timeout=20.0, scan_timeout=5.0):
        import asyncio
        import queue
        import threading
        from bleak import BleakClient, BleakScanner
        self.counter = 0
        self.timeout = timeout
        self.notes = queue.Queue()
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()

        async def open_():
            dev = await BleakScanner.find_device_by_address(address, timeout=scan_timeout)
            if dev is None and sys.platform.startswith('linux'):
                # not advertising because a link already exists (e.g. made with
                # `hcitool lecc` when the controller's passive scan cannot
                # connect): use BlueZ's device object directly
                from bleak.backends.device import BLEDevice
                path = '/org/bluez/hci0/dev_' + address.upper().replace(':', '_')
                dev = BLEDevice(address, None, {'path': path, 'props': {}})
            if dev is None:
                raise RuntimeError('BLE device %s not found' % address)
            self.client = BleakClient(dev)
            await self.client.connect()
            try:   # the card's own name: BlueZ may still cache an older one
                self.name = bytes(await self.client.read_gatt_char(GAP_DEVICE_NAME)).decode()
            except Exception:
                self.name = dev.name or ''
            self.mtu = self.client.mtu_size
        self._run(open_())

    def _run(self, coro):
        import asyncio
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(self.timeout + 10)

    def _get(self, timeout):
        import queue
        try:
            return self.notes.get(timeout=timeout)
        except queue.Empty:
            return None

    def connect(self, password=None):
        def on_note(_, data):
            self.notes.put(bytes(data))
        self._run(self.client.start_notify(NUS_TX, on_note))  # the card answers with its challenge
        challenge = self._get(self.timeout)
        if challenge is None:
            raise RuntimeError('no challenge from the card')
        return self.handshake(challenge, password)

    def _write(self, frame):
        self._run(self.client.write_gatt_char(NUS_RX, frame, response=True))
        if frame[0] == 0xE0:                  # handshake: ack (+ a new challenge on failure)
            notes = [self._get(self.timeout)]
            if notes[0] is not None and notes[0][:3] == b'\xE0\x6A\x86':
                notes.append(self._get(2.0))
            return [n for n in notes if n is not None]
        if not frame[0] & 0x20:               # more frames of this APDU follow
            return []
        notes = []                            # response frames until the last one
        while True:
            n = self._get(self.timeout)
            if n is None:
                raise RuntimeError('response timeout')
            notes.append(n)
            if n[0] & 0x20:
                return notes

    def disconnect(self):
        self._run(self.client.disconnect())

    def close(self):
        try:
            if self.client.is_connected:
                self.disconnect()
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
