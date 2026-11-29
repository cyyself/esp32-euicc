#!/usr/bin/env python3
"""ccid_twin: the eUICC as a serial CCID reader (GemPC Twin framing, as spoken
by libccid's serial driver libccidtwin.so).  Lets pcscd + libccid + lpac (or
tools/lpac_bridge.py --ccid) exercise the CCID engine that the ESP32-S3 uses
on USB, without hardware.

  ccid_twin.py [--apdu-level]   prints "PTY /dev/pts/N" and serves until killed

Frame: SYNC(03) CTRL(06) <CCID message> LRC(xor of all previous bytes).
The reader echoes every command frame before sending its answer.
"""
import os
import signal
import sys
import tty

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pyeuicc  # noqa: E402


def frame(msg):
    b = bytes([0x03, 0x06]) + msg
    lrc = 0
    for x in b:
        lrc ^= x
    return b + bytes([lrc])


def main():
    card = pyeuicc.Euicc()
    lib = card.lib
    hdr = lib.const['CCID_HDR_LEN']
    lib.ccid_init(lib.const['CCID_LEVEL_SHORT_APDU' if '--apdu-level' in sys.argv[1:] else 'CCID_LEVEL_TPDU'])
    master, slave = os.openpty()
    tty.setraw(slave)            # the slave stays open: the master never sees a hang-up
    print('PTY %s' % os.ttyname(slave), flush=True)

    def on_signal(*_):
        raise _Stop()      # a flag would not do: Python retries the interrupted read (PEP 475)
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, on_signal)

    def read_n(n):
        b = b''
        while len(b) < n:
            try:
                d = os.read(master, n - len(b))
            except OSError:
                return None
            if not d:
                return None
            b += d
        return b

    try:
        serve(card, master, hdr, read_n)
    except _Stop:
        pass
    card.flush()
    return 0


class _Stop(Exception):
    pass


def serve(card, master, hdr, read_n):
    lib = card.lib
    while True:
        c = read_n(1)
        if c is None:
            break
        if c != b'\x03':
            continue                 # resynchronise on SYNC
        c = read_n(1)
        if c is None:
            break
        if c != b'\x06':
            continue
        h = read_n(hdr)
        if h is None:
            break
        dlen = int.from_bytes(h[1:5], 'little')
        if dlen > lib.const['CCID_MAX_MSG'] + 600 - hdr:
            continue
        body, lrc = read_n(dlen), read_n(1)
        if body is None or lrc is None:
            break
        msg = h + body
        x = 0x03 ^ 0x06
        for b in msg:
            x ^= b
        if x != lrc[0]:
            sys.stderr.write('ccid_twin: bad LRC\n')
            os.write(master, bytes([0x03, 0x15, 0x16]))   # NAK
            continue
        resp = card.ccid(msg)
        os.write(master, frame(msg))
        if resp:
            os.write(master, frame(resp))


if __name__ == '__main__':
    sys.exit(main())
