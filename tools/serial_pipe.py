#!/usr/bin/env python3
"""Connect standard input and output to a board's serial console, for the tests that
drive the firmware's console (host/tests/rsp_e2e.py --board), on this machine or on the
one the board is plugged into:

  tools/serial_pipe.py /dev/ttyACM0 --reset
  ssh mac python3 serial_pipe.py /dev/cu.usbmodem1101 --reset --reset-at-eof

Standard library only (POSIX: Linux, macOS), so it runs where pyserial is not installed.
The port is opened for this process alone (TIOCEXCL; an open that finds it taken is
retried for --wait seconds, so a new pipe waits for the one before it to end) and,
where the driver raises DTR and RTS together, without resetting the board (HUPCL is
cleared so closing leaves them alone).  --reset restarts the board first, as esptool's
hard reset does: RTS high with DTR low, then RTS low (a USB-UART board's EN through its
auto-reset transistors; the ESP32-C3/C6/S3 USB Serial/JTAG port resets the chip itself
and stays connected, though it may drop for a moment while the chip starts: the pipe
then reopens the port when it is back).  --reset-at-eof restarts it when standard input closes, so killing
the pipe is a power loss for the firmware (nothing written back after it).
"""
import argparse
import errno
import fcntl
import os
import select
import struct
import sys
import termios
import time


def open_port(path, baud, wait):
    end = time.time() + wait
    while True:
        try:
            fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            fcntl.ioctl(fd, termios.TIOCEXCL)
            break
        except OSError as e:
            if e.errno not in (errno.EBUSY, errno.ENOENT) or time.time() > end:
                raise
            time.sleep(0.2)
    a = termios.tcgetattr(fd)
    a[0] = a[1] = a[3] = 0  # raw: no input, output or line processing
    a[2] = (a[2] | termios.CS8 | termios.CREAD | termios.CLOCAL) & ~(termios.PARENB | termios.CSTOPB | termios.HUPCL)
    speed = getattr(termios, 'B%d' % baud)
    a[4] = a[5] = speed
    a[6][termios.VMIN] = a[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, a)
    return fd


def lines(fd, on, off):
    if off:
        fcntl.ioctl(fd, termios.TIOCMBIC, struct.pack('I', off))
    if on:
        fcntl.ioctl(fd, termios.TIOCMBIS, struct.pack('I', on))


def reset(fd):
    lines(fd, termios.TIOCM_RTS, termios.TIOCM_DTR)  # EN low (DTR low: not the boot mode)
    time.sleep(0.1)
    lines(fd, 0, termios.TIOCM_RTS)                  # EN high: the board boots


# how long the end of the input waits for what it sent to go out
EOF_DRAIN = 2.0


def finish(fd, reset_board):
    if reset_board:
        reset(fd)
    os.close(fd)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('port')
    ap.add_argument('--baud', type=int, default=115200)
    ap.add_argument('--reset', action='store_true', help='restart the board before connecting')
    ap.add_argument('--reset-at-eof', action='store_true', help='restart the board when standard input closes')
    ap.add_argument('--wait', type=float, default=15, help='seconds to wait for a port another process holds')
    a = ap.parse_args()
    fd = open_port(a.port, a.baud, a.wait)
    if a.reset:
        reset(fd)
    stdin, stdout = sys.stdin.fileno(), sys.stdout.fileno()
    pending = b''
    eof_at = None  # when standard input ended: what it sent is written first (a while at most)
    while True:
        if eof_at is not None and (not pending or time.time() > eof_at + EOF_DRAIN):
            return finish(fd, a.reset_at_eof)
        r, w, _ = select.select([fd] if eof_at is not None else [stdin, fd], [fd] if pending else [], [],
                                0.1 if eof_at is not None else 1.0)
        if fd in r:
            gone = False
            try:
                data = os.read(fd, 4096)
            except BlockingIOError:
                data = None
            except OSError as e:
                if e.errno not in (errno.ENXIO, errno.EIO, errno.ENODEV):
                    raise
                data, gone = None, True  # this descriptor is dead, even if the device is back
            if gone or data == b'':
                # the USB device went away (a USB Serial/JTAG port can drop for a moment
                # while the chip starts): wait for it and go on, without a reset
                os.close(fd)
                sys.stderr.write('%s: gone, waiting for it\n' % a.port)
                time.sleep(0.2)
                fd = open_port(a.port, a.baud, a.wait)
                continue
            if data:
                try:
                    os.write(stdout, data)
                except BrokenPipeError:  # the reader is gone, as at the end of the input
                    return finish(fd, a.reset_at_eof)
        if stdin in r:
            data = os.read(stdin, 4096)
            if not data:
                eof_at = time.time()
            pending += data
        if pending and fd in w:
            try:
                pending = pending[os.write(fd, pending):]
            except BlockingIOError:
                pass
            except OSError as e:  # gone while writing: the next read reopens it
                if e.errno not in (errno.ENXIO, errno.EIO, errno.ENODEV):
                    raise


if __name__ == '__main__':
    sys.exit(main())
