#!/usr/bin/env python3
"""nble_shell: the eUICC behind the BLE protocol engines, as the firmware runs
them behind its GATT server (euicc::ble::Engines in the Rust host library):
9eSIM, BLE-eSIM (Linklan), ESTKme, ESTKme RED and BeeSIM.  NBLE_PROTO (9esim,
linklan, estk, estkred, beesim; default 9esim) is the build default protocol,
NBLE_PASSWORD the primary protocol's password.  The library is
EUICC_HOST_LIB, else target/release/libeuicc_host.so.

  nble_shell.py [<6 hex digits of the BT address>]

stdin:  CONNECT <frame size> [<protocol>] | W <hex of a write> | DISCONNECT |
        NAME | CONSOLE <line> | WAIT <ms> | QUIT
        CONNECT without a protocol starts a session of the primary one; as on
        the board, a protocol that is not advertised is refused ("REFUSED").
        A connection's end resets the card session, as on the board.  WAIT
        advances the card's clock (the password lockout runs on it).
stdout: "N <hex>" for every notification, "RENAMED <name>", "END" after
        each command.
"""
import ctypes
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pyeuicc  # noqa: E402

RUST_LIB = os.path.join(HERE, '..', 'target', 'release', 'libeuicc_host.so')
PROTOS = ['9esim', 'linklan', 'estk', 'estkred', 'beesim']   # euicc::ble::Proto order
NOTIFY = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)
RENAMED = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p)


class Link(ctypes.Structure):
    """euicc_ble_link_t: the GATT side of a session"""
    _fields_ = [('notify', NOTIFY), ('renamed', RENAMED), ('ctx', ctypes.c_void_p)]


# the library's BLE functions: name -> (restype, argtypes)
SIGS = {
    'euicc_ble_connect': (ctypes.c_int, [ctypes.c_int, ctypes.c_size_t, ctypes.c_void_p]),
    'euicc_ble_rx': (None, [ctypes.c_void_p, ctypes.c_size_t]),
    'euicc_ble_disconnect': (None, []),
    'euicc_ble_protocols': (ctypes.c_size_t, [ctypes.c_void_p, ctypes.c_size_t]),
    'euicc_ble_name': (ctypes.c_size_t, [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]),
}


def ble_functions(lib, path):
    for name, (res, args) in SIGS.items():
        fn = getattr(lib.dll, name, None)
        if fn is None:
            sys.exit('%s has no %s: build it with "cargo +stable build -p euicc-host --release"' % (path, name))
        fn.restype, fn.argtypes = res, args
    return lib.dll


def main():
    proto = PROTOS.index(os.environ.get('NBLE_PROTO', '9esim'))
    path = os.environ.get('EUICC_HOST_LIB') or RUST_LIB
    lib = pyeuicc.Lib(path)
    ble = ble_functions(lib, path)
    card = pyeuicc.Euicc(lib=lib, ble_suffix=sys.argv[1] if len(sys.argv) > 1 else '1A2B3C', ble_proto=proto)
    out = sys.stdout
    if os.environ.get('NBLE_PASSWORD'):
        last = card.console('ble password ' + os.environ['NBLE_PASSWORD']).rstrip('\n').split('\n')[-1]
        if last.startswith('ERR'):
            sys.stderr.write('NBLE_PASSWORD: %s\n' % last[4:])

    def notify(ctx, frame, n):
        out.write('N %s\n' % ctypes.string_at(frame, n).hex().upper())

    def renamed(ctx, name):
        out.write('RENAMED %s\n' % name.decode())

    link = Link(NOTIFY(notify), RENAMED(renamed), None)   # kept alive: the library calls it

    def advertised():
        buf = (ctypes.c_uint8 * len(PROTOS))()
        n = ble.euicc_ble_protocols(buf, len(buf))
        return [PROTOS[p] for p in buf[:min(n, len(buf))]]

    def name(p):
        buf = ctypes.create_string_buffer(64)
        n = ble.euicc_ble_name(PROTOS.index(p), buf, len(buf))
        return buf.raw[:n].decode()

    for line in sys.stdin:
        line = line.rstrip('\r\n')
        if line == 'QUIT':
            break
        if line.startswith('CONNECT'):
            args = line.split()
            mf = int(args[1]) if len(args) > 1 else 20
            protos = advertised()
            p = args[2] if len(args) > 2 else protos[0]
            if p not in protos:
                out.write('REFUSED\n')   # the board does not advertise it
            else:
                ble.euicc_ble_disconnect()   # a new connection ends the previous one
                ble.euicc_ble_connect(PROTOS.index(p), mf, ctypes.byref(link))
        elif line == 'DISCONNECT':
            ble.euicc_ble_disconnect()
        elif line == 'NAME':
            out.write('NAME %s\n' % name('9esim'))
        elif line.startswith('CONSOLE '):
            reply = card.console(line[8:])
            out.write('|'.join(reply.rstrip('\n').split('\n')) + '\n')
        elif line.startswith('WAIT '):
            card.port.t0 -= int(line[5:]) / 1000.0   # the port's milliseconds count from t0
        elif line.startswith('W '):
            data = bytes.fromhex(line[2:])
            ble.euicc_ble_rx(data, len(data))
        out.write('END\n')
        out.flush()
    card.flush()
    return 0


if __name__ == '__main__':
    sys.exit(main())
