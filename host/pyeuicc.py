"""Python binding of the board's eUICC (crates/euicc, on freeEUICC) for the host.

The core is built as a shared library with a C ABI by crates/euicc-host
(`cargo +stable build -p euicc-host --release`: target/release/libeuicc_host.so).
This module implements the port layer in Python (storage in a directory, RNG,
clock, log, hardware identity) and wraps the core's functions.  Struct fields
are read through the layout table the library exports, so nothing here
depends on struct layouts being hard-coded.

Environment:
  EUICC_HOST_LIB    the library (default: target/release/libeuicc_host.so)
  EUICC_STATE_DIR   storage directory (default: ./euicc_state)
  EUICC_LOG         log level 0..3 (default 2)
  EUICC_MAC / EUICC_UID  hardware identity (12 / 32 hex digits)
"""
import ctypes
import os
import threading
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LIB = os.path.join(HERE, '..', 'target', 'release', 'libeuicc_host.so')

c_u8p = ctypes.POINTER(ctypes.c_uint8)


class _Field(ctypes.Structure):
    _fields_ = [('name', ctypes.c_char_p), ('off', ctypes.c_uint32), ('size', ctypes.c_uint32)]


class _Const(ctypes.Structure):
    _fields_ = [('name', ctypes.c_char_p), ('value', ctypes.c_long)]


RANDOM = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)
SREAD = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t)
SWRITE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t)
SERASE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p)
MILLIS = ctypes.CFUNCTYPE(ctypes.c_uint32)
LOG = ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_char_p)
DEVID = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)
# t0_io_t, nble_io_t, llble_io_t callbacks
T0_RX = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
T0_TX = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)
T0_FD = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint8)
NOTIFY = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)
APDU = ctypes.CFUNCTYPE(ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                        ctypes.c_size_t)
RENAMED = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p)


class _Port(ctypes.Structure):
    _fields_ = [('random', RANDOM), ('storage_read', SREAD), ('storage_write', SWRITE), ('storage_erase', SERASE),
                ('millis', MILLIS), ('log', LOG), ('device_id', DEVID)]


def _env_hex(name, n, default):
    v = os.environ.get(name, '')
    try:
        b = bytes.fromhex(v)
        return b if len(b) == n else default
    except ValueError:
        return default


class Struct:
    """A C struct at an address, read and written through the layout table."""

    def __init__(self, lib, ctype, addr):
        self._lib, self._t, self.addr = lib, ctype, addr

    def _f(self, field):
        return self._lib.field(self._t, field)

    def get(self, field, signed=False):
        off, size = self._f(field)
        return int.from_bytes(ctypes.string_at(self.addr + off, size), sys.byteorder, signed=signed)

    def set(self, field, value):
        off, size = self._f(field)
        ctypes.memmove(self.addr + off, int(value).to_bytes(size, sys.byteorder, signed=value < 0), size)

    def setbytes(self, field, data):
        off, size = self._f(field)
        data = bytes(data)
        if len(data) > size:  # not an assert: python -O would write past the field
            raise ValueError('%s: %d bytes, the field has %d' % (field, len(data), size))
        ctypes.memmove(self.addr + off, data, len(data))

    def raw(self, field):
        off, size = self._f(field)
        return ctypes.string_at(self.addr + off, size)

    def ptr(self, field):
        return self.get(field)

    def mem(self, field, length):
        """bytes at the pointer stored in `field`"""
        p = self.get(field)
        return ctypes.string_at(p, length) if p else None


class Lib:
    """The loaded library: functions, layout, constants and globals."""

    _sigs = {
        # name: (restype, argtypes)
        'euicc_host_set_port': (None, [ctypes.c_void_p]),
        'euicc_host_layout': (ctypes.c_void_p, []),
        'euicc_host_heap': (None, [ctypes.c_void_p]),
        'euicc_host_heap_limit': (None, [ctypes.c_size_t, ctypes.c_size_t]),
        'euicc_has_javacard': (ctypes.c_int, []),
        'euicc_host_consts': (ctypes.c_void_p, []),
        'euicc_default_config': (None, [ctypes.c_void_p]),
        'euicc_init': (ctypes.c_int, [ctypes.c_void_p]),
        'euicc_card_reset': (None, []),
        'euicc_build_atr': (ctypes.c_size_t, [ctypes.c_void_p, ctypes.c_size_t]),
        'euicc_process_apdu': (ctypes.c_size_t, [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                                                 ctypes.c_size_t]),
        't0_transceive': (ctypes.c_size_t, [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]),
        't0_session': (ctypes.c_int, [ctypes.c_void_p]),
        'euicc_tick': (None, []),
        'euicc_flush': (None, []),
        'euicc_dump_status': (None, []),
        'euicc_set_terminal_active': (None, [ctypes.c_bool]),
        'euicc_console': (ctypes.c_size_t, [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t]),
        'euicc_iface_transceive': (ctypes.c_size_t, [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t,
                                                     ctypes.c_void_p, ctypes.c_size_t]),
        'euicc_iface_reset': (None, [ctypes.c_int]),
        'euicc_set_aram_hashes': (ctypes.c_int, [ctypes.c_char_p]),
        'euicc_selftest': (ctypes.c_int, []),
        'ccid_init': (None, [ctypes.c_int]),
        'ccid_process': (ctypes.c_size_t, [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]),
        'ccid_class_descriptor': (ctypes.c_size_t, [ctypes.c_void_p, ctypes.c_size_t]),
        'nble_init': (None, [ctypes.c_void_p]),
        'nble_name': (ctypes.c_char_p, []),
        'nble_connected': (None, [ctypes.c_size_t]),
        'nble_disconnected': (None, []),
        'nble_rx': (None, [ctypes.c_void_p, ctypes.c_size_t]),
        'llble_init': (None, [ctypes.c_void_p, ctypes.c_char_p]),
        'llble_set_password': (None, [ctypes.c_char_p]),
        'llble_connected': (None, [ctypes.c_size_t]),
        'llble_disconnected': (None, []),
        'llble_rx': (None, [ctypes.c_void_p, ctypes.c_size_t]),
        'euicc_ble_cfg': (ctypes.c_void_p, []),
        'euicc_ble_cfg_set_password': (ctypes.c_int, [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]),
        'euicc_ble_cfg_set_password_for': (ctypes.c_int, [ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p,
                                                          ctypes.c_size_t]),
        'euicc_ble_cfg_set_proto': (ctypes.c_int, [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]),
        'bleapdu_init': (None, [ctypes.c_void_p]),
        'bleapdu_connected': (None, [ctypes.c_int, ctypes.c_size_t]),
        'bleapdu_disconnected': (None, []),
        'bleapdu_rx': (None, [ctypes.c_void_p, ctypes.c_size_t]),
        'euicc_ble_cfg_on_change': (None, [ctypes.c_void_p]),
        # internals used by the unit tests
        'tlv_parse': (ctypes.c_int, [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]),
        'tlv_find_in': (ctypes.c_int, [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]),
        'tlv_get_bits': (ctypes.c_uint32, [ctypes.c_void_p]),
        'tlvb_init': (None, [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]),
        'tlvb_open': (ctypes.c_size_t, [ctypes.c_void_p, ctypes.c_uint32]),
        'tlvb_close': (None, [ctypes.c_void_p, ctypes.c_size_t]),
        'tlvb_put': (None, [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_size_t]),
        'tlvb_put_uint': (None, [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]),
        'tlvb_put_bits': (None, [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int]),
        'milenage_default_constants': (None, [ctypes.c_void_p]),
        'milenage_f1': (None, [ctypes.c_void_p] * 6),
        'milenage_f2345': (None, [ctypes.c_void_p] * 7),
        'cert_parse': (ctypes.c_int, [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]),
        'cert_verify_signed_by': (ctypes.c_int, [ctypes.c_void_p, ctypes.c_void_p]),
        'euicc_sign': (ctypes.c_int, [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]),
        'crypto_ecdsa_verify': (ctypes.c_int, [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                                               ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]),
        'crypto_ec_keygen': (ctypes.c_int, [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]),
        'crypto_ecdh': (ctypes.c_int, [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                       ctypes.c_void_p]),
        'saip_build_fs': (ctypes.c_int, [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]),
        'fs_activate': (None, [ctypes.c_void_p, ctypes.c_int]),
        'fs_content_ptr': (ctypes.c_void_p, [ctypes.c_int]),
        'fs_unload': (None, []),
        'fs_find_child': (ctypes.c_int, [ctypes.c_int, ctypes.c_uint16]),
    }

    def __init__(self, path=None):
        path = path or os.environ.get('EUICC_HOST_LIB') or DEFAULT_LIB
        if not os.path.exists(path):
            raise FileNotFoundError('%s not found: build the core with "cargo +stable build -p euicc-host '
                                    '--release" (or set EUICC_HOST_LIB)' % path)
        self.dll = ctypes.CDLL(os.path.abspath(path))
        for name, (res, args) in self._sigs.items():
            fn = getattr(self.dll, name, None)
            if fn is None:
                continue
            fn.restype, fn.argtypes = res, args
            setattr(self, name, fn)
        self.layout = {}
        p = ctypes.cast(self.euicc_host_layout(), ctypes.POINTER(_Field))
        i = 0
        while p[i].name:
            self.layout[p[i].name.decode()] = (p[i].off, p[i].size)
            i += 1
        self.const = {}
        q = ctypes.cast(self.euicc_host_consts(), ctypes.POINTER(_Const))
        i = 0
        while q[i].name:
            self.const[q[i].name.decode()] = q[i].value
            i += 1

    def sizeof(self, ctype):
        return self.layout[ctype][1]

    def field(self, ctype, field):
        return self.layout['%s.%s' % (ctype, field)]

    def new(self, ctype):
        """zeroed memory for a struct: (buffer, Struct view)"""
        buf = ctypes.create_string_buffer(self.sizeof(ctype))
        return buf, Struct(self, ctype, ctypes.addressof(buf))

    def addr(self, symbol):
        return ctypes.addressof(ctypes.c_uint8.in_dll(self.dll, symbol))

    def glob(self, ctype, symbol, index=0):
        """view of a global struct (or element `index` of a global array)"""
        return Struct(self, ctype, self.addr(symbol) + index * self.sizeof(ctype))

    def gbytes(self, symbol, n):
        return ctypes.string_at(self.addr(symbol), n)


class Port:
    """The eUICC's port layer, in Python."""

    TAGS = 'EWID'

    def __init__(self, lib, state_dir=None, log_level=None):
        self.dir = state_dir or os.environ.get('EUICC_STATE_DIR') or 'euicc_state'
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.level = int(os.environ.get('EUICC_LOG', '2')) if log_level is None else log_level
        self.mac = _env_hex('EUICC_MAC', 6, bytes.fromhex('020000123456'))
        self.uid = _env_hex('EUICC_UID', 16, bytes.fromhex('5549442d686f73742d74657374000001'))
        self.t0 = time.monotonic()
        self._cb = _Port(RANDOM(self._random), SREAD(self._read), SWRITE(self._write), SERASE(self._erase),
                         MILLIS(self._millis), LOG(self._log), DEVID(self._devid))
        lib.euicc_host_set_port(ctypes.byref(self._cb))

    def _path(self, key):
        return os.path.join(self.dir, key.decode() + '.bin')

    def _random(self, buf, n):
        ctypes.memmove(buf, os.urandom(n), n)
        return 0

    def _read(self, key, buf, n):
        try:
            with open(self._path(key), 'rb') as f:
                d = f.read()
        except OSError:
            return -1
        if buf and n:
            ctypes.memmove(buf, d, min(len(d), n))
        return len(d)

    def _write(self, key, buf, n):
        p = self._path(key)
        try:
            tmp = '%s.%d.%d.tmp' % (p, os.getpid(), threading.get_ident())  # one per writer
            with open(tmp, 'wb') as f:
                f.write(ctypes.string_at(buf, n))
            os.replace(tmp, p)
        except OSError:
            return -1
        return 0

    def _erase(self, key):
        try:
            os.unlink(self._path(key))
        except FileNotFoundError:
            pass  # erased already
        except OSError:
            return -1  # still there
        return 0

    def _millis(self):
        return int((time.monotonic() - self.t0) * 1000) & 0xFFFFFFFF

    def _log(self, level, msg):
        if level <= self.level:
            sys.stderr.write('[%s] %s\n' % (self.TAGS[level & 3], msg.decode('utf-8', 'replace')))

    def _devid(self, mac, uid):
        ctypes.memmove(mac, self.mac, 6)
        ctypes.memmove(uid, self.uid, 16)


class Euicc:
    """The eUICC core with the Python port: the API the shells and tests use."""

    def __init__(self, lib=None, state_dir=None, default_dp=None, ble_suffix=None, ble_proto=0, log_level=None):
        self.lib = lib or Lib()
        self.port = Port(self.lib, state_dir, log_level)
        self._cfg_buf, cfg = self.lib.new('euicc_config_t')
        self.lib.euicc_default_config(self._cfg_buf)
        self._keep = []
        if default_dp is not None:
            self._keep.append(ctypes.c_char_p(default_dp.encode()))
            cfg.set('default_dp_address', ctypes.cast(self._keep[-1], ctypes.c_void_p).value)
        if ble_suffix is not None:
            self._keep.append(ctypes.c_char_p(ble_suffix.encode()))
            cfg.set('ble_hw_suffix', ctypes.cast(self._keep[-1], ctypes.c_void_p).value)
        cfg.set('ble_default_proto', ble_proto)
        if os.environ.get('EUICC_PIN_COUNTER_FIRST') == '1':  # Config::pin_counter_first
            cfg.set('pin_counter_first', 1)
        self.lib.euicc_init(self._cfg_buf)

    @staticmethod
    def _out(n=20000):
        return ctypes.create_string_buffer(n)

    def _call(self, fn, data, *pre, rmax=20000):
        out = self._out(rmax)
        n = fn(*pre, data, len(data), out, rmax)
        return out.raw[:n]

    def card_reset(self):
        self.lib.euicc_card_reset()

    def atr(self):
        out = self._out(64)
        n = self.lib.euicc_build_atr(out, 64)
        return out.raw[:n]

    def transceive(self, apdu):
        """T=0 reader semantics: 61xx / 6Cxx are visible"""
        return self._call(self.lib.t0_transceive, apdu)

    def process_apdu(self, apdu):
        return self._call(self.lib.euicc_process_apdu, apdu)

    def iface_transceive(self, iface, apdu):
        out = self._out()
        n = self.lib.euicc_iface_transceive(iface, apdu, len(apdu), out, 20000)
        return out.raw[:n]

    def console(self, line):
        out = self._out(4096)
        n = self.lib.euicc_console(line.encode(), out, 4096)
        return out.raw[:n].decode()

    def ccid(self, msg):
        return self._call(self.lib.ccid_process, msg, rmax=self.lib.const['CCID_MAX_MSG'] + 600)

    def tick(self):
        self.lib.euicc_tick()

    def flush(self):
        self.lib.euicc_flush()

    def heap(self):
        """the core's heap (bytes): in use, peak, largest block, failed allocations"""
        out = (ctypes.c_size_t * 4)()
        self.lib.euicc_host_heap(out)
        return tuple(out)

    def has_javacard(self):
        """the core was built with the Java Card runtime (freeEUICC's rjcvm/ submodule)"""
        try:
            return bool(self.lib.euicc_has_javacard())
        except AttributeError:
            return False

    def heap_limit(self, limit=0, block_limit=0):
        """restart the peak; allocations beyond limit bytes in use, or larger than block_limit, fail"""
        self.lib.euicc_host_heap_limit(limit, block_limit)

    def ble_cfg(self, proto=None):
        """the BLE settings: (protocol, name, password) of the primary protocol, or of proto"""
        c = Struct(self.lib, 'euicc_ble_cfg_t', self.lib.euicc_ble_cfg())
        if proto is None:
            return (c.get('proto'), c.raw('name').split(b'\0')[0].decode(),
                    c.raw('password').split(b'\0')[0].decode())
        q = Struct(self.lib, 'euicc_ble_proto_cfg_t', self.lib.euicc_ble_cfg() +
                   self.lib.field('euicc_ble_cfg_t', 'p')[0] + proto * self.lib.sizeof('euicc_ble_proto_cfg_t'))
        return (proto, q.raw('name').split(b'\0')[0].decode(), q.raw('password').split(b'\0')[0].decode())

    def ble_protos(self):
        """the advertised protocols, primary first"""
        c = Struct(self.lib, 'euicc_ble_cfg_t', self.lib.euicc_ble_cfg())
        n = c.get('nprotos')
        raw = c.raw('protos')
        w = len(raw) // self.lib.const['EUICC_BLE_MAX_ADV']
        return [int.from_bytes(raw[i * w:(i + 1) * w], 'little') for i in range(n)]
