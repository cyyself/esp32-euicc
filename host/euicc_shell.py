#!/usr/bin/env python3
"""euicc_shell: line based front end for the eUICC core, used by the host
tests and the lpac bridge.

stdin, one command per line:
  <hex APDU>       prints the response as hex (T=0 reader semantics: 61xx /
                   6Cxx are visible, like a PC/SC T=0 reader)
  !<hex APDU>      raw APDU processing without T=0 emulation
  RESET            card reset, prints the ATR
  IF <n>           the interface of the following commands: 0 the SIM contacts
                   (default), 1 USB, 2 BLE; on 1 or 2, RESET is that interface's
                   "power on" with no terminal session active
  TICK / FLUSH     persistence
  JAVACARD         1 if the core has the Java Card runtime (applets), else 0
  STATUS           dump the profile list to stderr
  CONSOLE <line>   serial-console command; the reply's lines joined with '|'
  HEAP [<limit> [<largest block>]]   the core's heap: "in-use peak largest
                   failures" (bytes); with arguments, restarts the peak and sets a
                   budget beyond which allocations fail (0: none), as on a board
                   without PSRAM
  QUIT
Environment: see host/pyeuicc.py; EUICC_DEFAULT_DP sets the default SM-DP+.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pyeuicc  # noqa: E402


def hex2bin(s):
    s = ''.join(s.split())
    if len(s) % 2:
        s = s[:-1]
    try:
        return bytes.fromhex(s)
    except ValueError:
        return None


def main():
    card = pyeuicc.Euicc(default_dp=os.environ.get('EUICC_DEFAULT_DP'))
    lib = card.lib
    out = sys.stdout
    iface = 0
    for line in sys.stdin:
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line == 'QUIT':
            break
        if line.startswith('IF '):
            iface = int(line[3:])
            r = 'OK'
        elif line == 'RESET' and iface:
            lib.euicc_set_terminal_active(False)
            lib.euicc_iface_reset(iface)
            r = card.atr().hex().upper()
        elif line == 'RESET':
            lib.euicc_set_terminal_active(True)
            card.card_reset()
            r = card.atr().hex().upper()
        elif line == 'JAVACARD':
            r = '1' if card.has_javacard() else '0'
        elif line in ('TICK', 'FLUSH', 'STATUS'):
            {'TICK': lib.euicc_tick, 'FLUSH': lib.euicc_flush, 'STATUS': lib.euicc_dump_status}[line]()
            r = 'OK'
        elif line == 'HEAP' or line.startswith('HEAP '):
            args = [int(x) for x in line.split()[1:]]
            if args:
                card.heap_limit(*args[:2])
            r = '%d %d %d %d' % card.heap()
        elif line.startswith('CONSOLE '):
            reply = card.console(line[8:])
            r = '|'.join(reply.rstrip('\n').split('\n')) if reply else 'ERR unknown command'
        else:
            raw = line.startswith('!')
            apdu = hex2bin(line[1:] if raw else line)
            if apdu is None or len(apdu) < 4 or len(apdu) > 300:
                r = 'ERROR'
            else:
                if iface and not raw:
                    r = card.iface_transceive(iface, apdu).hex().upper()
                else:
                    r = (card.process_apdu(apdu) if raw else card.transceive(apdu)).hex().upper()
        out.write(r + '\n')
        out.flush()
    card.flush()
    return 0


if __name__ == '__main__':
    sys.exit(main())
