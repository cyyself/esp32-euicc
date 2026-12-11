# Tracing the APDUs with Wireshark

The firmware can trace what a terminal exchanges with the card, to watch how a
phone uses the SIM:

* **the SIM contacts**: the T=0 exchanges as they go over the line (the ATR, a
  PPS, and each command with its data and status word; procedure bytes left out);
* **the host interfaces**: each APDU and its response over USB (CCID), BLE and
  the console's `apdu` / `cardreset`.

Wireshark decodes the trace without plugins: its "GSM SIM" dissector names the commands and files
(`SELECT File EF.IMSI`, `READ BINARY`, `AUTHENTICATE`), decodes SIM Toolkit
commands (`FETCH Proactive Command REFRESH`) and the status words, and from
Wireshark 4.6 its SGP.22 / SGP.32 dissectors decode the eSIM commands to the
ISD-R (older versions show their STORE DATA bytes as they are). A file's
contents (READ BINARY data) are shown as bytes.

In the pcapng streams (over USB through `tools/trace_pcap.py`, and the Wi-Fi TCP
stream) each exchange is two packets, the command from the terminal to the card and the
card's answer back, so Wireshark's Source and Destination columns show which way the
bytes went, and it pairs each answer with its command (`gsm_sim.response_to`). Both
packets carry the time the exchange ended (so Wireshark's `gsm_sim.response_time` is
0, not how long the card took). The addresses also say which interface:

| Terminal → card | Interface |
|---|---|
| `10.0.0.1` → `10.0.0.2` | the phone (or reader) on the SIM contacts |
| `10.0.1.1` → `10.0.1.2` | the USB host |
| `10.0.2.1` → `10.0.2.2` | the BLE app |
| `10.0.3.1` → `10.0.3.2` | the console's `apdu` / `cardreset` |

With *View → Name Resolution → Resolve Network Addresses* they read `phone → card`,
`card → phone`, `usb-host`, `ble-app`, `console` (the capture names them). Filter one
interface with e.g. `ip.addr == 10.0.0.1`. The ATR and a PPS answer come from the card,
a PPS request goes to it.

Each packet's comment (`frame.comment`, which can be a column) gives the record's
sequence number and source: a gap in the numbers is records the board dropped. It also
says what is not as it went over the line: "cut" for a long answer whose middle was
left out (its start and status word kept), and "Le 00 added" for a command with data
that the card answered with `61xx` / `9Fxx`: on T=0 such a command goes without its
Le, which Wireshark's decoders want.

The UDP datagrams are the GSMTAP records as they are, one per exchange, as osmocom
SIMtrace sends them: Wireshark decodes them too, but they do not say which bytes went
which way.

The trace is off by default. It is not encrypted: it shows PINs (VERIFY), the
IMSI and authentication data. Profile keys stay out of it: a profile arrives
encrypted. `trace off` turns every sink off; the settings are kept in the system
NVS (`flash_euicc.py` without `--keep-data` erases them, and so does the console's
`factory-reset`, with Wi-Fi's).

## Over USB (every build)

The trace goes to the console as `T:` lines, readable as they are:

```
T:<seq> <µs since boot> <source> <sub-type>[+] <to card> <from card>
T:12 8123456 0 0 00B0000009 9894103254769810329000
```

(the bytes as hex, `-` for none; the source 0 the SIM contacts, 1 USB, 2 BLE, 3 the
console; the sub-type 0 an APDU, 1 the ATR, 2 and 3 a PPS request and answer; "+" a
response cut), and `tools/trace_pcap.py` turns them into the pcapng stream above (it
also finds a record written after the start of a command being typed on the console):

```sh
# on the console: trace usb on   (kept across restarts)
tools/trace_pcap.py /dev/ttyACM0 | wireshark -k -i -            # the console port
tools/trace_pcap.py /dev/ttyACM0 -o sim.pcapng                   # or to a file
# a board on another machine (tools/serial_pipe.py there):
ssh mac python3 serial_pipe.py /dev/cu.usbmodem1101 | tools/trace_pcap.py - | wireshark -k -i -
```

The other console lines go to standard error. The console port is the ESP32-C6's
own USB port, or the ESP32-S3's USB-UART port: at its 115200 baud about 5 KB/s
of trace gets through, so a profile download over the SIM contacts can lose
records (the board drops them rather than slowing the card; the sequence
numbers show where).

## Over Wi-Fi (a build option)

Wi-Fi makes the app about 2.2 MB (ESP32-C6) or 2.0 MB (ESP32-S3), more than the
standard layout's 1984 KB app slot, so it needs the large-app layout (the default).
Most of the
added code is Espressif's precompiled Wi-Fi libraries (about 265 KB), mbedTLS for
WPA2/WPA3, lwIP and the WPA supplicant; `firmware/sdkconfig.defaults` already
leaves out what a station does not need (SoftAP, WPA2-Enterprise, OWE, IPv6).
Add to
`firmware/<chip>/sdkconfig.defaults`:

```
CONFIG_EUICC_WIFI_TRACE=y
```

then build, `firmware/mkimage.sh` (it takes `partitions-large-app.csv`), and
flash with `tools/flash_euicc.py`: with `--keep-data` it moves the card data of
a board that has the standard layout (from 0x200000 to 0x300000). Do not flash
the app alone onto such a board: it would overwrite the card data.

On the console:

```
wifi scan                   the networks around, the strongest first
wifi <ssid> [<password>]    the network to join (no password: an open one); Wi-Fi on
wifi "<ssid>" [<password>]  an SSID with spaces, in double quotes
wifi on | wifi off          Wi-Fi on or off (kept across restarts)
wifi forget                 no network
wifi                        the state: on/off, the network, the board's address
trace tcp on                a TCP server on port 4729: a pcapng stream to the last client
trace allow <a>[/<n>],...   only these TCP clients (addresses, networks; trace allow off: any)
trace udp <pc-ip>[:<port>]  GSMTAP datagrams to that IPv4 address (port 4729 by default)
trace                       the sinks, the board's address, the TCP client, the counts
```

```sh
nc esp32-euicc 4729 | wireshark -k -i -        # TCP: every record, in order
wireshark -k -i <interface> -f 'udp port 4729'  # UDP: capture on the PC's interface
```

The board asks DHCP for the name `esp32-euicc` (`CONFIG_LWIP_LOCAL_HOSTNAME`), which
most home routers put in their DNS; else use the address `wifi` shows.

Any host on the network may connect to the TCP server unless an allowlist is set:
`trace allow 192.168.1.20` (one PC), `trace allow 192.168.1.0/24,10.0.0.5` (a
network and a PC). A client that is not on it is refused (and logged); one already
connected is dropped when the list leaves it out. The list is kept across restarts;
`trace allow off` lets any client connect again. A stored list the board cannot read
allows no client (set it again). The board has IPv4 only.

With `CONFIG_EUICC_STK_DEBUG_MENU=y` the SIM Toolkit menu has the same settings
under "Debug" ([usage.md](usage.md#the-sim-toolkit-menu)), from the phone the card
sits in: under "Wi-Fi" turn it on, search the networks and choose one (its
password is asked for; a phone without GET INPUT can choose only an open one), and
read the board's address under "Show Wi-Fi status"; under "Trace" turn the TCP
trace on. A card reset by the phone during a search ends the search.

Wi-Fi is on or off on its own, not with the trace; while it is on it joins the
network set, and again when the link drops. Once it has joined, SNTP sets the
clock, so the records carry the real time. The TCP and UDP traces send while Wi-Fi
is up. TCP delivers every record it is given; a client that stalls for half a
second is dropped. Over UDP the network itself may lose records (the frame numbers
show it), and the datagrams are GSMTAP alone: no comment says which bytes went
which way (Wireshark's GSM SIM dissector still decodes them).
