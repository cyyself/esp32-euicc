# Tracing the APDUs with Wireshark

The firmware can trace what a terminal exchanges with the card, to watch how a
phone uses the SIM:

* **the SIM contacts**: the exchanges as they go over the line (the ATR, a PPS, and
  each command with its data and status word; T=0's procedure bytes left out). In a
  T=1 session each APDU is one record, as the terminal sent it (with its Le; a case 1
  command gets a P3 of `00`) and with the response the card sent; the blocks
  (chaining, R- and S-blocks, WTX) are not traced;
* **the host interfaces**: each APDU and its response over USB (CCID), BLE and
  the console's `apdu` / `cardreset`;
* **the [relay](#relay)**: the phone uses another card through the board: a virtual
  eUICC, another freeEUICC-HW board, or another ISO 7816 chip.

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
| `10.0.4.1` → `10.0.4.2` | another board's phone ([vpcd serve](#a-board-lends-its-own-card)) |

With *View → Name Resolution → Resolve Network Addresses* they read `phone → card`,
`card → phone`, `usb-host`, `ble-app`, `console` (the capture names them). Filter one
interface with e.g. `ip.addr == 10.0.0.1`. The ATR and a PPS answer come from the card,
a PPS request goes to it.

Each packet's comment (`frame.comment`, which can be a column) gives the record's
sequence number and source: a gap in the numbers is records the board dropped. It also
says what is not as it went over the line: "cut" for a long answer whose middle was
left out (its start and status word kept), and "Le 00 added" for a command with data
that the card answered with `61xx` / `9Fxx`: on T=0 such a command goes without its
Le (on T=1, one the terminal sent without Le), which Wireshark's decoders want.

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
console, 4 the relay; the sub-type 0 an APDU, 1 the ATR, 2 and 3 a PPS request and answer; "+" a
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
WPA2/WPA3, lwIP and the WPA supplicant; `firmware/esp32/sdkconfig.defaults` already
leaves out what a station does not need (SoftAP, WPA2-Enterprise, OWE, IPv6).
Add to
`firmware/esp32/<chip>/sdkconfig.defaults`:

```
CONFIG_EUICC_WIFI_TRACE=y
```

then build, `firmware/esp32/mkimage.sh` (it takes `partitions-large-app.csv`), and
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
wifi                        the state: on/off, the network, the board's address and MAC,
                            the access point's MAC (BSSID) and signal strength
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

## Relay

The phone uses another card through the board, over Wi-Fi, and the trace shows what the
two say to each other. The card is one of three:

* **a virtual eUICC**: this repository's eUICC core running on a computer (the host
  build the tests use, `vpcd_server.py --virtual`), to test a change of the core with a
  phone without flashing the board, with the core's log on the terminal and a debugger
  at hand;
* **another freeEUICC-HW board**: its eUICC, which it lends
  ([below](#a-board-lends-its-own-card)), to use a board's profiles from a phone in
  another board;
* **another ISO 7816 chip** in a card reader of a computer (`vpcd_server.py --reader`), to
  trace how a phone talks to it.

```
phone -- SIM contacts --> board -+-- Wi-Fi, TCP --> computer: vpcd_server.py --> virtual eUICC
                           |     |                                              or a card in a PC/SC reader
                           |     +-- Wi-Fi, TCP --> another freeEUICC-HW board ("vpcd serve")
                           +--> the trace (USB, TCP or UDP) --> Wireshark
```

It is a debug feature, off by default. Add to the Wi-Fi build above:

```
CONFIG_EUICC_VPCD_CLIENT=y
CONFIG_EUICC_STK_DEBUG_MENU=y       # to switch it on the phone
```

**On the computer**, `tools/vpcd_server.py` (Python's standard library only) gives the
board the card:

```sh
cargo +stable build -p shim-host --release               # a virtual eUICC: the core
tools/vpcd_server.py --virtual /tmp/euicc --allow 192.168.1.20

tools/vpcd_server.py --list                                # or a reader: the readers, the ATR of each card
tools/vpcd_server.py --reader AK9563 --allow 192.168.1.20   # this reader's card, to this board
```

`--reader` is a part of the reader's name (not needed with one reader), `--allow` the
board's address (`--allow-any`: every computer that reaches the port), `--port` the port
(35963 by default, vpcd's). It prints each command's header, status word and time, with `-v` the
data too. A reader needs pcsc-lite (Debian: `pcscd`), and its card is used exclusively.
Over SSH `pcscd` may refuse a user without a local session: use `sudo`.

`-o` writes the trace on the computer, so the board's is not needed: pcapng to a file, or
with `-` to Wireshark. It shows what the card itself gets and answers, without the item
the board adds to its menu, and each command and answer has its own time (Wireshark's
`gsm_sim.response_time` is how long the card took). The phone's PPS stays with the board.

```sh
tools/vpcd_server.py --reader AK9563 --allow 192.168.1.20 -o - | wireshark -k -i -
# the reader on another machine (with trace_pcap.py beside the script):
ssh pc sudo python3 vpcd_server.py --reader AK9563 --allow 192.168.1.20 -o - | wireshark -k -i -
```

`--virtual` keeps the virtual card's storage in the directory given, the same as
`--state` of `tools/lpac_bridge.py`, which can download profiles into it (not while
`vpcd_server.py` runs). `EUICC_LOG=3` shows the core's debug log. After a change, build the
library and start `vpcd_server.py` again: the board connects again, and the phone's next
card reset runs the new core.

**On the board's console:**

```
vpcd client <ip>[:<port>]       the computer (port 35963 by default), and the relay on
vpcd client on | vpcd client off   kept across restarts
vpcd client forget              no computer
vpcd                            the state: the connection, whose the phone's session is
```

or on the phone, with the debug menu: SIM Toolkit → Debug → Trace → vpcd client. While the phone
uses the other card it shows that card's toolkit menu instead, with an item the board
adds, **Use the board's eUICC**, which turns the relay off (a card without a menu gets
one with this item).

* **When the phone changes:** a card session, from one card reset to the next, is the
  other card's if the relay is connected when it starts, else the board's eUICC's. When
  the relay connects, and when it is turned off, the board asks the phone to reset the
  card (REFRESH, once a toolkit menu open on it is closed), which the phone fetches at
  its next command, often a poll some 30 seconds later. If it does not (or, to go back,
  in a build without the debug menu), restart the phone.
* **What the board's trace shows:** each command and answer as they are, `61xx` and `6Cxx`
  included in a T=0 session (T=1: below), but for three things. A session starts with two ATRs, the board's (which
  the phone got, with the board's speed) and then the other card's. In a debug-menu
  build the card's SET UP MENU has the added item, and no item icons or text
  attributes. And the times include the way to the computer and back.
* **T=1:** in a T=1 session the board sends the other card each command as a T=0 TPDU
  and fetches what it announces (`61xx`, `6Cxx`, the data of a warning) with GET
  RESPONSE itself, as a T=0 terminal's transport layer does; the trace shows the
  command and the whole answer, not those GET RESPONSE commands.
* **Command data:** T=0 does not say whether a command has data. The board knows the
  commands of ISO 7816-4, TS 102 221 and GlobalPlatform, and takes any other with a P3
  other than 0 as one with data.
* **Failures:** if the computer, the link or the card fails during a command, the later
  commands of the session get `6F00` until the phone resets the card (restart it). No
  command is sent twice, as the first may have run. A connection lost between two
  commands is made again, but the session does not go on: the card may have been reset
  meanwhile, and the messages cannot tell.
  While the card cannot be used (one taken out of the reader), the phone's new sessions
  are the board's eUICC's.
* **The board's eUICC** stays usable over USB and Bluetooth meanwhile.

### A board lends its own card

A board can also be the other end, in place of the computer: its eUICC is then the card
of a phone in another board. On the console of the board that lends it:

```
vpcd serve <a>[/<n>],...   lend this card to these boards (addresses, networks), on port 35963
vpcd serve off             kept across restarts, as the list is
```

or in its SIM Toolkit menu, Debug → Trace → vpcd client → Lend this card; and on the other
one `vpcd client <address of the first>`. One board at a time uses the card,
and only while no phone uses it through the lending board's own SIM contacts: while the
slot is empty, or its phone is itself relayed to another card. When that changes, the
other phone's next session is its own board's eUICC again. Its commands are in the
lending board's trace as `10.0.4.1` → `10.0.4.2` ("relay").

### The messages

The relay speaks the messages of vsmartcard's virtual smart card reader
([vsmartcard](https://frankmorgner.github.io/vsmartcard/virtualsmartcard/README.html)):
the board is the reader (vpcd), the computer or the lending board the card (vicc), which
listens, as `vicc --reversed` does. A message is the length of its payload (2 bytes,
big-endian) and the payload: from the board a control byte (`00` power off, `01` power on,
`02` reset, `04` the ATR, please) or a command APDU, from the card the ATR or the answer to
a command. A card that cannot answer closes the connection. So other programs that speak
them can be the computer's end too:

* freeEUICC's `freeeuicc vpcd --listen 35963 --allow <the board's address>` (the
  `freeEUICC/` submodule's command line): the standard eUICC this board's card is built
  on, with its own state, as the phone's card;
* vsmartcard's `vicc --type relay --reversed --reader <n>` for a card in a reader
  (without `vpcd_server.py`'s trace and checks; not tried here).

The lending board serves any vpcd in reversed mode the same way: a computer's PC/SC
programs then see its eUICC as a card in a reader.

### Security

The connection is neither encrypted nor authenticated. Anyone on the way
can read what the phone and the card exchange, PINs and authentication results included,
and a computer that `--allow` names can use the card. The same goes for a board that lends
its card: its client has all the rights of a phone, so it can use and change the profiles.
Use it on a network you trust, and allow the one board only.
