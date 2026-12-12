# Easy IMS

Wi-Fi Calling for your own test SIMs, in one program. Make a SIM, put it on your phone, and the phone calls and texts your other test phones over any Wi-Fi.

<p>
<img src="docs/images/iphone-wifi-calling.webp" alt="iPhone Control Center: the test line, Carrier Lab WiFi" width="260">
<img src="docs/images/xiaomi-wlan-calls.webp" alt="Xiaomi SIM card settings: Make calls using WLAN on, VoWiFi in the status bar" width="260">
</p>

> **Not for emergency calls.** Easy IMS can't reach emergency services or any real phone number. Keep a working line in the phone.

Tested with iPhone and Xiaomi phones: calls and texts over Wi-Fi Calling.

## Quick start

You need:

- a Linux or macOS computer on the same network as the phones, with [Rust](https://rustup.rs) and a C compiler
- a phone that takes a second eSIM: iPhone or Xiaomi
- a Wi-Fi network with IPv6 (for the easy DNS in step 4)

### 1. Build

In the source folder:

```sh
cargo build --release
```

### 2. Make a SIM

```sh
./target/release/easyims sim add 1001
```

`1001` is the SIM's phone number. It prints the SIM's ICCID, IMSI, Ki and OPc. Make a second one, `1002`, for a second phone.

To put the SIM on a phone, use an eSIM provisioning (RSP) service that makes test eSIMs from these values, such as [Simlessly](https://rsp.simlessly.com/): enter the ICCID, IMSI, Ki and OPc as printed, and it gives an activation code for the phone.

<img src="docs/images/simlessly.webp" alt="easyims sim add 1001, and its values entered in Simlessly's Generate AC form" width="640">

On the iPhone, go to Settings › Cellular › Add eSIM › Use QR Code, and scan the code:

<p>
<img src="docs/images/iphone-scan-qr.webp" alt="iPhone scanning Simlessly's eSIM QR code (masked here)" width="260">
<img src="docs/images/iphone-esim-done.webp" alt="iPhone: Cellular Setup Complete, the Carrier Lab eSIM is active" width="260">
</p>

Keep Ki and OPc secret: anyone who has them can clone the SIM.

### 3. Start the server

```sh
sudo ./target/release/easyims serve
```

macOS doesn't need `sudo`. Allow UDP ports 500 and 4500 in your firewall.

### 4. Point the phone's DNS at the server

A phone finds Wi-Fi Calling's server (the ePDG) by DNS. [Easy ePDG DNS](https://easyepdg-dns.cyyself.name/) answers with your computer's address, if you use a DNS server address made of it:

```
2406:840:f990:e9d6 : 0 001 :  01 : 192.168.1.1
prefix               0 MCC   MNC   your computer's IPv4
```

For a computer at `192.168.1.1`, that's `2406:840:f990:e9d6:1:1:192.168.1.1`. Every other name still works as usual. On an iPhone, enter it in Settings › Wi-Fi › (i) next to the network › Configure DNS › Manual:

<img src="docs/images/iphone-dns.webp" alt="iPhone Configure DNS: Manual, with the Easy ePDG DNS server" width="300">

Turn off the phone's VPN and Private DNS. (No IPv6? See [Your own DNS](#your-own-dns).)

### 5. Turn on Wi-Fi Calling

- **iPhone:** turn on Wi-Fi Calling for the test line (Settings › Cellular › the line), then turn airplane mode on and Wi-Fi back on. The line's name ends in "WiFi" once it's connected.

  <img src="docs/images/iphone-line-settings.webp" alt="iPhone settings for the test line: Network Selection Carrier Lab WiFi, Wi-Fi Calling on" width="300">

- **Xiaomi:** dial `*#*#869434#*#*` first: Xiaomi allows Wi-Fi Calling only for SIMs it knows, and this skips that check. Then turn on "Make calls using WLAN" in the line's SIM card settings. The status bar shows VoWiFi once it's connected (see the picture at the top).

The server prints:

```
ike: tunnel up for 00101... (MSISDN: 1001) at 192.168.1.7:4500
ims: 1001 registered
```

### 6. Call and text

Connect the second phone the same way, and dial `1002` from the first, using the test line. Then send it a text. A text to a phone that's off arrives when it's back.

## No second phone?

`easyims-phone` is a phone for your computer: it makes and takes calls and texts, in your browser.

```sh
cargo build --release --features phone
./target/release/easyims-phone
```

It opens in the browser: enter a SIM's IMSI, Ki and OPc and your computer's address in Settings.

<p>
<img src="docs/images/phone-keypad.webp" alt="easyims-phone: the keypad" width="32%">
<img src="docs/images/phone-messages.webp" alt="easyims-phone: messages" width="32%">
<img src="docs/images/phone-call.webp" alt="easyims-phone: in a call, with mute and keypad" width="32%">
</p>

More, such as several phones at once and the command line, in [docs/phone.md](docs/phone.md).

## If it doesn't work

| The server shows | Try |
|---|---|
| Nothing | The phone isn't reaching the server. Check its DNS setting, VPN and Private DNS (both off), and your firewall. |
| `unknown IMSI` | Add the SIM with `easyims sim add`. |
| `Ki or OPc doesn't match` | Check the eSIM's values. A common mistake is entering OPc as OP. |
| `offers nothing we support` | The phone's encryption isn't supported. Please report that line. |
| `unknown subscriber "001010123456789"` after `tunnel up` | The eSIM came from a test profile whose ISIM kept its own identity. Make it with Simlessly, or with `easyims sim esim` (below). |
| `tunnel up`, but never `registered` | Set `log_sip = true` in `easyims.toml`, and look for the last message. |
| Calls connect without sound | The phones may have no codec in common: Easy IMS doesn't convert. |

After restarting the server, turn airplane mode on and off on each phone.

`easyims log` shows what the phones did: connected, registered, calls and texts (`easyims log 1001` for one phone).

## More

### Related Projects

- [Carrier Lab](https://3gpp.cyyself.name/)
- [Easy ePDG DNS](https://github.com/cyyself/easyepdg-dns)
- [esp32-euicc](https://github.com/cyyself/esp32-euicc)
- [freersp](https://github.com/cyyself/freersp)

### Your own DNS

Instead of Easy ePDG DNS, your Wi-Fi network's DNS server can answer the ePDG's name, which the server prints when it starts (`epdg.epc.mnc001.mcc001.pub.3gppnetwork.org` for MCC 001, MNC 01), with your computer's address:

- **dnsmasq** (and OpenWrt, under Network › DHCP and DNS › Addresses): `address=/epdg.epc.mnc001.mcc001.pub.3gppnetwork.org/192.168.1.1`
- **Pi-hole** (Local DNS Records) or **AdGuard Home** (DNS rewrites): the same name and address
- **Unbound:** `local-data: "epdg.epc.mnc001.mcc001.pub.3gppnetwork.org. A 192.168.1.1"`

Check from another computer with `dig epdg.epc.mnc001.mcc001.pub.3gppnetwork.org @your-dns-server`. Phones then need no DNS setting, but their VPN and Private DNS must still be off.

### Managing SIMs

- `easyims sim list` lists them, `sim show 1001` shows one with its keys, `sim remove 1001` removes one.
- `easyims sim import 1001 IMSI` adds a SIM you already have, and asks for its Ki, OPc and ICCID (Enter for none). `easyims sim import 1001 IMSI KI OPC [ICCID]` takes them from the command line instead, for scripts; other users can see a command line while it runs, and the shell keeps it in its history.
- `easyims sim replace 1001` gives 1001 a new SIM: a new random IMSI, ICCID, Ki and OPc. The number and its settings stay; make a new eSIM from what it prints.
- `easyims sim edit 1001` changes 1001's IMSI, ICCID, Ki or OPc, for example to match a SIM you already have. It asks for each; press Enter to keep one.
- `easyims sim set 1001 volte=off wifi=off` turns a SIM's Wi-Fi Calling, VoLTE (with Open5GS) or Wi-Fi login (over RADIUS) off or on. All are on at first.
- Add `--json` for scripts.

The SIMs are in `easyims-data/easyims.db` (SQLite), readable only by you.

### eSIM profile files

For an SM-DP+ of your own, Easy IMS can write a whole eSIM profile package (`.der`). It fills in a GSMA TS.48 test profile:

```sh
wget https://gitea.osmocom.org/sim-card/pysim/raw/branch/master/smdpp-data/upp/TS48v3_SAIP2.1_NoBERTLV.der
./target/release/easyims sim esim 1001 TS48v3_SAIP2.1_NoBERTLV.der 1001.der
```

It writes the SIM's IMSI, ICCID, Ki and OPc (Milenage), and takes out the test profile's ISIM, whose own identity would otherwise be used for IMS. If a phone insists on an ISIM, add `--isim` to keep it, with the SIM's identity. `1001.der` holds the keys: it's readable only by you, and git ignores `*.der`. easyims-phone can load such a file too.

### Other setups

- [Open5GS](docs/open5gs.md): VoLTE, and moving between LTE and Wi-Fi. Set the SMF's `mtu` to 1450, or iPhones lose IMS on LTE
- [strongSwan](docs/strongswan.md) as the ePDG, over RADIUS
- [Several servers](docs/cluster.md) sharing SIMs, calls and texts
- [Wireshark](docs/wireshark.md): look inside the tunnels

Settings are in [easyims.example.toml](easyims.example.toml).

### What's tested

| | Tested with |
|---|---|
| Tunnel: IKEv2, EAP-AKA and EAP-AKA′ | iPhone, Xiaomi, simulated phone, Wireshark |
| IMS registration, with inner IPsec | iPhone, Xiaomi, simulated phone |
| Calls | iPhone, Xiaomi, simulated phone |
| SMS | iPhone, Xiaomi, simulated phone |
| [Open5GS](docs/open5gs.md): VoLTE and handover | Simulated phone and Open5GS |
| [strongSwan](docs/strongswan.md) as the ePDG, over RADIUS | Simulated phone and RADIUS client |
| [Several servers](docs/cluster.md) sharing SIMs, calls and texts | Simulated phones, two servers on one computer |
| [easyims-phone](docs/phone.md) | Easy IMS, the simulated phone, two copies of itself |

The simulated phone is written separately from the server, and Wireshark agrees with the tunnel's encryption. Other phones may still find something.

## License

[MIT](LICENSE), except two parts that come from other projects and keep their licences:

- [`amr/`](amr), the AMR and AMR-WB codecs, ported from opencore-amr and vo-amrwbenc: [Apache License 2.0](amr/LICENSE), with its [NOTICE](amr/NOTICE).
- [`open5gs/open5gs.patch`](open5gs/open5gs.patch), changes to Open5GS: AGPL-3.0, like Open5GS.
