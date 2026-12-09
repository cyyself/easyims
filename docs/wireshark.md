# Wireshark

easyims can copy what phones send and get inside the IMS network to Wireshark: SIP, RTP (calls, which Wireshark plays as AMR) and DNS. The inner IPsec of SIP is already removed, so nothing needs keys. It works for phones on Wi-Fi Calling (through the IPsec tunnel) and on LTE (in Open5GS mode) alike.

It's off unless you ask. **The copies hold calls and texts:** capture only your own phones.

```toml
[capture]
dir = "captures"            # a pcap file per phone, named by its number
udp = "127.0.0.1:5555"      # live, to Wireshark's udpdump
imsi = ["001010000000001"]  # only these SIMs; leave it out for all
```

Use `dir`, `udp`, or both. Files are created mode 0600 and stop growing at 200 MB each; delete them when you're done.

## Live

1. In Wireshark, start the capture interface **UDP Listener remote capture (udpdump)**, with listen port `5555` and payload type `ipv6`. (Command line: `extcap/udpdump --extcap-interface=udpdump --capture --fifo=FILE --port=5555 --payload=ipv6`.)
2. Start easyims with `udp = "127.0.0.1:5555"`. udpdump can be on another computer: give its address instead, and keep in mind the packets travel unencrypted.

## What Wireshark needs to know

SIP on easyims's protected port isn't recognized by itself. In Wireshark: *Analyze → Decode As*, `UDP port 6100` and `TCP port 6100` as SIP. For calls, turn on *Analyze → Enabled Protocols → rtp_udp*. Then *Telephony → VoIP Calls* shows the calls.

With tshark:

```sh
tshark -r captures/1001.pcap -d udp.port==6100,sip -d tcp.port==6100,sip -o rtp.heuristic_rtp:TRUE
```

## What isn't in it

- IKE and the tunnel's ESP: what's captured is what's inside the tunnel.
- Phones on another easyims server: each server captures its own phones.
- Before a phone has a tunnel (over LTE, before it registers), its packets go to `unknown-<prefix>.pcap`, and only when no `imsi` list is given.
