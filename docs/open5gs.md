# With Open5GS

easyims can work next to an Open5GS LTE network: the same numbers work over LTE and Wi-Fi, and a phone can move between them, even during a call. You don't need Kamailio or strongSwan. Linux only.

> Tested against a simulated Open5GS, and with iPhones (iOS 27.2.1) on a real eNB with Open5GS `main` and the patches below.

```
              HSS   SMF   PCRF
               |     |     |      Diameter SWx, S6b, Rx; GTP S2b
 Wi-Fi ===== easyims ePDG --- UPF --- easyims IMS
 LTE --- eNB --- SGW --------- UPF ---'
```

## What Open5GS needs

| You want | Open5GS |
|---|---|
| VoLTE, and Wi-Fi Calling with the same numbers | Unmodified, with `mtu: 1450` in `smf.yaml` (step 2): with Open5GS's usual 1400, iPhones lose IMS on LTE |
| Moving between LTE and Wi-Fi | Six patches, below, and the same `mtu: 1450` |

Based on Open5GS `main` of 29 November 2026, handover needs these changes, which weren't in it yet. They're in [`open5gs/open5gs.patch`](../open5gs/open5gs.patch), with how to apply it in [`open5gs/README.md`](../open5gs/README.md):

| Part | Change | Without it |
|---|---|---|
| SMF | Release UE IP hash entries only if owned by the session | The session that stays loses its traffic |
| SMF, UPF | Keep the UE IP when a PDN connection moves | The phone gets a new address, and calls drop |
| SMF | Deactivating a released session isn't an error | Handover can fail |
| PCRF | Keep the IP binding of another Gx session | QoS requests fail after a handover |
| PCRF | Move Rx sessions to the new Gx session | The call loses its voice bearer |
| MME | Release all E-RABs of a PDN connection | A call can't come back to LTE |

Changes that other setups need, and easyims doesn't: S2b without an AAA server (easyims is the AAA server), and short numbers in the HSS (easyims keeps the numbers).

A phone can move from LTE to Wi-Fi only if it also has another LTE session, such as `internet`: Open5GS insists.

## Set up

**1. Let easyims connect.** Add this to `hss.conf`, `smf.conf` and `pcrf.conf` in Open5GS's `freeDiameter` folder:

```
ConnectPeer = "easyims.localdomain" { ConnectTo = "127.0.0.30"; No_TLS; };
```

**2. Tell LTE phones where the IMS is, and their MTU.** In `smf.yaml`:

```yaml
smf:
  p-cscf:
    - fd00:ea51:1e55::1
  mtu: 1450
```

iPhones need `mtu: 1450`, not Open5GS's usual 1400: they send SIP over UDP in 1448-byte fragments on LTE, and with 1400 their modem drops them (see "A phone loses IMS on LTE" in [If it doesn't work](#if-it-doesnt-work)). 1450 still fits GTP-U over IPv4 on 1500-byte Ethernet between the eNB and the core.

**3. Give subscribers an `ims` APN** with type IPv6 and QCI 5. For call QoS, add PCC rules with QCI 1 (voice) and 2 (video). easyims asks the PCRF for a bearer per stream: QCI 1 for sound and QCI 2 for video (GSMA IR.94), at 128 kbit/s and 2 Mbit/s (twice the 960 kbit/s our SDP allows video: a phone sending all of that, with IP headers, filled a 1 Mbit/s bearer and paused its video); Open5GS's PCRF sizes them from that request, not from the rules' MBR and GBR, but refuses a call whose media has no rule of its QCI. `video_bearer = false` under `[open5gs]` leaves video on the `ims` APN's default bearer instead, but phones that follow IR.94 then send no video at all.

**4. Allow forwarding:** `sysctl -w net.ipv6.conf.all.forwarding=1`

**5. Restart Open5GS,** then configure easyims. If Open5GS uses its sample addresses, this `easyims.toml` is enough:

```toml
[open5gs]
```

Otherwise, see [easyims.example.toml](../easyims.example.toml).

**6. Give each SIM a number.** The keys stay in Open5GS:

```sh
easyims sim link 1001 001010000000001
```

**7. Start it:** `sudo easyims serve`. It should print `connected to` the HSS, the SMF and the PCRF.

## Try it

1. Register one phone on LTE, and another on Wi-Fi. Call between them.
2. During the call, turn Wi-Fi off on the Wi-Fi phone. The call should continue on LTE.
3. Turn Wi-Fi back on. The call should return to it.

## Calls between LTE and Wi-Fi

On LTE, a call needs a voice bearer: capacity the network sets aside for the call's sound. easyims asks the PCRF for it once both phones have said where they want their sound, and Open5GS sets it up.

IMS phones use **preconditions** (RFC 3312) so that a phone doesn't ring before the call can have sound. In its SDP, each phone says whether its own resources are ready (`a=curr:qos local sendrecv`) or not yet (`local none`), and what it needs (`a=des:qos`). The callee only rings once its resources are ready (RFC 3312 section 6).

**The `a=inactive` habit.** Earlier versions of TS 24.229 told phones to offer `a=inactive` until their resources were ready, and to switch the sound on later with a new offer. The current version doesn't, but iPhones still do it. So the sound only comes on if someone sends a new offer with `a=sendrecv`.

**Where it breaks: a Wi-Fi caller and an LTE callee** (seen with two iPhones):

1. The caller on Wi-Fi offers `a=inactive`. Its own resources are ready at once, and it says so in its PRACK, still `a=inactive`.
2. The callee on LTE says "not ready" (`curr:qos local none`) in all its answers, rings once its bearer is up, and is answered with a 200 OK without SDP.
3. The caller must not ask the callee to confirm when it's ready (TS 24.229 6.1.2), so the callee has no duty to send an UPDATE (RFC 3312 section 7). Neither phone ever offers `a=sendrecv`.

The call connects, and neither phone sends any sound. Each phone follows the rules; together they don't work. (Setting up the callee's bearer earlier doesn't help: the iPhone still says "not ready".)

**What easyims does:** when the call is answered (after the ACK), if what the phones last agreed still leaves the sound off and they use preconditions, easyims sends each phone an UPDATE in the other's name. It offers the same media as before, with `a=sendrecv` and both ends' resources ready (`curr:qos local sendrecv`, `remote sendrecv`). The phones answer, and the sound comes on. easyims keeps the dialogs in order: its UPDATEs take a sequence number in each phone's name, so it renumbers that phone's later requests. If a phone refuses the UPDATE, the call goes on, and easyims logs it. Calls that already agreed on `a=sendrecv` get no UPDATE.

**Probably a lost UPDATE, not the iPhones' rules.** Every time easyims had to switch the sound on, the caller was a phone that sends SIP over UDP, on a network whose SMF had `mtu: 1400` (see "A phone loses IMS on LTE" in the table below: such a phone's big messages never leave it on LTE). After the SMF's `mtu` went to 1450, the same caller set up a call on its own: 183 from the callee with `conf:qos remote sendrecv`, PRACK, then the caller's own UPDATE with `a=sendrecv` and `curr:qos local sendrecv`, answered `a=sendrecv`, then 180 and 200, with nothing from easyims. So in the calls above, the caller's UPDATE (or the PRACK's SDP) was most likely a big UDP message lost on the way, and the steps above describe what got through, not what the phones meant to do. That isn't proven: the lost fragments never reached easyims. easyims still does what's above, and logs it; if a lab with `mtu: 1450` never sees `the call was answered without sound: switching it on`, it isn't needed there.

## If it doesn't work

| You see | Try |
|---|---|
| `diameter: ... refused us`, or no connection | Step 1, then restart that part of Open5GS |
| `the SMF refused ... (cause 100)` | The SMF isn't connected to easyims or the PCRF |
| `the SMF refused ... (cause 126)` | The phone has no other LTE session |
| `the HSS refused ...: unknown IMSI` | The SIM isn't in Open5GS |
| LTE phones don't register | Step 2, then reconnect the phone. Check `ip -6 route get fd00:ea51:1e55::1` says `easyims0` |
| A phone loses IMS on LTE (at once, or after moving from Wi-Fi): it keeps resending a big SIP message, and only its last IP fragment arrives | The phone sends SIP over UDP and splits big messages into IP fragments. iPhones (iOS 27.2.1, Qualcomm modem) size them for about 1450 bytes on LTE (1448-byte first fragments), whatever MTU the network gives; the modem, though, drops anything bigger than the network's MTU before it reaches the radio. With Open5GS's usual `mtu: 1400` in `smf.yaml`, every first fragment is lost inside the phone: nothing shows on the eNB's side. Set `mtu: 1450` in `smf.yaml` (it's for every APN; GTP-U over IPv4 adds 36 bytes, so 1450 still fits 1500-byte Ethernet between the eNB and the core, but not GTP-U over IPv6) and restart the SMF; phones take it when they next connect. Nothing from easyims makes iPhones send less or use TCP: they ignore the Router Advertisement MTU and Packet Too Big, ignore `transport=tcp` in routes, and stop registering if SIP over UDP is refused (513 Message Too Large, before or inside IPsec, or port unreachable). Over TCP, easyims announces an MSS of 1155 bytes, so its own packets always fit. |
| Video from an LTE phone is slow or freezes, while sound and video to it are fine | easyims logs what each phone sent at the end of a call (`ims: video 1003 -> 1011: … packets … keyframe requests`). Many keyframe requests from the other side and few packets from the LTE phone mean its video is lost on the way in: the other side reports the loss, and the phone slows its video to a keyframe now and then. Look in Open5GS's `upf.log` for `[DROP] Off-filter G-PDU`: the UPF checks each packet on a call's bearer against its filter (the call's ports), and drops IPv6 fragments after the first, which have no ports. Phones split their video when told to by an ICMPv6 Packet Too Big; easyims used to send LTE phones one for anything over its tunnels' 1280 bytes, and a Xiaomi then lost about 40% of its video (about 100 kbit/s left). easyims no longer does: on LTE the MTU is the SMF's (`mtu: 1450`), and big packets go through whole (easyims splits them only into a Wi-Fi Calling tunnel). With `mtu: 1280` in `smf.yaml` the Xiaomi never split anything either (938 kbit/s, 5 of 967 lost), but iPhones need 1450 (row above). The eNB's QCI 2 settings (RLC mode, prioritised bit rate) made no difference. `video_bearer = false` in `[open5gs]` (video on the `ims` APN's default bearer) doesn't help: the Xiaomi then sent no video at all, as IR.94 phones wait for their video bearer |
| Call connects but no sound, Wi-Fi caller to LTE callee | First check the SMF's `mtu` is 1450 (next row up). easyims should log `the call was answered without sound: switching it on`, then `sound switched on` for each phone. If a phone `refused our UPDATE`, send easyims's log and a capture ([wireshark.md](wireshark.md)) |
