# With Open5GS

easyims can work next to an Open5GS LTE network: the same numbers work over LTE and Wi-Fi, and a phone can move between them, even during a call. You don't need Kamailio or strongSwan. Linux only.

> Tested only against a simulated Open5GS so far.

```
              HSS   SMF   PCRF
               |     |     |      Diameter SWx, S6b, Rx; GTP S2b
 Wi-Fi ===== easyims ePDG --- UPF --- easyims IMS
 LTE --- eNB --- SGW --------- UPF ---'
```

## What Open5GS needs

| You want | Open5GS |
|---|---|
| VoLTE, and Wi-Fi Calling with the same numbers | Should work unmodified |
| Moving between LTE and Wi-Fi | Six patches, below |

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

**2. Tell LTE phones where the IMS is.** In `smf.yaml`:

```yaml
smf:
  p-cscf:
    - fd00:ea51:1e55::1
```

**3. Give subscribers an `ims` APN** with type IPv6 and QCI 5. For call QoS, add PCC rules with QCI 1 (voice) and 2 (video).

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

## If it doesn't work

| You see | Try |
|---|---|
| `diameter: ... refused us`, or no connection | Step 1, then restart that part of Open5GS |
| `the SMF refused ... (cause 100)` | The SMF isn't connected to easyims or the PCRF |
| `the SMF refused ... (cause 126)` | The phone has no other LTE session |
| `the HSS refused ...: unknown IMSI` | The SIM isn't in Open5GS |
| LTE phones don't register | Step 2, then reconnect the phone. Check `ip -6 route get fd00:ea51:1e55::1` says `easyims0` |
