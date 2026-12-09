# Open5GS patch

`open5gs.patch` holds the changes Open5GS needed for phones to move between LTE and Wi-Fi with easyims, plus a few from the lab it was first written for. VoLTE and Wi-Fi Calling without moving should work on unmodified Open5GS (see [../docs/open5gs.md](../docs/open5gs.md)).

## Apply it

```sh
git clone https://github.com/open5gs/open5gs.git
cd open5gs
git checkout cd1dafa          # main of 7 December 2026, which it applies to
git apply ../easyims/open5gs/open5gs.patch
```

Then build and install Open5GS as usual. Later commits may need the patch adjusted.

## What's in it

Needed for handover with easyims:

| Part | Change | Without it |
|---|---|---|
| SMF | Release UE IP hash entries only if owned by the session | The session that stays loses its traffic |
| SMF, UPF | Keep the UE IP when a PDN connection moves (TS 23.402) | The phone gets a new address, and calls drop |
| SMF | Deactivating a released session isn't an error | Handover can fail |
| PCRF | Keep the IP binding of another Gx session | QoS requests fail after a handover |
| PCRF | Move Rx sessions to the new Gx session | The call loses its voice bearer |
| MME | Release all E-RABs of a PDN connection | A call can't come back to LTE |

Also in it, from the earlier lab, and not needed by easyims (each is marked `LOCAL PATCH` in the code):

| Part | Change |
|---|---|
| SMF | S2b without an AAA server: S6b skipped when no S6b peer (easyims is the AAA server, so it isn't needed) |
| HSS | `tel:` identities without the `+`, for short numbers on the Cx interface (easyims keeps the numbers) |
| Database, MME | A wildcard APN `*` in a subscriber's sessions, used when no APN matches |
| All | 8 sessions per phone instead of 4 |

They do no harm with easyims.

## Licence

The patch changes Open5GS, so it's under Open5GS's licence, the GNU AGPL 3.0, not the MIT licence of the rest of Easy IMS.

## Status

The patch ran in the lab on Open5GS `main` of 29 November 2026. It was then rebased onto `cd1dafa`. That commit changed how the SMF reads the PAA in Create Session Request, so two declarations moved; nothing else changed. The rebased patch applies cleanly, but it hasn't been compiled or run.
