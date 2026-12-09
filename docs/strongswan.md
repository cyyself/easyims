# With your own strongSwan

Already have strongSwan as your ePDG? easyims can do everything behind it: check SIMs over RADIUS, hand out phones' addresses, and run calls and SMS. It replaces hostapd, the EAP-AKA gateway and the S2b agent. Linux only.

Phones log in with EAP-AKA' or EAP-AKA. Wi-Fi access points that use the same RADIUS can also log phones in with EAP-SIM, which is weaker (GSM's 64-bit keys, and no proof that the network is genuine). Where that matters, turn Wi-Fi login off for a SIM with `easyims sim set NUMBER wifi=off`.

You don't need this to use easyims: it has its own ePDG.

> Tested only with a simulated RADIUS client. The network interface, namespace and updown script haven't been run yet.

## Alone

easyims and strongSwan run on the same computer.

**1. Configure easyims.** Make a secret with `openssl rand -hex 24`, and put this in `easyims.toml`:

```toml
listen = []                  # leaves ports 500 and 4500 to strongSwan

[[radius.clients]]
address = "127.0.0.1"
secret = "your secret"
```

```sh
chmod 600 easyims.toml
sudo easyims serve
```

**2. Configure strongSwan.** It needs its `eap-radius` plugin (in Debian, `libcharon-extra-plugins`), and a certificate for `ims` as `epdg.crt`. Copy these files from [strongswan/](../strongswan), and put your secret in `eap-radius.conf`, twice:

| File | Goes in |
|---|---|
| `epdg.conf` | `/etc/swanctl/conf.d/` |
| `eap-radius.conf` | `/etc/strongswan.d/charon/`, mode 600 |
| `attr.conf` | `/etc/strongswan.d/charon/` |
| `easyims-updown` | `/usr/local/sbin/` |

**3. Allow forwarding,** then restart strongSwan:

```sh
sysctl -w net.ipv6.conf.all.forwarding=1
systemctl restart strongswan
```

**4. Connect a phone.** easyims should print `logged in`, then `registered`.

## With Open5GS

This keeps a phone's address when it moves between LTE and Wi-Fi. First set up [Open5GS mode](open5gs.md), including its patches.

**strongSwan must run in its own network namespace.** When a phone moves to LTE, strongSwan can take minutes to forget it. Until then, its IPsec rules would block the phone's LTE traffic if they were in the same namespace.

1. Create a namespace named `epdg`, joined to the host by a veth pair, and run strongSwan in it. For another name, set `netns` under `[radius]`.
2. In `easyims.toml`, set `listen` under `[radius]` to the host's veth address, and the client's `address` to the namespace's.
3. In `eap-radius.conf`, set `address` to the host's veth address, and `listen` under `dae` to the namespace's.
4. In `attr.conf`, use the `pcscf` address from your Open5GS settings.
5. Start strongSwan's namespace before easyims, which adds an interface to it.

## Wi-Fi with a SIM

The same RADIUS server can log phones in to a WPA-Enterprise Wi-Fi with their SIM. Add the access point as a client, and set `listen` under `[radius]` to an address it can reach:

```toml
[[radius.clients]]
address = "192.0.2.20"
secret = "another secret"
```

Use WPA2 or WPA3 Enterprise, with easyims as the authentication server. This works on macOS too.

## If it doesn't work

| You see | Try |
|---|---|
| `ignored a request` | The secrets differ. Or an old access point doesn't send Message-Authenticator, which easyims requires. |
| Nothing from RADIUS | The client's address isn't the one in `easyims.toml` |
| `no accounting` a minute after `logged in` | Set `accounting = yes` in `eap-radius.conf` |
| `logged in`, but never `registered` | Check that `easyims-updown` is executable, and forwarding is on |
| `no answer to a Disconnect-Request` | Check `dae` in `eap-radius.conf` |
