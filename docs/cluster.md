# Several servers

easyims servers can work as equals: phones register with whichever server they reach, and call and text phones on the others. Each server is still a complete easyims. If one goes down, the others carry on, and it catches up when it's back.

## Set up

Give each server a `[cluster]` section. The names and indexes must differ; the secret is the same on all of them.

```toml
[cluster]
name = "east"
index = 1                       # 1-31, different on each server
listen = "192.0.2.10:7100"      # TCP and UDP, for the other servers only
secret = "at least 16 characters, the same on every server"
peers = [
  { name = "west", address = "192.0.2.20:7100" },
]
```

The file now holds a secret: `chmod 600 easyims.toml`, or easyims refuses it. Open TCP and UDP port 7100 between the servers, and nowhere else.

Add SIMs on any server (`easyims sim add`, `import`, `remove`). The others learn them within a minute, or at once when their link comes up.

## What they share

| | How |
|---|---|
| SIMs | Every SIM and every removal, with the time it changed. The newest wins; a removed SIM stays removed. |
| Registrations | Each server tells the others which phones registered with it, as they come and go, and all of them every minute. |
| Calls | SIP goes from server to server. Each server relays the sound for its own phone, and the two relays talk over the link (UDP). |
| Texts | The server that took a text hands it to the server of the phone, which delivers it. Until that server confirms, the text stays where it was. |
| SQN | Not shared: each server counts on its own index (IND), so they never reuse a sequence number. The SIM accepts that. |

## A server goes away

- Its phones are gone for the others at once: calls to them fail as "not available".
- Texts for them wait on the server that took them, and go as soon as the phone registers anywhere.
- Changes to SIMs made meanwhile reach it when it's back: on every new link, both sides send everything.
- A phone that moves to another server is found there. The old server gives it up once its tunnel there has ended.

## Trust

The servers trust each other fully: a server can say any of its phones is calling. Only servers that know the secret and are in `peers` can link. Before anything else, both sides prove they know the secret. After that, messages are encrypted and authenticated with AES-256-GCM, with keys new for each link and each direction, and so is the media. Ki and OPc cross the link, encrypted, so keep the secret as safe as the SIMs.

## Limits

- Not with Open5GS: there, the HSS already shares the SIMs.
- Each pair of servers needs a direct link; messages aren't passed on through a third.
- Delivery reports for texts between servers travel like texts, but haven't been tested.
- Tested in-process with a simulated link, and with two real servers on one computer. Not yet across real networks.
