# Deploying the gateway

This guide puts the gateway in front of your StashApp so that you can share your stash through the
Sash app. When you are done:

- the gateway is the only thing the internet can reach, over `https` with a certificate every phone
  trusts;
- StashApp is reachable only by the gateway, and, if you choose, by you on the machine itself;
- your StashApp api key never leaves your machine;
- if you want, your own Sash app reaches your whole library through the gateway too.

It uses Docker Compose and [Caddy](https://caddyserver.com), which fetches and renews the certificate
for you. If you already run another reverse proxy, the [last section](#using-a-reverse-proxy-you-already-run)
says what it has to do instead.

## What you need

- **A machine that stays on**, with Docker and Docker Compose. A viewer can only play from you while
  it is up. Docker Engine on Linux is what this guide is written for. Docker Desktop (macOS,
  Windows) works for sharing, but has two limits, noted where they matter:
  [StashApp cannot be kept reachable only through the gateway](#1-lay-out-the-files) if you publish
  it on `127.0.0.1`, and [it cannot tell owner pass-through clients apart](#reaching-your-own-stash-through-the-gateway).
- **A domain name you control**, with a name such as `stash.example.com` pointing at that machine's
  public IPv4 address (an `A` record). Leave out an `AAAA` record unless you have checked that the
  gateway sees IPv6 clients' own addresses (see the pass-through section); an IPv4 record is enough
  for every viewer.
- **Ports 80 and 443 reachable from the internet.** Forward them on your router if the machine is
  behind one. A connection behind carrier-grade NAT, as many mobile and some fibre connections are,
  cannot be reached at all; ask your provider for a public address, or use another machine.
- **A certificate that every device trusts**, which Caddy gets from Let's Encrypt on its own. A
  self-signed certificate, or one from your own certificate authority, does not work: Android will
  not play from it, and the Sash Server refuses to enroll a gateway behind one.
- **The pairing secret and the two Sash Server addresses**, which the Sash app shows you when you
  choose to share your stash.

You also need to decide whether StashApp has a username and password. If it has, it has an api key,
which the gateway needs ([step 3](#3-give-the-gateway-stashapps-api-key)). If it has none, the
gateway needs none either, as long as nothing but the gateway can reach StashApp. The owner
pass-through needs one.

## 1. Lay out the files

Make a directory for the deployment, say `~/stash`, and put three files in it.

`compose.yaml`:

```yaml
services:
  stash:
    image: stashapp/stash:latest
    restart: unless-stopped
    # Published on this machine's loopback address only, for your own use of StashApp's web
    # interface. Remove these two lines if you do not need that.
    ports:
      - "127.0.0.1:9999:9999"
    networks:
      - stash
    volumes:
      - ./stash/config:/root/.stash
      - ./stash/data:/data
      - ./stash/metadata:/metadata
      - ./stash/cache:/cache
      - ./stash/generated:/generated
      - /path/to/your/media:/media:ro
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://localhost:9999/healthz"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 60s
      start_interval: 2s

  sash-gateway:
    image: ghcr.io/sashapp/sash-gateway:0.1
    restart: unless-stopped
    env_file: gateway.env
    networks:
      - stash
      - edge
    depends_on:
      stash:
        condition: service_healthy

  caddy:
    image: caddy:2
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
      - "443:443/udp"
    networks:
      edge:
        ipv4_address: 172.30.0.10
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - ./caddy/data:/data
      - ./caddy/config:/config

networks:
  stash: {}
  edge:
    ipam:
      config:
        - subnet: 172.30.0.0/24
```

StashApp is on the `stash` network with the gateway, and Caddy is on the `edge` network with the
gateway, so Caddy cannot reach StashApp. StashApp still has its outbound internet access, for
scraping and updates.

- **The `edge` subnet is fixed** so that Caddy's address is known. If `docker compose up` fails with
  "Pool overlaps", pick another free private subnet, and change Caddy's `ipv4_address` and
  `SASH_GATEWAY_TRUSTED_PROXIES` below to match it.
- **If you already run StashApp in Compose,** keep your own service and its volumes. What matters is
  that it publishes no port except on `127.0.0.1` and shares a network with the gateway; set
  `SASH_GATEWAY_STASHAPP_URL` below to that service's name and port.
- **On Docker Desktop,** a port published on `127.0.0.1` is reachable from every container on the
  machine through `host.docker.internal`, Caddy included. Remove the `ports:` lines of `stash` there,
  and reach StashApp's web interface another way (`docker compose exec`, a temporary port while you
  need it, or a VPN), especially if StashApp has no credentials.

`Caddyfile`, with your own domain:

```
stash.example.com {
	reverse_proxy sash-gateway:8080
}
```

Do not add an `encode` directive: there is nothing to gain from compressing video. **Do not add a
`log` directive either**, unless it removes the `ApiKey` header: Caddy redacts `Authorization` and
`Cookie` in its access log, but would write your StashApp api key there in clear. If you want an
access log, add it with that header removed:

```
stash.example.com {
	reverse_proxy sash-gateway:8080
	log {
		format filter {
			request>headers>Apikey delete
		}
	}
}
```

`gateway.env`, with your own values:

```sh
SASH_GATEWAY_STASHAPP_URL=http://stash:9999
SASH_GATEWAY_PAIRING_SECRET=<the pairing secret the Sash app shows you>
SASH_GATEWAY_ISSUER_KEYS_URL=<the lease key address the Sash app shows you>
SASH_GATEWAY_REVOCATIONS_URL=<the revocation feed address the Sash app shows you>

# StashApp's api key, if it has a username and password; see step 3.
# SASH_GATEWAY_STASHAPP_API_KEY=

# Caddy's fixed address on the "edge" network, so the gateway can tell your own devices apart from
# whoever else reaches it through Caddy.
SASH_GATEWAY_TRUSTED_PROXIES=172.30.0.10

# What you give away; see "Caps" below.
SASH_GATEWAY_MAX_STREAMS=2
SASH_GATEWAY_MAX_BANDWIDTH_MBIT=20

# Your own way in; see "Reaching your own stash through the gateway" below.
SASH_GATEWAY_OWNER_PASSTHROUGH=false
```

Values need no quotes. `gateway.env` will hold your api key, so make it readable by you alone:

```sh
chmod 600 gateway.env
```

## 2. Start it

```sh
docker compose up -d
docker compose ps
docker compose logs sash-gateway
```

The gateway logs `serving` with its version once it is up. If a value is missing or unusable, it
lists every problem by variable name and exits, and Docker keeps restarting it: `docker compose up`
still says `Started`, but `docker compose ps` shows the gateway `Restarting`. So **check its log
after every `docker compose up -d`**, fix `gateway.env` and run `docker compose up -d` again. It
never prints your api key or pairing secret.

Right after `serving`, the gateway checks that it can use StashApp, and keeps checking every five
minutes: it logs `StashApp answered the gateway`, or an error that says what is wrong. While StashApp
is new and has no username and password yet, that is the line to expect; once it has, the gateway
needs its api key ([step 3](#3-give-the-gateway-stashapps-api-key)).

Caddy fetches the certificate within a minute or so of starting. `docker compose logs caddy` shows
`certificate obtained successfully` once it has.

## 3. Give the gateway StashApp's api key

Skip this step if StashApp has no username and password and you will not use the owner
pass-through.

If this is a new StashApp, set it up first in its web interface at `http://127.0.0.1:9999` on the
machine, and set a username and password under *Settings → Security*. The same page then lets you
generate the api key.

- If you removed StashApp's `ports:` lines, add `- "127.0.0.1:9999:9999"` back while you set it up,
  run `docker compose up -d`, and remove it again afterwards.
- On a server you reach over SSH, open the web interface through a tunnel:
  `ssh -L 9999:127.0.0.1:9999 <server>`, then browse `http://127.0.0.1:9999` on your own computer.

Check the key on the machine, where it answers with StashApp's version when the key is right:

```sh
curl -s -H "ApiKey: <your api key>" -H 'Content-Type: application/json' \
  -d '{"query":"{ version { version } }"}' http://127.0.0.1:9999/graphql
```

Then put it in `gateway.env`:

```sh
SASH_GATEWAY_STASHAPP_API_KEY=<your StashApp api key>
```

and run `docker compose up -d`, which restarts the gateway with it.

**Whenever you change StashApp's username, password or api key, update `gateway.env` the same way.**
With a missing or stale key, StashApp answers every viewer with a redirect to its login page.

## 4. Check it

On the machine:

```sh
docker compose ps
```

shows `stash` published on `127.0.0.1:9999` only (or not at all), and `caddy` as the only service on
ports 80 and 443. From another device, `http://<this machine's address>:9999` should not answer.

From the internet, using any device not on your network (a laptop tethered to a phone on mobile
data, or an online HTTP checker), open

```
https://stash.example.com/.well-known/sash-gateway?challenge=AAAAAAAAAAAAAAAAAAAAAA
```

It answers `{"peer": …, "proof": …, "version": …}`. That is the one thing the gateway answers to
anyone, and it gives away nothing but the gateway's version. A browser shows the certificate as
valid. Then open `https://stash.example.com/graphql`: it answers `401` with `Sash-Refusal: missing`
in its headers (`curl -i` shows them), because StashApp is shut away.

## 5. Pair it with your account

In the Sash app, enter `https://stash.example.com` as your gateway's address. The Sash Server then
checks it from the internet: that it answers over `https` with a trusted certificate, and that it
holds the pairing secret your account was given. Nothing else needs doing on your side.

The pairing secret is meant for one gateway. Keep it in `gateway.env` after pairing, because the Sash
Server keeps checking that the gateway is still yours and still up. If you ever share it by
accident, withdraw the gateway in the app and pair again with a new one.

## Caps

These bound what you give away. They never apply to your own use of StashApp.

- `SASH_GATEWAY_MAX_STREAMS` is how many viewers may stream from you at once (default 2). Someone
  starting a stream beyond it is told you are at capacity and tries elsewhere.
- `SASH_GATEWAY_MAX_BANDWIDTH_MBIT` is the upload rate, in megabits per second, that all viewers
  share (default 20). Set it well below your connection's upload speed, so that your own use of the
  connection stays comfortable. Viewers are slowed down to it, never cut off.

Either can be `unlimited`. Each lease the Sash Server signs also carries its own byte and
request limits, which the gateway enforces on top. The [README](README.md#caps) has the details.

## Reaching your own stash through the gateway

If you want your own Sash app to reach your whole library through the gateway, so that StashApp
needs no other way in from outside, turn on the owner pass-through:

1. Make sure StashApp has a username and password, and so an api key, and that
   `SASH_GATEWAY_STASHAPP_API_KEY` holds it ([step 3](#3-give-the-gateway-stashapps-api-key)). The
   gateway refuses to start with the pass-through on and no api key, because the pass-through would
   then have no credential at all.
2. Set `SASH_GATEWAY_OWNER_PASSTHROUGH=true` in `gateway.env`, run `docker compose up -d`, and check
   the gateway's log shows `owner_passthrough=true`.
3. Check that the gateway sees your clients' own addresses (below). If it does not, leave the
   pass-through off.
4. In the Sash app's StashApp settings, change the address to `https://stash.example.com` and leave
   the api key as it is. The app sends it in an `ApiKey` header, which is the only form the gateway
   accepts: a StashApp address with `?apikey=…` in it is refused.

Your app now browses, plays, edits and publishes through the gateway with nothing restricted, and
nothing without your api key gets through. Check it from outside:

```sh
curl -s -H "ApiKey: <your api key>" -H 'Content-Type: application/json' \
  -d '{"query":"{ version { version } }"}' https://stash.example.com/graphql
```

answers with StashApp's version, and the same request with a wrong key answers `401` with
`Sash-Refusal: wrong-api-key`.

**Telling clients apart.** The gateway throttles anyone who keeps presenting a wrong api key: after
five, each further one locks that client out for longer. That only protects you if the gateway can
tell an attacker from you, which it does by the address Caddy received each request from (that is
what `SASH_GATEWAY_TRUSTED_PROXIES` is for). Check it: from outside, send one request with a wrong
key, then look at `docker compose logs sash-gateway`. The `refused an api key` line names a
`client`. It must be the public address you sent it from.

- On **Docker Engine on Linux, over IPv4**, it is.
- On **Docker Desktop** it is not: every client arrives from the same internal address (such as
  `192.168.65.1`), so an attacker's wrong keys would lock you out too. Leave the pass-through off
  there.
- **Over IPv6** it is not, with this guide's `edge` network, which has no IPv6: clients would all
  arrive from the network's gateway address. That is why this guide leaves out the `AAAA` record.

StashApp's web interface signs in with a cookie, not the api key, so it is not reachable through the
gateway. Use it on the machine itself, over your LAN or VPN, or through an SSH tunnel. If you already
reach StashApp that way from the app too, leave the pass-through off.

## Keeping it up to date

```sh
docker compose pull sash-gateway
docker compose up -d sash-gateway
```

`0.1` follows the latest `0.1.x` release. Pin an exact version, such as `0.1.0`, if you would rather
update by hand. To see which release and commit the running gateway is:

```sh
docker inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}} {{index .Config.Labels "org.opencontainers.image.revision"}}' \
  $(docker compose ps -q sash-gateway)
```

The [README](README.md#checking-what-you-run) shows how to verify that the image was built by the
gateway's own release workflow, and how to find that commit's source.

## Taking it down

Withdraw the gateway in the Sash app first, so that nobody is offered your stash any more, then
`docker compose down`. If you turned on the owner pass-through, point the app's StashApp address back
at however you reach StashApp otherwise.

## Troubleshooting

- **The gateway logs that StashApp refused the api key, or needs one:** the gateway's api key is
  missing or no longer StashApp's, so StashApp turns viewers away. Check the key as in
  [step 3](#3-give-the-gateway-stashapps-api-key).
- **The gateway logs that StashApp cannot be reached:** StashApp is not running, or not on the network
  the gateway shares with it under the name in `SASH_GATEWAY_STASHAPP_URL`.
- **The gateway keeps restarting:** its log lists what is wrong with `gateway.env`.
- **Caddy cannot get a certificate:** the domain does not point at this machine yet, or ports 80 and
  443 are not reachable from the internet.

## Using a reverse proxy you already run

You can put the gateway behind the reverse proxy you already have instead of Caddy. It has to:

- terminate `https` on port 443 with a publicly trusted certificate for the gateway's name;
- forward every path on that name, unchanged and without cleaning it up, to the gateway's port 8080
  over plain HTTP;
- set `X-Forwarded-For` to the address it received the request from, appending to the header only
  when it trusts whoever sent it (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`; Traefik
  and Caddy do this already);
- see each client's own address, which a proxy in a container behind Docker Desktop, or reached
  over IPv6 on an IPv4-only Docker network, does not (see
  [Telling clients apart](#reaching-your-own-stash-through-the-gateway));
- not log the `ApiKey` request header, and not keep a cache of responses;
- not compress responses, and preferably not buffer them (nginx: `proxy_buffering off;`).

Set `SASH_GATEWAY_TRUSTED_PROXIES` to the address the gateway sees your proxy connect from, and no
wider: the gateway believes `X-Forwarded-For` from those addresses only. Make sure the gateway's port
8080 is not reachable from the internet itself, because it speaks plain HTTP. If you set
`SASH_GATEWAY_LISTEN_ADDR`, use an address on the network your proxy shares with the gateway.
