# sash-gateway

A small gateway that sits in front of a [StashApp](https://github.com/stashapp/stash) server, so that
a Stash library can be reached from the internet **without exposing StashApp itself**.

> **Status: pre-release.** The gateway is complete, but the Sash Server side that enrolls gateways
> and signs leases is still being built, so there is nothing to pair it with yet.

**To run it, follow [DEPLOYING.md](DEPLOYING.md).** The rest of this README describes what the
gateway does, for sharers who want to check it and for anyone writing a client or a lease issuer.

## Why it exists

StashApp has exactly one credential, its api key, and that key is root over the library: anyone holding
it can read the configuration, delete scenes and run filesystem tasks. That makes it unsafe to hand to
anyone else, and risky to put on the open internet at all.

The gateway is the only thing you expose. It holds the api key, never lets it out, and decides for each
request whether it may reach StashApp at all.

## What it does

- **Serves one scene to a peer holding a lease.** The Sash Server signs a short-lived *lease* for one
  scene on one gateway. The gateway checks that lease against the Sash Server's published public keys
  and serves only that scene's media: its stream, preview, animated preview, sprite, thumbnail track,
  chapter track, captions and cover.
- **Caps what you give away.** It enforces the byte and concurrency limits a lease carries, along with
  your own limits across all leases on total bandwidth and simultaneous streams.
- **Lets you in, if you opt in.** With the owner pass-through enabled, a request carrying *your*
  StashApp api key is forwarded to StashApp unrestricted, so your own Sash app reaches your whole
  library through the gateway. The key is checked by the gateway itself, in constant time, before
  anything is forwarded, and repeated failures are throttled. The pass-through is off by default.
- **Shows you your own library, to share from.** Your Sash app reads the library it publishes from
  through the gateway, on a *library token* the Sash Server signs for you alone, so sharing needs no
  StashApp address or api key on your phone. See [Library route](#library-route).
- **Answers one unauthenticated question:** its identity and version, which the Sash Server uses to
  check that the gateway is reachable and paired with your account.

## What it does not do

- **It never forwards a lease to GraphQL**, StashApp's interface or its configuration, and never
  forwards anything that lists, searches, reads or changes library data. A lease reveals nothing about
  your library beyond the one scene it names. The only listing of your library is the library route's
  own fixed query, answered on a library token and refused to every lease.
- **It never transcodes.** Transcoded and segmented streams are refused, so a lease can never make
  your machine run ffmpeg.
- **It never sends your api key anywhere.** The key is added to requests going to StashApp, and
  stripped from every response, redirect, error and log line coming back.
- **It does not carry your media to the Sash Server.** Media goes directly from the gateway to the
  viewer. The Sash Server only signs leases.
- **It holds no secret that can mint access.** Leases are signed asymmetrically, and the gateway holds
  only the public keys it verifies with. Taking over a gateway gives no access to any other gateway.
- **It does not modify StashApp**, and needs no plugin and no particular StashApp version.

## Configuration

The gateway is configured through its environment. It refuses to start while any value is missing or
unusable, and lists every problem by variable name. It never repeats a configured value, so your api
key and pairing secret never end up in a log.

| Variable | Required | What it is |
| --- | --- | --- |
| `SASH_GATEWAY_STASHAPP_URL` | yes | Where the gateway reaches StashApp, e.g. `http://stash:9999`. An `http` or `https` URL, without credentials, query or fragment. Only the gateway should be able to reach it. |
| `SASH_GATEWAY_STASHAPP_API_KEY` | no | StashApp's api key (*Settings → Security*), if StashApp has credentials configured. Leave it unset when StashApp has none and only the gateway can reach it. |
| `SASH_GATEWAY_PAIRING_SECRET` | yes | The pairing secret the Sash app shows you when you share your stash. |
| `SASH_GATEWAY_ISSUER_KEYS_URL` | one of these two | The `https` address where the Sash Server publishes its lease keys. Keys are fetched from it, so the Sash Server can rotate them without you changing anything. |
| `SASH_GATEWAY_ISSUER_KEY` | | Instead of the URL: a single Ed25519 public key in PEM form to trust. It does not follow key rotation; it is meant for testing. In a Compose `env_file`, put it in double quotes across its lines. |
| `SASH_GATEWAY_REVOCATIONS_URL` | with `SASH_GATEWAY_ISSUER_KEYS_URL` | The `https` address where the Sash Server publishes the leases it has revoked. Optional only with a pinned key, in which case revoked leases are served until they expire. |
| `SASH_GATEWAY_LISTEN_ADDR` | no | Where the gateway listens for plain HTTP, e.g. `:8080` (the default) or `127.0.0.1:8080`. Put your TLS-terminating reverse proxy in front of it. |
| `SASH_GATEWAY_MAX_STREAMS` | no | How many viewers may stream from you at once: a whole number from 1 to 1000, or `unlimited`. Defaults to `2`. |
| `SASH_GATEWAY_OWNER_PASSTHROUGH` | no | `true` to let requests carrying your StashApp api key through to StashApp unrestricted (see [Owner pass-through](#owner-pass-through)). Defaults to `false`. Needs `SASH_GATEWAY_STASHAPP_API_KEY`. |
| `SASH_GATEWAY_TRUSTED_PROXIES` | no | The addresses of your reverse proxies, as a comma-separated list of IP addresses and CIDR prefixes such as `172.18.0.0/16`. The gateway believes their `X-Forwarded-For` header when telling the pass-through's clients apart. Defaults to none. |
| `SASH_GATEWAY_MAX_BANDWIDTH_MBIT` | no | The upload rate, in megabits per second, that everything served on leases shares: a whole number from 1 to 100000, or `unlimited`. Defaults to `20`. |

## Identity endpoint

`GET /.well-known/sash-gateway?challenge=<challenge>` is the only request the gateway answers without
a lease. The Sash Server sends it when you enroll the gateway and whenever it checks the gateway is
still up. The challenge is 22 to 128 base64url characters, fresh for every probe, and must be the only
query parameter. The answer is

```json
{"peer": "<peer id>", "proof": "<proof>", "version": "<tag>"}
```

where, with `secret` being `SASH_GATEWAY_PAIRING_SECRET` and every value unpadded base64url:

- `peer` is `SHA-256("sash-gateway peer" || 0x00 || secret)`, the id leases name this gateway by;
- `proof` is `HMAC-SHA256(key = secret, "sash-gateway pairing" || 0x00 || challenge)`, which shows the
  gateway holds the secret without sending it;
- `version` is the public tag the gateway was built from, or `dev` for any other build.

The pairing secret itself is never sent. Every other request needs a lease, or your api key when the
owner pass-through is on; the identity path is matched exactly, so no other spelling of it is answered.

## Leases

A lease is a JSON Web Token in compact form, signed by the Sash Server with EdDSA over Ed25519
(RFC 8037). Its header is exactly

```json
{"alg": "EdDSA", "typ": "JWT", "kid": "<key id>"}
```

with `typ` optional and no other member: a lease whose header holds `crit`, `jwk`, `jku` or anything
else is refused. The `kid` is the RFC 7638 thumbprint of the signing key's JWK, so a pinned key needs
no id of its own. A lease longer than 4096 bytes, holding any character outside base64url and the two
dots, or whose payload is not a JSON object, is refused.

The keys come from `SASH_GATEWAY_ISSUER_KEYS_URL`, which answers a JSON Web Key Set:

```json
{"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "<public key>", "kid": "<thumbprint>", "use": "sig", "alg": "EdDSA"}]}
```

`kid`, `use` and `alg` are optional; when present they must be the thumbprint, `sig` and `EdDSA`.
Keys of any other type are skipped. A set where a key is malformed, has a `kid` that is not its
thumbprint or carries private material is refused as a whole. The gateway fetches the set every 10
minutes, and whenever a lease names a key it does not have (at most once a minute). It
does not follow redirects. Each fetched set replaces the last, so the Sash Server rotates a key by
publishing the new one beside the old and dropping the old once no lease signed with it is still
valid. If a fetch fails, the gateway keeps the keys it already has, so it carries on verifying
leases while the Sash Server is unreachable.

### Presenting a lease

A client sends the lease as `Authorization: Bearer <lease>`, never in the query string. The gateway
removes it before forwarding the request to StashApp. A request that also carries an `ApiKey` header
is never served on a lease: it takes the [owner path](#owner-pass-through) instead.

### What a lease permits

The payload names what the lease is for:

```json
{"jti": "<lease id>", "peer": "<peer id>", "scene": "42", "stashdb_scene": "<StashDB scene id>", "actions": ["stream", "sprite", "thumbnail-track"], "exp": 1796230800, "limits": {"bytes": 8589934592, "requests": 4}}
```

- `jti` is the lease's unique id, which the Sash Server names it by if it [revokes](#revocation) it.
  A lease without one is invalid.
- `peer` is the [peer id](#identity-endpoint) of the one gateway the lease is addressed to. Any other
  gateway refuses it.
- `scene` is the StashApp id of the one scene the lease covers, as a string of decimal digits with no
  sign or leading zeros.
- `actions` lists the media the lease permits on that scene. A name the gateway does not know
  permits nothing.
- `exp` is when the lease expires, in whole seconds since the Unix epoch (a JWT NumericDate, with no
  fraction or exponent). A lease without one is invalid. The gateway serves a lease until one minute
  past `exp`, so that a gateway clock running slightly ahead does not refuse a lease just issued.
  Expiry is checked on each request as it arrives, and a response still being sent when the lease
  stops being served is cut off then, so a player asks for a fresh lease and resumes with a range
  request.
- `limits` states what the lease may use: `bytes` is how many bytes of media it may transfer over
  all its requests together, and `requests` how many of its requests may be in flight at once, at
  most 64. Both are whole numbers of at least 1, written as plain digits. A lease without them is
  invalid.

| Action | Request |
| --- | --- |
| `stream` | `GET /scene/<scene>/stream` |
| `preview` | `GET /scene/<scene>/preview` |
| `animated-preview` | `GET /scene/<scene>/webp` |
| `sprite` | `GET /scene/<scene>/vtt/sprite` |
| `thumbnail-track` | `GET /scene/<scene>/vtt/thumbs` |
| `chapter-track` | `GET /scene/<scene>/vtt/chapter` |
| `captions` | `GET /scene/<scene>/caption?lang=<language>&type=<format>` |
| `cover` | `GET /scene/<scene>/screenshot`, optionally `?t=<timestamp>` |

No other path is served on a lease: not GraphQL or its playground, not StashApp's interface,
configuration, plugin or download routes, not the transcoded and segmented streams
(`stream.mp4`, `stream.webm`, `stream.mkv`, `stream.m3u8`, `stream.mpd` and their segments), not a
scene's markers, funscript or heatmap, and not the hash-addressed `/scene/<hash>_thumbs.vtt` and
`/scene/<hash>_sprite.jpg`, for which a client uses the id-based `vtt/thumbs` and `vtt/sprite`.

The gateway also lets `HEAD` through wherever it permits `GET`, though StashApp itself may answer it
with 405. The path is compared exactly as sent: it is not cleaned or
unescaped, so `/scene/042/stream`, `/scene/%34%32/stream` or `/scene/42//stream` match nothing.

A request may carry only the query parameters its route lists above, each at most once:

- `caption` needs both `lang`, either `00` (StashApp's code for an unknown language) or the two- or
  three-letter ISO 639 code StashApp recorded for the caption file, and `type`, `vtt` or `srt`.
- `screenshot` accepts `t`, the digits StashApp appends to a cover's address as a cache-buster.
- Every other route accepts no query at all.

Any other parameter, a repeated one, an unusable value or a query that does not parse is refused as
`out-of-scope`. StashApp is sent the query rebuilt from the parameters that were checked, not the
query as the client wrote it.

### Revocation

The Sash Server can withdraw a lease before it expires: when the lease is compromised, or when the
gateway it is addressed to is suspended or withdrawn from sharing. It publishes the leases it has
revoked at `SASH_GATEWAY_REVOCATIONS_URL`:

```json
{"revoked": [{"jti": "<lease id>", "exp": 1796230800}]}
```

Each entry names a lease by its `jti` and repeats its `exp`, so the feed only needs to list leases
that have not yet expired. A feed with any unusable entry is ignored as a whole, like a failed fetch.

The gateway fetches the feed when it starts and then every minute, so a revocation takes effect within
about a minute. It does not follow redirects. What it fetches is added to the revocations it already
holds; a revocation is dropped only once the lease it names has expired, so a feed that loses an
entry, or comes back empty, never brings a revoked lease back.

**If the feed cannot be fetched, the gateway keeps serving.** It goes on refusing the leases it
already knows are revoked, and serves every other lease on its signature, scope and expiry alone, so
an unreachable Sash Server never stops playback. A lease whose signature does not verify is refused
whatever the feed says. The first failure is logged, and so is the recovery, but not every failed
fetch in between.

A revocation also ends a response under that lease that is still being sent: it is cut off at the next
32 KiB step.

### Caps

The gateway bounds what you give away, on leases only. Your own use of StashApp, directly or
through the owner pass-through, is never capped.

- **A lease's bytes.** Every response on a lease counts against its `bytes`, headers aside. A
  response that would run past what is left is cut off at that byte and its connection aborted,
  so the viewer sees a broken transfer rather than a short file; the lease is refused from then on.
  When the allowance runs out before anything of the response has been sent, a reverse proxy in
  front may retry the request, and the viewer then sees the `over-limit` refusal instead.
  A new lease starts with a fresh allowance.
- **A lease's simultaneous requests.** A request beyond its `requests` is refused until one of the
  lease's requests in flight ends.
- **Simultaneous streams** (`SASH_GATEWAY_MAX_STREAMS`). A lease is streaming while at least one
  of its `stream` requests is in flight, so the overlapping range requests a player makes while
  seeking count as one stream, and its sprite, thumbnail and cover requests are never refused for
  it. A lease that is not streaming is refused a stream while the cap is reached, until a stream
  ends.
- **Bandwidth** (`SASH_GATEWAY_MAX_BANDWIDTH_MBIT`). Everything served on leases is slowed so that
  together it stays within the rate, with the leases taking turns in 32 KiB steps. It never refuses
  anything: more viewers share the rate between them. It lets traffic run up to 100 ms ahead of the
  rate, and banks no more than that while idle.

A lease's own limits are checked before the stream cap, so a lease at its limits is told so rather
than to wait for capacity.

A viewer that stops reading a response does not keep its stream: once one write of the response has
waited a minute on it, the gateway closes the connection and frees the slot. A lease's allowance is
kept under its `jti`, so every spelling of the same lease draws on one allowance.

### Timeouts

A client has 15 seconds to send the rest of its request, body included, once its headers have
arrived. Only when its lease or api key has been accepted is the bound lifted, so that nobody can hold
a connection open by sending half a request. A media request may not have a body at all.

### Refusals

A refused request is answered with a `Sash-Refusal` header stating why, so a client can tell from the
response alone whether a fresh lease would help:

| `Sash-Refusal` | Status | Meaning |
| --- | --- | --- |
| `missing` | 401 | The request carried no lease, or no library token on the library route. |
| `invalid` | 401 | The lease is malformed, signed by a key the issuer does not publish, or forged. |
| `revoked` | 401 | The lease is genuine, but the Sash Server has revoked it. Do not ask for another one. |
| `out-of-scope` | 403 | The lease is genuine but addressed to another gateway, for another scene or for another action, or the request is not one any lease permits. |
| `expired` | 401 | The lease is genuine and permits the request, but has expired. A fresh lease for the same scene will be served. |
| `over-limit` | 429 | The lease is genuine, current and permits the request, but has transferred all the bytes it allows or has as many requests in flight as it permits. |
| `capacity` | 503 | The lease would be served, but as many viewers are streaming as you permit. It is served again once a stream ends. |
| `keys-unavailable` | 503 | The lease names a key the gateway does not hold, and the gateway could not fetch the Sash Server's keys to learn whether it is one of them. Ask again after `Retry-After` seconds. |

`over-limit`, `capacity` and `keys-unavailable` carry no challenge, because the lease may well be
fine. 401 and 403
responses carry a `WWW-Authenticate: Bearer` challenge, with `error="invalid_token"`
(for `invalid`, `revoked` and `expired`) or `error="insufficient_scope"` where one applies. Tell `expired` from
`invalid` by `Sash-Refusal`, not by the challenge. A lease that is both expired and outside its scope
is refused as `out-of-scope`, because a fresh lease would not help. A revoked lease is refused as
`revoked` whatever it asks for.

## Library route

`GET /.well-known/sash-gateway/library` answers your library, one page at a time, as your own Sash app
needs it to let you choose what to share and to publish it. It is answered whether or not the owner
pass-through is enabled.

### The library token

The route takes a *library token* as `Authorization: Bearer <token>`, and nothing else: not a lease,
and not your api key, which is refused there without being looked at. The Sash Server issues a library
token only to the account the gateway is paired with. It is signed with the same keys as a lease and
has the same header, and its payload is

| Claim | Meaning |
| --- | --- |
| `jti` | The token's unique id, which the revocation feed names it by. |
| `sub` | The account it was issued to. The gateway does not read it. |
| `peer` | The peer id of the one gateway it is addressed to. |
| `use` | `library`. |
| `exp` | When it stops being accepted, ten minutes after it was issued. |

It is refused, with the reasons and statuses in [Refusals](#refusals), when it does not verify, has
been revoked, is addressed to another gateway (`out-of-scope`) or has expired (`expired`, and the app
asks for another). A lease is `out-of-scope` on the library route. The other way round, **a token that
states any `use` is never read as a lease**: it is `out-of-scope` on every media route and on GraphQL,
so a library token shows a library and plays nothing.

### What it answers

The route reads StashApp with one query of its own, 250 scenes a page in the order they were added.
The only thing it takes from the request is the page number, `?page=<n>` from 1 to 100000, and an
absent one is page 1. Any other parameter, a body, or another method is refused with 400 or 405, and
StashApp is not asked anything. It answers:

```json
{
  "scenes": [
    {
      "scene": "42",
      "stashDbScene": "5b0d1a7c-0000-4000-8000-000000000001",
      "videoCodec": "h264", "audioCodec": "aac", "container": "mp4",
      "width": 1920, "height": 1080, "duration": 1834.5, "size": 3000000000,
      "title": "…", "date": "2024-05-01",
      "studio": {"id": "3", "name": "…"},
      "performers": [{"id": "7", "name": "…"}],
      "tags": [{"id": "9", "name": "…"}]
    }
  ],
  "unmatched": 2,
  "total": 578,
  "next": 2
}
```

- `scenes` are the page's scenes matched to a StashDB scene (a `stash_ids` entry whose endpoint is
  `stashdb.org`), with the facts of their first file. A matched scene without a file is left out.
- `unmatched` is how many of **this page's** scenes are not matched to StashDB; `total` is how many
  scenes the library holds. `next` is the following page, or `null` on the last.
- `audioCodec`, `title`, `date` and `studio` are `null` where StashApp has none.

**It never carries a file path, a file name, a rating, a play count or an o-count**: the query does not
ask StashApp for them. Titles and names go only to the holder of the token, your own app; the Sash
Server is sent ids and file facts.

If StashApp cannot be read — it is down, refuses the api key, or answers with errors — the route
answers `502`, never an empty library, so the app does not take your library for empty and withdraw
what you shared. Answers carry `Cache-Control: no-store`.

## Owner pass-through

With `SASH_GATEWAY_OWNER_PASSTHROUGH=true`, the gateway is also your own way into StashApp, so
StashApp never has to be exposed, even to you. Point the Sash app's StashApp address at the gateway
and leave its api key as it is: the app already sends the key in an `ApiKey` header.

- **A request carrying an `ApiKey` header takes the owner path**, whether or not it also carries a
  lease. When the key is your StashApp api key, the request is forwarded to StashApp as it is:
  GraphQL, mutations, every route. No allowlist, lease limit, stream cap or bandwidth cap applies.
- **StashApp's URLs point at the gateway.** On this path the gateway tells StashApp the address you
  reached it by (your `Host` and the scheme your proxy states in `X-Forwarded-Proto`), so the stream,
  preview and screenshot URLs StashApp hands out address the gateway rather than the address the
  gateway reaches StashApp at.
- **The header is the only credential.** StashApp's `apikey` query parameter is not accepted, and no
  lease ever opens this path. StashApp's browser interface, which signs in with a cookie, is not
  served.
- **The gateway checks the key itself, before forwarding anything,** and compares it in constant
  time. A wrong key, or more than one `ApiKey` header, is refused and nothing reaches StashApp, even
  when a valid lease comes with it.
- **Repeated wrong keys are throttled per client.** Five go unpunished; each one after that locks the
  client out for twice as long as the last, from one second up to 15 minutes, during which its key
  is not even looked at. The right key clears the count, and so does an hour without a wrong one. An
  IPv6 client is counted by its /64. The gateway remembers up to 65,536 clients at once; beyond
  that, new clients are counted together, so that an attacker spread over many addresses is still
  throttled.
- **Behind a reverse proxy, set `SASH_GATEWAY_TRUSTED_PROXIES`.** Otherwise every request seems to
  come from the proxy, and an attacker's wrong keys would lock you out along with them. With it set,
  the client is the rightmost `X-Forwarded-For` address that is not one of your proxies, so make sure
  your proxy sets that header to the address it received the request from (Caddy and Traefik do;
  nginx with `proxy_set_header X-Forwarded-For $remote_addr`). The proxy also has to see the
  client's own address, which it does not inside Docker Desktop, or over IPv6 on an IPv4-only
  Docker network; [DEPLOYING.md](DEPLOYING.md#reaching-your-own-stash-through-the-gateway) shows how
  to check.
- **It is off by default.** With it off, a request carrying an `ApiKey` header is refused without
  the key being looked at. If you already reach StashApp over a VPN or your LAN, leave it off.

The gateway refuses to start with the pass-through on and no `SASH_GATEWAY_STASHAPP_API_KEY`,
because the pass-through would then have no credential at all.

| `Sash-Refusal` | Status | Meaning |
| --- | --- | --- |
| `owner-disabled` | 403 | The request carried an api key, but the pass-through is off. |
| `wrong-api-key` | 401 | The api key is not yours, or the request carried more than one. Answered with `WWW-Authenticate: ApiKey`. |
| `throttled` | 429 | Too many wrong keys from this client. `Retry-After` says how many seconds to wait. |

## Running it with Docker

[DEPLOYING.md](DEPLOYING.md) is the full setup, with TLS, Compose and the owner pass-through. This is
the bare container.

Images are published to `ghcr.io/sashapp/sash-gateway` for `linux/amd64` and `linux/arm64`, tagged with
the release version (`0.1.0`), its minor line (`0.1`) and `latest`. They are built only by this
repository's [release workflow](.github/workflows/release.yml), only from a `v*.*.*` tag on `main`,
and nothing else publishes there.

The gateway has to reach StashApp, so run it on StashApp's Docker network (here `stash`, with StashApp
answering as `stash` on port 9999):

```sh
docker run -d --name sash-gateway --restart unless-stopped \
  --network stash -p 8080:8080 \
  -e SASH_GATEWAY_STASHAPP_URL=http://stash:9999 \
  -e SASH_GATEWAY_STASHAPP_API_KEY='<your StashApp api key, if it has one>' \
  -e SASH_GATEWAY_PAIRING_SECRET='<the pairing secret the Sash app shows you>' \
  -e SASH_GATEWAY_ISSUER_KEYS_URL='<the Sash Server lease key address>' \
  -e SASH_GATEWAY_REVOCATIONS_URL='<the Sash Server revocation feed address>' \
  ghcr.io/sashapp/sash-gateway:latest
```

`docker logs sash-gateway` shows `serving` with the version once it is up, or the list of configuration
problems it refused to start over. It then checks that it can use StashApp, at once and every five
minutes after, and logs `StashApp answered the gateway` with StashApp's version, or an error saying
what is wrong: StashApp cannot be reached, it needs an api key, or it refused the one configured.
It also warns, at most once a minute, whenever StashApp turns a viewer away because of the api key. To check that it answers:

```sh
curl "http://localhost:8080/.well-known/sash-gateway?challenge=$(openssl rand -base64 18 | tr '+/' '-_')"
```

The container runs as a non-root user on a distroless base, with nothing in it but the gateway and CA
certificates.

### Checking what you run

Every image carries a build provenance attestation, signed through GitHub's OIDC identity for this
repository's release workflow, that records the commit and workflow it was built from. With the
[GitHub CLI](https://cli.github.com):

```sh
gh attestation verify oci://ghcr.io/sashapp/sash-gateway:0.1 --repo sashapp/sash-gateway
```

succeeds only for an image this repository's workflow built, and prints the commit. The image is
also labelled with the tag and the commit, which is quicker to read but proves nothing on its own,
since anyone can label an image:

```sh
docker inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}} {{index .Config.Labels "org.opencontainers.image.revision"}}' \
  ghcr.io/sashapp/sash-gateway:latest
```

`https://github.com/sashapp/sash-gateway/commit/<revision>` is the exact source of that image, and
`https://github.com/sashapp/sash-gateway/tree/<version>` the tag it was released as. The `version` the
identity endpoint answers is the same tag.

## Building

You need Go (the version is in `go.mod`) and `make`. One command lints, tests and builds:

```sh
make check
```

The binary is written to `bin/sash-gateway`. `make fmt` rewrites the sources into the enforced
formatting. Linting runs a pinned [golangci-lint](https://golangci-lint.run) through `go run`, so it
needs no separate install.

## Licence

[GNU Affero General Public License v3.0](LICENSE). The gateway is network-facing software that runs on
other people's machines, holding the key to their library. If you run a modified version of it for
others, they are entitled to read exactly what it does, just as they can with this one.
