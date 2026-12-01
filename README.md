# sash-gateway

A small gateway that sits in front of a [StashApp](https://github.com/stashapp/stash) server, so that
a Stash library can be reached from the internet **without exposing StashApp itself**.

> **Status: under construction.** Nothing here serves traffic yet. Do not deploy it.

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
- **Answers one unauthenticated question:** its identity and version, which the Sash Server uses to
  check that the gateway is reachable and paired with your account.

## What it does not do

- **It never forwards a lease to GraphQL**, StashApp's interface or its configuration, and never
  forwards anything that lists, searches, reads or changes library data. A lease reveals nothing about
  your library beyond the one scene it names.
- **It never transcodes.** Transcoded and segmented streams are refused, so a lease can never make
  your machine run ffmpeg.
- **It never sends your api key anywhere.** The key is added to requests going to StashApp, and
  stripped from every response, redirect, error and log line coming back.
- **It does not carry your media to the Sash Server.** Media goes directly from the gateway to the
  viewer. The Sash Server only signs leases.
- **It holds no secret that can mint access.** Leases are signed asymmetrically, and the gateway holds
  only the public keys it verifies with. Taking over a gateway gives no access to any other gateway.
- **It does not modify StashApp**, and needs no plugin and no particular StashApp version.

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
