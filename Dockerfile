# syntax=docker/dockerfile:1

# Base images are pinned by digest, so that a rebuilt tag upstream cannot change what an image is
# built from; Dependabot proposes updates to the pins.
#
# The binary is cross-compiled on the build machine's own platform, so a multi-platform image needs
# no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY . .
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH make build VERSION=$VERSION

# Static, distroless and non-root: no shell, no package manager, only CA certificates (for fetching
# the issuer's keys) and the binary.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="sash-gateway" \
      org.opencontainers.image.description="Serves leased scenes from a StashApp without exposing it" \
      org.opencontainers.image.source="https://github.com/sashapp/sash-gateway" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"
COPY --from=build /src/bin/sash-gateway /sash-gateway
EXPOSE 8080
ENTRYPOINT ["/sash-gateway"]
