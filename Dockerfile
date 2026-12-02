# syntax=docker/dockerfile:1

# The binary is cross-compiled on the build machine's own platform, so a multi-platform image needs
# no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY . .
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH make build VERSION=$VERSION

# Static, distroless and non-root: no shell, no package manager, only CA certificates (for fetching
# the issuer's keys) and the binary.
FROM gcr.io/distroless/static-debian12:nonroot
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
