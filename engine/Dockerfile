# syntax=docker/dockerfile:1
# Changes affecting this image require a VERSION_ENGINE bump in ../.env.
ARG GO_VERSION=1.26.0
ARG BASE_VER=3.24.4

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
RUN apk add --no-cache git make
COPY go.mod go.sum ./
COPY Makefile ./
COPY cmd ./cmd
COPY internal ./internal
RUN GOOS="$TARGETOS" GOARCH="$TARGETARCH" make build

FROM alpine:${BASE_VER}
RUN apk add --no-cache ca-certificates
COPY --from=build /src/bin/spoofskipper /usr/local/bin/spoofskipper
COPY LICENSE /usr/share/licenses/spoofskipper/LICENSE
COPY --chmod=0755 reload refresh /
VOLUME ["/config", "/data"]
ENTRYPOINT ["/usr/local/bin/spoofskipper"]
CMD ["serve", "-config-dir", "/config", "-state-dir", "/data"]
