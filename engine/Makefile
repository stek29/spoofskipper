# SPDX-License-Identifier: GPL-3.0-or-later
#
# sing-box needs its release build tags and -checklinkname=0 (see
# sing-box release/LDFLAGS). naive is left out: it needs cronet/cgo.
# with_gvisor is required by the WireGuard (WARP) endpoint unless it sets
# "system": true.

TAGS ?= with_quic,with_utls,with_wireguard,with_gvisor,with_clash_api,badlinkname,tfogo_checklinkname0
LDFLAGS ?= -s -w -buildid= -checklinkname=0
GOFLAGS_BUILD = -trimpath -tags "$(TAGS)$(PROFILE_TAGS)" -ldflags "$(LDFLAGS)"
OUT ?= bin

.PHONY: build build-openwrt test vet cross clean

# The OpenWrt APK omits the native services[type=api] daemon.
build-openwrt: PROFILE_TAGS = ,without_api_service
build build-openwrt:
	CGO_ENABLED=0 go build $(GOFLAGS_BUILD) -o $(OUT)/spoofskipper ./cmd/spoofskipper

test:
	go test -race -tags "$(TAGS)" -ldflags "-checklinkname=0" ./...

vet:
	go vet -tags "$(TAGS)" ./...

# Static Linux binaries for arm64 deployment and amd64 CI runners.
cross:
	for arch in arm64 amd64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build $(GOFLAGS_BUILD) \
			-o $(OUT)/spoofskipper-linux-$$arch ./cmd/spoofskipper || exit 1; \
	done

clean:
	rm -rf $(OUT)
