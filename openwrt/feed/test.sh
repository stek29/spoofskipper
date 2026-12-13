#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

apk=$1 version=$2 input=$3 binaries=$4
repo=$(cd -- "$(dirname -- "$0")/../.." && pwd)
tmp=$(mktemp -d)
server=
trap 'if [[ -n $server ]]; then kill "$server" 2>/dev/null || :; fi; rm -rf -- "$tmp"' EXIT
mkdir "$tmp/keys" "$tmp/empty-keys" "$tmp/root" "$tmp/download" "$tmp/extracted" "$tmp/nowarp" "$tmp/ui" "$tmp/zapret2"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/private.pem" 2>/dev/null
openssl pkey -in "$tmp/private.pem" -pubout -out "$tmp/keys/spoofskipper.pem"
mkdir "$tmp/http"
python3 - "$tmp/http" > "$tmp/port" <<'PY' &
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import sys
server = ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=sys.argv[1]))
print(server.server_port, flush=True)
server.serve_forever()
PY
server=$!
for _ in {1..100}; do
    [[ ! -s $tmp/port ]] || break
    sleep .05
done
url="http://127.0.0.1:$(cat "$tmp/port")"
release="$tmp/http/versioned"
bash "$repo/openwrt/feed/sign.sh" "$apk" "$version" "$input" "$release" "$tmp/private.pem" \
    "$tmp/keys/spoofskipper.pem" "$url/versioned"
# Serve the stable index on a completely different path than the APKs.
mkdir "$tmp/http/stable"
cp "$release/packages.adb" "$tmp/http/stable/"
client=(--root "$tmp/root" --repositories-file /dev/null --repository "$url/stable/packages.adb"
    --arch aarch64_cortex-a53 --no-cache)
if "$apk" fetch "${client[@]}" --keys-dir "$tmp/empty-keys" -o "$tmp/download" spoofskipper; then
    echo "untrusted feed was accepted" >&2
    exit 1
fi
"$apk" fetch "${client[@]}" --keys-dir "$tmp/keys" -o "$tmp/download" \
    spoofskipper spoofskipper-nowarp spoofskipper-ui zapret2
for file in "$release/"*.apk; do cmp "$file" "$tmp/download/${file##*/}"; done
engine="$tmp/download/spoofskipper-$version-r1.apk"
"$apk" extract --keys-dir "$tmp/keys" --no-chown --destination "$tmp/extracted" "$engine"
cmp "$binaries/spoofskipper" "$tmp/extracted/usr/bin/spoofskipper"
cmp "$binaries/spoofskipper-capture-cleanup" "$tmp/extracted/usr/libexec/spoofskipper-capture-cleanup"
cmp "$repo/openwrt/package/files/spoofskipper.keep" "$tmp/extracted/lib/upgrade/keep.d/spoofskipper"
nowarp="$tmp/download/spoofskipper-nowarp-$version-r1.apk"
"$apk" extract --keys-dir "$tmp/keys" --no-chown --destination "$tmp/nowarp" "$nowarp"
cmp "$binaries/nowarp/spoofskipper" "$tmp/nowarp/usr/bin/spoofskipper"
cmp "$binaries/spoofskipper-capture-cleanup" "$tmp/nowarp/usr/libexec/spoofskipper-capture-cleanup"
# Same file set as the full package apart from apk's per-package file list;
# only the engine binary differs.
files() { (cd "$1" && find . -not -path './lib/apk/packages/*' | sort); }
diff <(files "$tmp/extracted") <(files "$tmp/nowarp")
"$apk" extract --keys-dir "$tmp/keys" --no-chown --destination "$tmp/ui" \
    "$tmp/download/spoofskipper-ui-$version-r1.apk"
test -s "$tmp/ui/usr/share/spoofskipper/clash-ui/index.html"
test -s "$tmp/ui/usr/share/licenses/spoofskipper-ui/LICENSE"

zapret2_tag=$(sed -nE 's/^ZAPRET2_TAG=v([0-9]+(\.[0-9]+)+)$/\1/p' "$repo/openwrt/zapret2/upstream.env")
"$apk" extract --keys-dir "$tmp/keys" --no-chown --destination "$tmp/zapret2" \
    "$tmp/download/zapret2-$zapret2_tag-r${version%%.*}.apk"
z="$tmp/zapret2"
cmp "$binaries/zapret2/nfqws2" "$z/usr/bin/nfqws2"
for lib in zapret-lib zapret-antidpi zapret-auto; do
    cmp "$binaries/zapret2/$lib.lua" "$z/usr/share/zapret2/lua/$lib.lua"
done
cmp "$binaries/zapret2/LICENSE.txt" "$z/usr/share/licenses/zapret2/LICENSE"
cmp "$repo/openwrt/zapret2/files/quic_initial_dbankcloud_ru.bin" "$z/usr/share/zapret2/files/quic_initial_dbankcloud_ru.bin"
cmp "$repo/openwrt/zapret2/files/zapret2.init" "$z/etc/init.d/zapret2"
cmp "$repo/openwrt/zapret2/files/nfqws2.conf" "$z/etc/zapret2/nfqws2.conf"
cmp "$repo/openwrt/zapret2/files/rules.nft" "$z/usr/share/zapret2/rules.nft"
# The rules are package-owned: the strategy is the only file in /etc/zapret2.
diff <(cd "$z/etc/zapret2" && ls -A) <(echo nfqws2.conf)
diff <(cut -d' ' -f1 "$z/lib/apk/packages/zapret2.conffiles") <(echo /etc/zapret2/nfqws2.conf)
cmp "$repo/openwrt/zapret2/files/zapret2-wan-ifs" "$z/usr/libexec/zapret2-wan-ifs"
cmp "$repo/openwrt/zapret2/files/zapret2.hotplug" "$z/etc/hotplug.d/iface/95-zapret2"
cmp "$repo/openwrt/zapret2/files/zapret2.fw4include" "$z/usr/share/zapret2/fw4-include"
cmp "$repo/openwrt/zapret2/files/zapret2.uci-defaults" "$z/etc/uci-defaults/90-zapret2"
test -x "$z/usr/libexec/zapret2-wan-ifs" && test -x "$z/etc/uci-defaults/90-zapret2"
# The package must stay out of fw4's include directories.
test ! -e "$z/usr/share/nftables.d"
cmp "$repo/openwrt/zapret2/files/zapret2.keep" "$z/lib/upgrade/keep.d/zapret2"
test -x "$z/usr/bin/nfqws2" && test -x "$z/etc/init.d/zapret2"
