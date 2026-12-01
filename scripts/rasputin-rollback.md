# Manual rasputin rollback

Use this procedure to restore the previous Python `sing-tun` service from a
quiesced backup. The configuration archive on the Mac does not contain the
runtime state required by this procedure.

## Back up before cutover

Run as root on rasputin in the approved cutover window. This stops `sing-tun`.
Keep it stopped until the backup finishes, and confirm any other state writers
are stopped before copying `data`.

```sh
set -eu
umask 077
cd /root/spoofskipper
backup=$(mktemp -d /root/spoofskipper-legacy.XXXXXXXX)
legacy=ghcr.io/stek29/spoofskipper/sing-box@sha256:723ec95dedeb7c0df70781ab9fbf1d889b3b2e14442033bc0dfccabadd09a0f8
compose() {
  docker compose --project-name spoofskipper --project-directory /root/spoofskipper \
    -f docker-compose.yml -f docker-compose.macvlan.yml "$@"
}
container=$(compose ps -q sing-tun)
test -n "$container"
test "$(docker inspect --format '{{.Image}}' "$container")" = \
  "$(docker image inspect --format '{{.Id}}' "$legacy")"
compose stop sing-tun
test "$(docker inspect --format '{{.State.Running}}' "$container")" = false
test ! -e data/activating
mkdir "$backup/config"
cp -a .env docker-compose.yml docker-compose.macvlan.yml "$backup/"
cp -a config/sing "$backup/config/"
cp -a data "$backup/"
git rev-parse HEAD > "$backup/checkout.txt"
printf '%s\n' "$legacy" > "$backup/image.txt"
printf '%s\n' "$backup"
```

Record the printed backup path. Keep the directory root-owned with mode 0700,
and keep the exact image available locally.

## Restore

If ordinary SSH fails, connect from the LAN with the existing host key alias,
or use the console.

```sh
ssh -o HostKeyAlias=rasputin.lan root@192.168.55.5
sudo python3 /root/rasputin-rollback.py /root/QUIESCED-BACKUP
```

To detach from SSH, run this from a root shell with the actual backup path.

```sh
umask 077
log=$(mktemp /root/spoofskipper-rollback.XXXXXXXX.log)
nohup python3 /root/rasputin-rollback.py /root/QUIESCED-BACKUP >"$log" 2>&1 </dev/null &
```

The script restores `config/sing` and `data` and recreates only `sing-tun`.
It preserves the failed Go generation in the printed recovery directory. The
existing network, sibling containers, and checkout revision are preserved.

Verify DNS and actual IPv4 and IPv6 traffic from a LAN or WireGuard client
through stekwrt. Clients may need to resolve domains again because restoring
the old state also restores its FakeIP mappings.

Recovery is manual. If interrupted after stopping the service, inspect the
printed recovery directory before retrying. `failed-0` and `failed-1` hold
the displaced config and data, and `saved-0` and `saved-1` are staged copies
that may still await promotion. A partial restore or missing container can
require manual completion from the console. Keep both state generations until
you verify recovery.
