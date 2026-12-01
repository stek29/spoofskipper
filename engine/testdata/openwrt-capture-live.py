# SPDX-License-Identifier: GPL-3.0-or-later
"""Run in the network-isolated Linux lab with the candidate CLI at /manager."""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time

assert os.environ.get("SS_CAPTURE_DISPOSABLE_LAB") == "1"
assert Path("/.dockerenv").exists()
assert not subprocess.check_output(["ip", "route", "show"]).strip()
base = Path(tempfile.mkdtemp())
state = base / "state"
sock = base / "manager.sock"
source = base / "members.json"
failure = base / "reject-switch"
os.environ["PATH"] = str(base) + ":" + os.environ["PATH"]
real_nft = shutil.which("nft")
# Only the final hook transaction fails. nft --check still validates the switch.
(base / "nft").write_text(f"""#!/bin/sh
if [ "$1" = '-c' ] && [ -f "{base}/reject-check" ]; then exit 1; fi
if [ "$1" = '-f' ] && [ -f "{base}/reject-cleanup" ]; then exit 1; fi
if [ "$1" = '-f' ] && [ -f "{failure}" ]; then
  tmp=$(mktemp)
  cat > "$tmp"
  if grep -q 'add chain inet .* ingress ' "$tmp"; then rm "$tmp"; exit 1; fi
  "{real_nft}" "$@" < "$tmp"; result=$?; rm "$tmp"; exit "$result"
fi
exec "{real_nft}" "$@"
""")
(base / "nft").chmod(0o700)
site = """{schema_version:1,runtime:{egress:{mode:'system',dns_server:'192.0.2.53:53',bypass_mark:65536}},
 sing_box(subs):: {
 kernel_capture:{inbound:'tun',ingress_interfaces:['fixture'],output:true,mark:256,mask:3840,bypass_mark:65536,table:7013,priority:1300},
 inbounds:[{type:'tun',tag:'tun',interface_name:'sstun',address:['172.31.0.1/30','fd42:177::1/126'],stack:'system',dns_mode:'disabled'},
 {type:'mixed',tag:'proxy',listen:'127.0.0.1',listen_port:17080}],
 outbounds:[{type:'direct',tag:'direct'}],
 route:{auto_detect_interface:false,rules:[{outbound:'direct',kernel_capture:true,rule_set:'members'}, {action:'reject'}],
 rule_set:[{type:'local',tag:'members',path:'members.json',format:'source'}]}
 }}"""
(base / "spoofskipper.jsonnet").write_text(site)
a, b = "192.0.2.20", "192.0.2.21"


def members(ip):
    return json.dumps({"version": 4, "rules": [{"ip_cidr": ip + "/32"}]}).encode()


def replace(raw):
    tmp = base / "stage"
    tmp.write_bytes(raw)
    tmp.replace(source)


def ctl(*args, raw=None, check=True):
    return subprocess.run(["/manager", "ctl", *args, "-socket", sock], input=raw,
                          capture_output=True, check=check)


def status():
    return json.loads(ctl("status").stdout).get("capture") or {}


def wait(predicate, label):
    end = time.monotonic() + 25
    while time.monotonic() < end:
        try:
            if predicate():
                return
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        time.sleep(0.1)
    raise AssertionError(label + ": " + str(status()))


def start():
    return subprocess.Popen(["/manager", "serve", "-config-dir", base, "-state-dir", state,
                             "-socket", sock])


def listener():
    s = socket.socket()
    s.bind(("0.0.0.0", 17991))
    s.listen()
    while True:
        c, _ = s.accept()
        with c:
            c.sendall(b"hello")


def matcher(ip):
    try:
        with socket.create_connection(("127.0.0.1", 17080), 1) as c:
            c.settimeout(1)
            c.sendall(bytes.fromhex("050100"))
            f = c.makefile("rb")
            assert f.read(2) == bytes.fromhex("0500")
            c.sendall(bytes.fromhex("05010001") + socket.inet_aton(ip) + struct.pack("!H", 17991))
            h = f.read(4)
            if len(h) != 4 or h[1] != 0:
                return False
            f.read(6 if h[3] == 1 else 18)
            return f.read(5) == b"hello"
    except OSError:
        return False


subprocess.run(["ip", "link", "add", "fixture", "type", "dummy"], check=True)
subprocess.run(["ip", "link", "set", "fixture", "up"], check=True)
for ip in (a, b):
    subprocess.run(["ip", "addr", "add", ip + "/32", "dev", "fixture"], check=True)
threading.Thread(target=listener, daemon=True).start()
replace(members(a))
p = start()
try:
    wait(lambda: status().get("ready"), "core startup")
    initial = status()["core"]
    lease = (base / "capture.lease").read_bytes()
    tun_index = socket.if_nametoindex("sstun")
    assert matcher(a) and not matcher(b)
    assert ctl("install-source", "-tag", "members", raw=b"{}", check=False).returncode
    assert ctl("install-source", "-tag", "../elsewhere", raw=members(b), check=False).returncode
    assert source.read_bytes() == members(a)

    initial_good = (state / "sing.json").read_bytes()
    check = base / "reject-check"
    check.touch()
    assert ctl("install-source", "-tag", "members", raw=members(b), check=False).returncode
    check.unlink()
    assert source.read_bytes() == members(a)
    assert (state / "sing.json").read_bytes() == initial_good
    # Journal writes can fail after kernel staging. The rejected source must
    # remain outside the watched path in this case as well.
    previous = state / "sing.prev.json"
    previous.mkdir()
    assert ctl("install-source", "-tag", "members", raw=members(b), check=False).returncode
    previous.rmdir()
    ctl("resync")
    assert source.read_bytes() == members(a) and matcher(a) and not matcher(b)
    replace(b" " * ((4 << 20) + 1))
    failure.touch()
    pending = json.loads(ctl("install-source", "-tag", "members", raw=members(b)).stdout)
    assert pending["core"] != initial and pending["kernel"] == initial and not pending["ready"]
    assert (state / "activating").exists() and (state / "sing.prev.json").is_file()
    assert matcher(b) and not matcher(a)
    failure.unlink()
    wait(lambda: status().get("ready"), "retry without a file event")
    assert not (state / "activating").exists()
    assert socket.if_nametoindex("sstun") == tun_index and (base / "capture.lease").read_bytes() == lease
    replace(members(a))
    wait(lambda: status().get("core") == initial and status().get("ready"), "atomic file rename")
    assert matcher(a) and not matcher(b)
    replace(members(b))
    wait(lambda: status().get("core") != initial and status().get("ready"), "second atomic rename")
    good = (state / "sing.json").read_bytes()
    replace(b"{")
    wait(lambda: status().get("source_error"), "invalid replacement")
    assert (state / "sing.json").read_bytes() == good and matcher(b)
    p.kill()
    p.wait(timeout=10)
    if os.getenv("SS_CAPTURE_TEST_LEASE_EXPIRY") == "1":
        tables = json.loads(subprocess.check_output([real_nft, "-j", "list", "tables", "inet"]))
        name = next(item["table"]["name"] for item in tables["nftables"]
                    if item.get("table", {}).get("name", "").startswith("sscap_7013_"))
        end = time.monotonic() + 70
        while time.monotonic() < end:
            gate = subprocess.check_output([real_nft, "-n", "list", "set", "inet", name, "lease"])
            if b"elements =" not in gate:
                break
            time.sleep(1)
        else:
            raise AssertionError("unrefreshed orphan gate did not expire")
    p = start()
    wait(lambda: status().get("ready") and matcher(b), "offline crash recovery")
    # Disable capture while the live core is ahead of the kernel. A
    # replacement's recovery reference must remain the last converged bytes.
    failure.touch()
    pending = json.loads(ctl("install-source", "-tag", "members", raw=members(a)).stdout)
    assert not pending["ready"] and matcher(a)
    lines = [line for line in site.splitlines() if not line.lstrip().startswith("kernel_capture:{")]
    disabled = "\n".join(lines).replace("kernel_capture:true,", "")
    (base / "spoofskipper.jsonnet").write_text(disabled)
    ctl("reload")
    wait(lambda: not status() and json.loads(ctl("status").stdout)["running"], "disable pending capture")
    assert previous.read_bytes() == good and not (state / "activating").exists()
    failure.unlink()
    (base / "spoofskipper.jsonnet").write_text(site)
    ctl("reload")
    wait(lambda: status().get("ready"), "re-enable capture")
    cleanup = base / "reject-cleanup"
    cleanup.touch()
    p.send_signal(signal.SIGTERM)
    assert p.wait(timeout=15) != 0
    assert (base / "capture.lease").is_file()
    cleanup.unlink()
    p = start()
    wait(lambda: status().get("ready"), "recover failed shutdown cleanup")
    p.send_signal(signal.SIGTERM)
    assert p.wait(timeout=15) == 0
    assert not (base / "capture.lease").exists()
    assert "sscap_7013" not in subprocess.check_output([real_nft, "list", "tables"], text=True)
    for family in ("-4", "-6"):
        assert not subprocess.check_output(["ip", family, "rule", "show", "pref", "1300"]).strip()
    print("PASS live capture, core matcher publication, recovery and stop", flush=True)
finally:
    if p.poll() is None:
        p.terminate()
        p.wait(timeout=20)
