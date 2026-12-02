# SPDX-License-Identifier: GPL-3.0-or-later
"""Run in the network-isolated Linux lab with the candidate CLI at /manager
and the cleanup helper at /cleanup. Kills the manager with SIGKILL while
sources are being replaced, then checks that the helper removes exactly the
objects the capture lease owns and leaves foreign state alone."""
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

assert os.environ.get("SS_CAPTURE_DISPOSABLE_LAB") == "1"
assert Path("/.dockerenv").exists()
base = Path(tempfile.mkdtemp())
state, sock, source = base / "state", base / "manager.sock", base / "members.json"
site = """{schema_version:1,runtime:{egress:{mode:'system',dns_server:'192.0.2.53:53',bypass_mark:65536}},
 sing_box(subs):: {
 capture:{kernel:{ingress_interfaces:['fixture'],output:true,mark:256,mask:3840,bypass_mark:65536,table:7013,priority:1300},rules:[{rule_set:'members',outbound:'direct'}]},
 inbounds:[{type:'tun',tag:'tun',interface_name:'sstun',address:['172.31.0.1/30','fd42:177::1/126'],stack:'system',dns_mode:'disabled'},
 {type:'mixed',tag:'proxy',listen:'127.0.0.1',listen_port:17080}],
 outbounds:[{type:'direct',tag:'direct'}],
 route:{auto_detect_interface:false,rules:[{inbound:'proxy',rule_set:'members',outbound:'direct'},{action:'reject'}],
 rule_set:[{type:'local',tag:'members',path:'members.json',format:'source'}]}
 }}"""
(base / "spoofskipper.jsonnet").write_text(site)


def run(*args):
    return subprocess.run(args, capture_output=True, text=True)


def members(n):
    return json.dumps({"version": 4, "rules": [{"ip_cidr": f"192.0.2.{n}/32"}]}).encode()


def ctl(*args, raw=None):
    return subprocess.run(["/manager", "ctl", *args, "-socket", sock], input=raw, capture_output=True)


def status():
    try:
        return json.loads(ctl("status").stdout).get("capture") or {}
    except ValueError:
        return {}


def tables():
    return json.loads(run("nft", "-j", "list", "tables").stdout)["nftables"]


def snapshot():
    # The killed core leaves its own auto_route rule for the tun device
    # behind; it is not capture state, so it is excluded from the comparison.
    return tuple("\n".join(l for l in v.splitlines() if "sstun" not in l) for v in (run("nft", "list", "ruleset").stdout, run("ip", "-4", "rule").stdout,
            run("ip", "-6", "rule").stdout, run("ip", "route", "show", "table", "100").stdout))


run("ip", "link", "add", "fixture", "type", "dummy")
run("ip", "link", "set", "fixture", "up")
# Foreign state next to the capture objects. None of it may be touched.
run("nft", "add", "table", "inet", "foreign")
run("nft", "add", "chain", "inet", "foreign", "c", "{ type filter hook prerouting priority -50 ; }")
run("nft", "add", "table", "inet", "sscap_7013_foreign")  # right prefix, no ownership comment
run("ip", "rule", "add", "pref", "1299", "fwmark", "0x1/0x1", "table", "100")
run("ip", "-6", "rule", "add", "pref", "5000", "fwmark", "0x1/0x1", "table", "100")
run("ip", "route", "add", "blackhole", "198.18.0.0/15", "table", "100")
foreign = snapshot()
source.write_bytes(members(1))
p = subprocess.Popen(["/manager", "serve", "-config-dir", base, "-state-dir", state, "-socket", sock])
try:
    end = time.monotonic() + 25
    while time.monotonic() < end and not status().get("ready"):
        time.sleep(0.1)
    assert status().get("ready"), ctl("status").stdout
    owned = [t["table"]["name"] for t in tables() if t.get("table", {}).get("name", "").startswith("sscap_7013_")
             and t["table"]["name"] != "sscap_7013_foreign"]
    assert owned, tables()
    # Replace sources until the process is killed in the middle of an update.
    for n in range(2, 40):
        ctl("install-source", "-tag", "members", raw=members(n))
        if n == 6:
            time.sleep(0.01)
            p.send_signal(signal.SIGKILL)
            break
    p.wait(timeout=10)
    assert (base / "capture.lease").is_file()
    out = run("/cleanup", "-socket", str(sock), "-wait", "5s")
    assert out.returncode == 0, out.stderr
    assert not (base / "capture.lease").exists()
    names = sorted(t["table"]["name"] for t in tables() if "table" in t)
    assert names == ["foreign", "sscap_7013_foreign"], names
    after = snapshot()
    import difflib
    assert after == foreign, "foreign state changed:\n" + "\n".join(difflib.unified_diff(
        "".join(foreign).splitlines(), "".join(after).splitlines(), lineterm=""))
    print("PASS kill during update, helper removed exactly the owned objects", flush=True)
finally:
    if p.poll() is None:
        p.kill()
