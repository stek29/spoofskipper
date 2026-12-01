import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("migrate-engine-config.py")
SPEC = importlib.util.spec_from_file_location("migration", SCRIPT)
migration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(migration)

LEGACY = b"import 'config.jsonnet'\n"
CONSTANT_RENDER = '{"outbounds": []}'
SENTINEL = "synthetic-private-marker"


class MigrationTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        os.chmod(self.root, 0o700)
        self.config = self.root / "source-config"
        self.config.mkdir()
        (self.config / "sing.jsonnet").write_bytes(LEGACY)
        self.state = self.root / "source-state"
        self.state.mkdir()
        (self.state / "state.json").write_text(SENTINEL)
        self.output = self.root / "result"
        template = patch.object(migration, "LEGACY_TEMPLATE_SHA256", hashlib.sha256(LEGACY).hexdigest())
        template.start()
        self.addCleanup(template.stop)

    def fake_engine(self, name, render=CONSTANT_RENDER, check_status=0):
        engine = self.root / name
        engine.write_text(
            "#!" + sys.executable + "\n"
            "import sys\n"
            f"print({SENTINEL!r}, file=sys.stderr)\n"
            "if sys.argv[1] == 'render':\n"
            f"    print({render!r})\n"
            "elif sys.argv[1] == 'check':\n"
            f"    print({SENTINEL!r})\n"
            f"    sys.exit({check_status})\n"
            "else:\n"
            "    sys.exit(2)\n"
        )
        engine.chmod(0o700)
        return engine

    def stage(self, **engine_options):
        legacy = self.fake_engine("legacy")
        candidate = self.fake_engine("candidate", **engine_options)
        argv = [
            str(SCRIPT), "--config-dir", str(self.config), "--state-dir", str(self.state),
            "--output-dir", str(self.output), "--legacy-binary", str(legacy),
            "--candidate-binary", str(candidate),
        ]
        out, err = io.StringIO(), io.StringIO()
        old_mask = os.umask(0o077)
        try:
            with patch.object(sys, "argv", argv), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = migration.main()
        finally:
            os.umask(old_mask)
        logs = out.getvalue() + err.getvalue()
        self.assertNotIn(SENTINEL, logs)
        return code, logs

    def test_stage_rewrites_provider_composition_and_preserves_backup(self):
        source = """// std.extVar('subscription_outbounds')
local text = "import 'local-subs.json'";
local block = |||
  import 'local-subs.json'
|||;
local overlay = std.parseJson(importstr './local-subs.json');
local plain = import @'local-subs.json';
local external = std /* comment */ .extVar("subscription_outbounds");
local helper = import 'helper.libsonnet';
{
  choice: 'proxy',
  tun_outbound: $.choice,
  outbounds: overlay.outbounds + [
    node { tag: 'clone', detour: 'via' }
    for node in plain.outbounds
    if std.member(external.groups.primary, node.tag)
  ] + helper,
}
"""
        (self.config / "config.jsonnet").write_text(source)
        (self.config / "helper.libsonnet").write_text(
            "[{ type: 'direct', tag: 'via' }, { type: 'selector', tag: 'proxy', outbounds: ['leaf', 'clone'] }]"
        )
        (self.config / "local-manager.json").write_text(json.dumps({
            "refresh_seconds": 1234, "probes_enabled": True, "managed_selectors": ["proxy"],
            "throughput_rotation_seconds": 800, "shutdown_timeout": 10, "probe_port": 19090,
        }))
        (self.config / "local-subs-config.json").write_text(json.dumps({
            "subscriptions": [
                {"prefix": "demo", "url": "https://provider.invalid", "headers": {"X-Demo": SENTINEL},
                 "ignore_regex": None, "group_template": "{country}", "refresh_seconds": 200},
                {"prefix": "backup", "url": "https://backup.invalid", "exclude_transport_types": []},
            ],
            "outbound_settings": {"global": None, "types": {"http": None, "socks": {"detour": "direct"}}},
        }))
        code, logs = self.stage()
        self.assertEqual(code, 0, logs)
        backup = self.output / "backup"
        candidate = self.output / "candidate"
        self.assertEqual((self.config / "config.jsonnet").read_text(), source)
        self.assertEqual((backup / "config" / "config.jsonnet").read_text(), source)
        self.assertEqual((backup / "state" / "state.json").read_text(), SENTINEL)
        self.assertEqual((candidate / "state" / "state.json").read_text(), SENTINEL)
        config = candidate / "config"
        private = (config / migration.PRIVATE).read_text()
        metadata, end = json.JSONDecoder().raw_decode(private)
        self.assertEqual(metadata["providers"]["refresh_seconds"], 1234)
        self.assertEqual(metadata["providers"]["subscriptions"][0]["headers"], {"X-Demo": SENTINEL})
        self.assertNotIn("ignore_regex", metadata["providers"]["subscriptions"][0])
        self.assertEqual([entry["prefix"] for entry in metadata["providers"]["subscriptions"]], ["demo", "backup"])
        self.assertEqual(metadata["providers"]["subscriptions"][0]["group_template"], "{country}")
        self.assertEqual(metadata["providers"]["outbound_settings"], {"types": {"socks": {"detour": "direct"}}})
        self.assertEqual(metadata["selection"]["throughput_rotation_seconds"], 800)
        self.assertEqual(metadata["probes"], {"enabled": True})
        self.assertEqual(metadata["runtime"], {"shutdown_timeout": 10})
        builder = private[end:]
        self.assertIn("// std.extVar('subscription_outbounds')", builder)
        self.assertIn('local text = "import \'local-subs.json\'";', builder)
        self.assertIn("local overlay = _spoofskipper_subscriptions;", builder)
        self.assertIn("local plain = _spoofskipper_subscriptions;", builder)
        self.assertIn("local external = _spoofskipper_subscriptions;", builder)
        self.assertIn("import 'helper.libsonnet'", builder)
        self.assertTrue(all(not (config / name).exists() for name in migration.LEGACY_FILES))
        for path in (self.output, *self.output.rglob("*")):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600)

        if jsonnet := shutil.which("jsonnet"):
            native = subprocess.run(
                [jsonnet, "-e", """
                    (import 'spoofskipper.jsonnet').sing_box({
                      outbounds: [{type: 'http', tag: 'leaf', server: 'proxy.invalid', server_port: 8080}],
                      groups: {primary: ['leaf']},
                    })
                """],
                cwd=config, capture_output=True, check=True, text=True,
            )
            core = json.loads(native.stdout)
            self.assertEqual([outbound["tag"] for outbound in core["outbounds"]],
                             ["leaf", "clone", "via", "proxy", "direct"])
            self.assertEqual(core["outbounds"][1]["detour"], "via")
            self.assertEqual(core["route"]["rules"][-1], {"inbound": "tun", "outbound": "proxy"})

    def test_no_providers_keeps_explicit_disk_snapshot_import(self):
        (self.config / "config.jsonnet").write_text(
            "local from_disk = import 'local-subs.json'; "
            "{outbounds: from_disk.outbounds + std.extVar('subscription_outbounds').outbounds}"
        )
        (self.config / "local-subs.json").write_text('{"outbounds": []}')
        argument, source = migration.migrate_overrides(self.config, False, container=False)
        self.assertIn("import 'local-subs.json'", source)
        self.assertIn(argument + ".outbounds", source)

    def test_unhandled_helper_dependency_leaves_only_complete_backup(self):
        (self.config / "config.jsonnet").write_text("import 'helper.libsonnet'")
        (self.config / "helper.libsonnet").write_text(
            "local input = std.extVar('subscription_outbounds'); {outbounds: input.outbounds}"
        )
        code, logs = self.stage()
        self.assertEqual(code, 1)
        self.assertIn("helper needs explicit builder input", logs)
        self.assertTrue((self.output / "backup" / "config" / "helper.libsonnet").is_file())
        self.assertEqual([path.name for path in self.output.iterdir()], ["backup"])

    def test_unknown_legacy_metadata_is_rejected_without_printing_key(self):
        (self.config / "config.jsonnet").write_text("{}")
        (self.config / "local-manager.json").write_text(json.dumps({SENTINEL: 1}))
        code, logs = self.stage()
        self.assertEqual(code, 1)
        self.assertIn("unsupported fields", logs)
        self.assertEqual([path.name for path in self.output.iterdir()], ["backup"])

    def test_metadata_difference_is_detected_before_candidate_render(self):
        (self.config / "config.jsonnet").write_text("{}")
        (self.config / "local-manager.json").write_text('{"managed_selectors": ["proxy"], "probes_enabled": true}')
        with patch.object(migration, "migrate_metadata", return_value={}):
            code, logs = self.stage()
        self.assertEqual(code, 1)
        self.assertIn("metadata differ", logs)
        self.assertEqual([path.name for path in self.output.iterdir()], ["backup"])

    def test_render_difference_discards_candidate_without_printing_output(self):
        (self.config / "config.jsonnet").write_text("{}")
        code, logs = self.stage(render=json.dumps({"secret": SENTINEL}))
        self.assertEqual(code, 1)
        self.assertIn("native renders differ", logs)
        self.assertEqual([path.name for path in self.output.iterdir()], ["backup"])

    def test_managed_check_failure_discards_candidate(self):
        (self.config / "config.jsonnet").write_text("{}")
        code, logs = self.stage(check_status=1)
        self.assertEqual(code, 1)
        self.assertIn("managed check failed", logs)
        self.assertEqual([path.name for path in self.output.iterdir()], ["backup"])


if __name__ == "__main__":
    unittest.main()
