import io
import json
import os
import tempfile
import subprocess
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


class RedactionTests(unittest.TestCase):
    def test_redact_text_and_obj(self):
        from airdp_lib import redact

        redact.register_secret("SuperSecret42")
        s = redact.redact_text("password=abc -p topsecret SuperSecret42")
        self.assertNotIn("topsecret", s)
        self.assertNotIn("SuperSecret42", s)
        self.assertIn("password=***", s)
        obj = redact.redact_obj({"password": "abc", "nested": {"token": "xyz"}, "text": "SuperSecret42"})
        self.assertEqual(obj["password"], "***")
        self.assertEqual(obj["nested"]["token"], "***")
        self.assertNotIn("SuperSecret42", obj["text"])


class SecurityTests(unittest.TestCase):
    def test_protected_secrets(self):
        from airdp_lib import security

        tmp = Path(tempfile.mkdtemp(prefix="airdp-sec-"))
        try:
            sf = tmp / "secrets.json"
            with mock.patch.object(security, "secrets_file", lambda: sf):
                security.secret_set("TEST_SECRET_X", "valeur123")
                self.assertTrue(sf.exists())
                self.assertEqual(oct(sf.stat().st_mode & 0o777), "0o600")
                rows = security.secret_list()
                self.assertTrue(any(r["key"] == "TEST_SECRET_X" and r["value"] == "***" for r in rows))
                os.environ.pop("TEST_SECRET_X", None)
                security.load_protected_secrets()
                self.assertEqual(os.environ.get("TEST_SECRET_X"), "valeur123")
                self.assertTrue(security.secret_delete("TEST_SECRET_X"))
                os.environ.pop("TEST_SECRET_X", None)
        finally:
            os.environ.pop("TEST_SECRET_X", None)
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)

    def test_manifest_verify(self):
        from airdp_lib import security

        self.assertTrue(security.manifest_path().exists())
        rows = security.verify_all_tools()
        self.assertTrue(rows)
        bad = [r for r in rows if not r.get("ok")]
        self.assertEqual(bad, [])


class AutomationTests(unittest.TestCase):
    def test_script_variables_conditions_loops(self):
        from airdp_lib import automation

        script = """
# comment
set X hello
if X == hello
  echo ok1
else
  echo bad
endif
for V in a b c
  echo item-$V
endfor
repeat 2
  echo rep$REPEAT_INDEX
endrepeat
"""
        res = automation.run_script(text=script)
        self.assertTrue(res["ok"], res)
        messages = [e.get("message") for e in res["events"] if e["event"] == "echo"]
        self.assertIn("ok1", messages)
        self.assertNotIn("bad", messages)
        self.assertEqual(sum(1 for m in messages if str(m).startswith("item-")), 3)
        self.assertEqual(sum(1 for m in messages if str(m).startswith("rep")), 2)

    def test_script_parse_errors(self):
        from airdp_lib import automation

        with self.assertRaises(automation.ScriptError):
            automation.parse_script("if X == 1\necho x")
        with self.assertRaises(automation.ScriptError):
            automation.parse_script("endfor")

    def test_script_checkpoint_on_failure_and_resume(self):
        from airdp_lib import automation

        tmp = Path(tempfile.mkdtemp(prefix="airdp-script-"))
        try:
            old_home = os.environ.get("AIRDP_HOME")
            os.environ["AIRDP_HOME"] = str(tmp)
            import importlib

            import airdp_lib.util as util
            import airdp_lib.automation as aut

            importlib.reload(util)
            importlib.reload(aut)
            script = tmp / "s.airdp"
            script.write_text("set A 1\nfail boom\n", encoding="utf-8")
            res = aut.run_script(target="u@test", script_path=str(script))
            self.assertFalse(res["ok"])
            self.assertTrue((util.session_dir("u@test") / ("script_" + __import__("hashlib").sha1("s.airdp".encode()).hexdigest()[:12] + ".json")).exists())
            if old_home is None:
                os.environ.pop("AIRDP_HOME", None)
            else:
                os.environ["AIRDP_HOME"] = old_home
            importlib.reload(util)
            importlib.reload(aut)
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


class FileSyncTests(unittest.TestCase):
    def test_local_listing_excludes(self):
        from airdp_lib import filesync

        tmp = Path(tempfile.mkdtemp(prefix="airdp-sync-"))
        try:
            (tmp / "a.txt").write_text("a")
            (tmp / "sub").mkdir()
            (tmp / "sub" / "b.log").write_text("bb")
            (tmp / "skip.tmp").write_text("x")
            root, files, excluded = filesync._local_files(tmp, ["*.tmp"])
            self.assertIn("a.txt", files)
            self.assertIn("sub/b.log", files)
            self.assertNotIn("skip.tmp", files)
            self.assertIn("skip.tmp", excluded)
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


class JournalTests(unittest.TestCase):
    def test_export_html_md_redacts(self):
        from airdp_lib import extras, journal

        tmp = Path(tempfile.mkdtemp(prefix="airdp-journal-"))
        try:
            jf = tmp / "journal.jsonl"
            jf.write_text(
                json.dumps({"ts": 1700000000, "event": "exec", "cmd": "echo password=secret123", "rc": 0, "out": "ok"}) + "\n",
                encoding="utf-8",
            )
            with mock.patch.object(extras, "journal_plain_file", lambda t: jf), \
                 mock.patch.object(extras, "journal_enc_file", lambda t: tmp / "enc.json"):
                out_html = tmp / "out.html"
                p, count = journal.export_journal("u@test", fmt="html", output=out_html)
                self.assertEqual(count, 1)
                self.assertTrue(p.exists())
                text = p.read_text(encoding="utf-8")
                self.assertIn("AirDP journal", text)
                self.assertNotIn("secret123", text)
                content, count2 = journal.export_journal("u@test", fmt="md")
                self.assertEqual(count2, 1)
                self.assertIn("# Journal AirDP", content)
                self.assertNotIn("secret123", content)
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


class EdgeCleanupTests(unittest.TestCase):
    def test_edge_cleanup_command(self):
        from airdp_lib import rdp

        for name in ("msedge.exe", "MicrosoftEdge.exe", "msedgewebview2.exe", "iexplore.exe"):
            self.assertIn(name, rdp.EDGE_KILL_CMD)
        calls = []

        class Dummy:
            def exec(self, cmd, timeout=15.0):
                calls.append(cmd)
                return {"ok": True}

        rdp.clean_edge_via_agent(Dummy())
        self.assertTrue(calls)
        self.assertIn("Stop-Process", calls[0])
        self.assertIn("Run", calls[0])


class MetricsTests(unittest.TestCase):
    def test_metrics_temp_file(self):
        from airdp_lib import metrics

        tmp = Path(tempfile.mkdtemp(prefix="airdp-metrics-"))
        try:
            mf = tmp / "metrics.json"
            with mock.patch.object(metrics, "metrics_file", lambda: mf):
                metrics._CACHE = None
                metrics.inc("foo", 2)
                metrics.add_bytes("upload", 123)
                metrics.observe_ms("op", 5.0)
                snap = metrics.snapshot()
                self.assertEqual(snap["counters"]["foo"], 2)
                self.assertEqual(snap["bytes"]["upload"], 123)
                self.assertEqual(snap["counters"]["op.count"], 1)
                self.assertTrue(mf.exists())
                metrics._CACHE = None
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


class CliParserTests(unittest.TestCase):
    def test_new_commands_parse(self):
        from airdp_lib.cli import build_parser

        p = build_parser()
        cases = [
            ["doctor", "--deep", "--json"],
            ["exec", "--json", "whoami"],
            ["status", "--json"],
            ["push", "--parallel", "4", "--rate-limit", "500", "a.bin", "c.bin"],
            ["pull", "--parallel", "2", "c.bin", "a.bin"],
            ["tools", "--verify", "--json"],
            ["pivot", "doctor", "--json"],
            ["reconnect", "u@h"],
            ["script", "-f", "x.airdp", "--json"],
            ["run", "--text", "echo hi", "--json"],
            ["jobs", "--json"],
            ["loot", "--json"],
            ["creds", "--json"],
            ["playbook", "--json"],
            ["metrics", "--json"],
            ["journal", "--output", "/tmp/j.html"],
            ["bundle", "--output", "/tmp/b.zip", "--json"],
            ["secret", "list", "--json"],
            ["vault", "lock"],
            ["config", "--json"],
            ["sync", "--direction", "up", "--dry-run", "--json", "/tmp/a", "C:\\Temp"],
            ["diff", "--json", "/tmp/a", "C:\\Temp"],
            ["version", "--json"],
            ["release", "--json"],
        ]
        for argv in cases:
            ns = p.parse_args(argv)
            self.assertTrue(ns.cmd)


class ReleaseTests(unittest.TestCase):
    def test_version_and_release_files(self):
        from airdp_lib import release

        self.assertTrue(release.get_version())
        tmp = Path(tempfile.mkdtemp(prefix="airdp-rel-"))
        try:
            res = release.build_release(output_dir=str(tmp), version=None)
            self.assertTrue(Path(res["archive"]).exists())
            self.assertTrue(Path(res["sums"]).exists())
            self.assertEqual(len(res["sha256"]), 64)
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class PivotDiagnosticsTests(unittest.TestCase):
    def test_pivot_doctor_mocked(self):
        import airdp_lib.agent as agent_mod
        from airdp_lib import diagnostics, pivot

        tmp = Path(tempfile.mkdtemp(prefix="airdp-pivot-"))
        try:
            proxy = tmp / "proxy"
            proxy.write_bytes(b"x" * 2048)
            proxy.chmod(0o755)
            agent = tmp / "agent.exe"
            agent.write_bytes(b"y" * 2048)

            class DummyClient:
                def __init__(self, target):
                    self.target = target

                def alive(self, max_age=10.0):
                    return True

            with mock.patch.object(pivot, "find_proxy_bin", lambda explicit=None: str(proxy)), \
                 mock.patch.object(pivot, "ensure_agent_exe", lambda explicit=None: agent), \
                 mock.patch.object(pivot, "detect_kali_ip", lambda t: "127.0.0.1"), \
                 mock.patch.object(pivot, "probe_reverse", lambda t, ip: True), \
                 mock.patch.object(pivot, "pivot_status", lambda t: {}), \
                 mock.patch.object(pivot, "_sudo_passwordless", lambda: False), \
                 mock.patch.object(agent_mod, "AgentClient", DummyClient):
                rep = diagnostics.pivot_doctor("u@test")
            self.assertTrue(rep["ok"], rep)
            self.assertEqual(rep["suggested_mode"], "reverse")
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)

    def test_route_backup_and_restore(self):
        from airdp_lib import pivot

        class Args:
            target = "u@test"
            interface = "airdp"
            laddr = "0.0.0.0:11601"
            kali_ip = "127.0.0.1"
            proxy_port = 11601
            port = 11601
            agent_timeout = 45
            proxy_bin = None
            agent_exe = None
            sudo_mode = "root"
            mode = "rdp"
            bind_port = 11443

        with mock.patch.object(pivot, "find_proxy_bin", lambda explicit=None: "/bin/true"):
            d = pivot.PivotDaemon(Args())
            fake = subprocess.CompletedProcess(
                ["ip"], 0,
                "default via 10.0.0.1 dev eth0\n10.0.0.0/24 dev eth0 proto kernel\n10.99.0.0/24 dev airdp\n",
                "",
            )
            written = {}
            with mock.patch.object(pivot.subprocess, "run", return_value=fake), \
                 mock.patch.object(pivot, "write_json_atomic", lambda path, obj, mode=None: written.update({"path": str(path), "obj": obj})):
                routes = d._capture_routes()
            self.assertIn("default", routes)
            self.assertIn("10.0.0.0/24", routes)
            self.assertNotIn("10.99.0.0/24", routes)
            self.assertEqual(written["obj"]["interface"], "airdp")


class RdpDialogTests(unittest.TestCase):
    def test_kill_edge_via_run_uses_run_dialog(self):
        from airdp_lib import rdp

        calls = []

        def fake_xdo(display, args, timeout=8):
            calls.append(list(args))
            return 0, "", ""

        with mock.patch.object(rdp, "find_window", lambda *a, **k: "123"), \
             mock.patch.object(rdp, "_xdotool", fake_xdo):
            rdp._kill_edge_via_run(":99", 123, headless=True)
        flat = [" ".join(c) for c in calls]
        self.assertTrue(any("super+r" in x for x in flat), flat)
        self.assertTrue(any(rdp.EDGE_KILL_CMD in x or "taskkill" in x for x in flat), flat)

    def test_dismiss_popups_only_targets_rdp_pid_windows(self):
        from airdp_lib import rdp

        calls = []

        def fake_xdo(display, args, timeout=8):
            calls.append(list(args))
            if "search" in args and "--pid" in args:
                return 0, "200\n201\n", ""
            if "search" in args and "--name" in args:
                return 0, "200\n", ""
            return 0, "", ""

        with mock.patch.object(rdp, "_xdotool", fake_xdo):
            rdp._dismiss_popups(":99", 123)
        joined = [" ".join(c) for c in calls]
        self.assertTrue(any("--pid" in x for x in joined))
        self.assertFalse(any(x.endswith("--name .*") and "--pid" not in x for x in joined if x.startswith("search")), joined)


class TransferHelpersTests(unittest.TestCase):
    def test_chunk_ranges(self):
        from airdp_lib.transfer import _chunk_ranges

        ranges = _chunk_ranges(10, 4)
        self.assertEqual(ranges[0][0], 0)
        self.assertEqual(ranges[-1][1], 10)
        for i in range(1, len(ranges)):
            self.assertEqual(ranges[i][0], ranges[i - 1][1])

    def test_verify_sha_unavailable_reports(self):
        from airdp_lib import transfer

        tmp = Path(tempfile.mkdtemp(prefix="airdp-sha-"))
        try:
            f = tmp / "a.txt"
            f.write_text("hello")
            class Dummy:
                def exec(self, *a, **k):
                    return {"ok": False, "err": "nope"}
            ok, ls, rs, msg = transfer.verify_sha256_pair(Dummy(), f, "C:\\x")
            self.assertFalse(ok)
            self.assertTrue(ls)
            self.assertEqual(rs, "")
            self.assertIn("indisponible", msg)
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


class AutomationLoopControlTests(unittest.TestCase):
    def test_break_and_continue(self):
        from airdp_lib import automation

        res = automation.run_script(text="""
for V in a b c
  if V == b
    break
  endif
  echo $V
endfor
for V in a b c
  if V == b
    continue
  endif
  echo x$V
endfor
""")
        self.assertTrue(res["ok"], res)
        msgs = [e.get("message") for e in res["events"] if e["event"] == "echo"]
        self.assertEqual(msgs, ["a", "xa", "xc"])


class StreamRedactionTests(unittest.TestCase):
    def test_stream_redactor_cross_chunk(self):
        from airdp_lib import redact

        redact.register_secret("SUPERSECRET")
        sr = redact.StreamRedactor(hold=4)
        out = sr.feed("abcSUPER") + sr.feed("SECRETdef") + sr.finish()
        self.assertNotIn("SUPERSECRET", out)
        self.assertIn("***", out)


class TargetHelperTests(unittest.TestCase):
    def test_looks_target_paths(self):
        from airdp_lib.cli import _looks_target

        self.assertTrue(_looks_target("user@host"))
        self.assertTrue(_looks_target("DOMAIN\\user@host"))
        self.assertFalse(_looks_target("C:\\tmp\\a@b"))
        self.assertFalse(_looks_target("/tmp/a@b"))
        self.assertFalse(_looks_target("plain"))


class AutomationExpressionTests(unittest.TestCase):
    def test_arithmetic_parentheses(self):
        from airdp_lib import automation

        res = automation.run_script(text="""
set A 2
if 1 + 1 == A
  echo plus
endif
if (2 * 3) == 6
  echo mult
endif
""")
        self.assertTrue(res["ok"], res)
        msgs = [e.get("message") for e in res["events"] if e["event"] == "echo"]
        self.assertEqual(msgs, ["plus", "mult"])


class PlaybookCommandTests(unittest.TestCase):
    def test_powerup_command_and_runner(self):
        from airdp_lib import interactive
        from airdp_lib import playbook

        self.assertIn("powerup", interactive.COMMANDS)
        self.assertTrue(callable(playbook.run_powerup))
        calls = []

        class FakeClient:
            def exec(self, cmd, timeout=60.0, stream_cb=None):
                calls.append(cmd)
                if cmd.startswith("Get-Command"):
                    return {"ok": True, "rc": 0, "out": "Invoke-AllChecks\n", "err": ""}
                return {"ok": True, "rc": 0, "out": "Privesc output\n", "err": ""}

        tmp = Path(tempfile.mkdtemp(prefix="airdp-pb-"))
        try:
            share = tmp / "share"
            (share / "xfer").mkdir(parents=True)
            with mock.patch.object(playbook, "_stage_modules_share", lambda _share: None):
                ok, rc = playbook._run_powerup(FakeClient(), share, lambda _s: None, "20261218_test", ["-Verbose"])
            self.assertTrue(ok)
            self.assertEqual(rc, 0)
            self.assertTrue(any("Invoke-AllChecks -Verbose" in c for c in calls))
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)

    def test_bloodhound_uses_exempt_dir_and_fallback(self):
        from airdp_lib import playbook

        src = Path(playbook.__file__).read_text(encoding="utf-8")
        self.assertIn("airdp_sharphound", src)
        self.assertIn("BloodHound-master", src)
        self.assertIn("SharpHound.exe absent", src)

    def test_sharphound_mem_artifact(self):
        from airdp_lib import playbook, security

        p = playbook.ensure_sharphound_mem_zip()
        self.assertIsNotNone(p)
        self.assertTrue(p.is_file())
        self.assertGreater(p.stat().st_size, 100000)
        import zipfile

        with zipfile.ZipFile(p) as z:
            self.assertIn("SharpHound.exe", z.namelist())
        self.assertIn("tools/sharphound-mem.zip", security.TOOL_FILES)
        src = Path(playbook.__file__).read_text(encoding="utf-8")
        self.assertIn("sharphound-mem.zip", src)
        self.assertIn("InvokeSharpHound", src)

    def test_winpeas_mem_artifact(self):
        from airdp_lib import playbook, security

        p = playbook.ensure_winpeas_mem_zip()
        self.assertIsNotNone(p)
        self.assertTrue(p.is_file())
        self.assertGreater(p.stat().st_size, 1000000)
        import zipfile

        with zipfile.ZipFile(p) as z:
            self.assertIn("qxzvbnm.exe", z.namelist())
        self.assertIn("tools/winpeas-mem.zip", security.TOOL_FILES)
        src = Path(playbook.__file__).read_text(encoding="utf-8")
        self.assertIn("winpeas-mem.zip", src)
        self.assertIn("qxzvbnm.Program", src)
