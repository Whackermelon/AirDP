import io
import json
import os
import shutil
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
            ["memexec", "seatbelt", "-group=all"],
            ["memexec", "--target", "u@h", "rubeus", "kerberoast"],
            ["catalog", "--json"],
            ["report", "--format", "html", "--output", "/tmp/r.html"],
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
        self.assertFalse(any("alt+F4" in x for x in joined), joined)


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

        self.assertIn("privesc", interactive.COMMANDS)
        self.assertIn("powerup", interactive.PRIVESC_MODULES)
        self.assertTrue(callable(playbook.run_powerup))
        captured = {}

        tmp = Path(tempfile.mkdtemp(prefix="airdp-pb-"))
        try:
            share = tmp / "share"
            (share / "xfer").mkdir(parents=True)
            def fake_start(client, wrapper):
                captured["ps"] = (share / "xfer" / wrapper).read_text()
                return 123
            def fake_stream(share_, log, done, out, max_wait=1800):
                (share_ / "xfer" / log).write_text("Privesc output\n")
                (share_ / "xfer" / done).write_text("0")
                return 0
            with mock.patch.object(playbook, "_stage_modules_share", lambda _share: None), \
                 mock.patch.object(playbook, "_start_wrapper", fake_start), \
                 mock.patch.object(playbook, "_write_wrapper", lambda sh, w, body: (sh / "xfer" / w).write_text(body, encoding="utf-8")), \
                 mock.patch.object(playbook, "_stream_files", fake_stream), \
                 mock.patch.object(playbook, "_save_peas_loot", lambda *a, **k: None):
                ok, rc = playbook._run_powerup(object(), share, lambda _s: None, "20261218_test", ["-Verbose"])
            self.assertTrue(ok)
            self.assertEqual(rc, 0)
            self.assertIn("Invoke-AllChecks -Verbose", captured.get("ps", ""))
            self.assertIn("PowerUp.ps1.gz", captured.get("ps", ""))

            def fake_blocked(share_, log, done, out, max_wait=1800):
                (share_ / "xfer" / log).write_text(
                    "ERROR: This script contains malicious content and has been blocked by your antivirus software.\n"
                )
                (share_ / "xfer" / done).write_text("0")
                return 0
            with mock.patch.object(playbook, "_stage_modules_share", lambda _share: None), \
                 mock.patch.object(playbook, "_start_wrapper", fake_start), \
                 mock.patch.object(playbook, "_write_wrapper", lambda sh, w, body: (sh / "xfer" / w).write_text(body, encoding="utf-8")), \
                 mock.patch.object(playbook, "_stream_files", fake_blocked), \
                 mock.patch.object(playbook, "_save_peas_loot", lambda *a, **k: None):
                ok2, rc2 = playbook._run_powerup(object(), share, lambda _s: None, "20261218_test")
            self.assertFalse(ok2)
            self.assertNotEqual(rc2, 0)
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)

    def test_bloodhound_uses_exempt_dir_and_fallback(self):
        from airdp_lib import playbook

        src = Path(playbook.__file__).read_text(encoding="utf-8")
        self.assertIn("airdp_sharphound", src)
        self.assertIn("BloodHound-master", src)
        self.assertIn("SharpHound.exe absent", src)

    def test_peas_memory_without_original_binary(self):
        from airdp_lib import playbook

        class FakeClient:
            def alive(self, max_age=10.0):
                return True

        tmp = Path(tempfile.mkdtemp(prefix="airdp-peas-"))
        try:
            with mock.patch.object(playbook, "AgentClient", lambda target: FakeClient()), \
                 mock.patch.object(playbook, "ensure_dirs", lambda target: (tmp, tmp / "share")), \
                 mock.patch.object(playbook, "_av_exempt_dir", lambda client: None), \
                 mock.patch.object(playbook, "ensure_winpeas", side_effect=AssertionError("original winpeas ne doit pas être requis")), \
                 mock.patch.object(playbook, "ensure_winpeas_mem_zip", lambda: Path("/tmp/fake-winpeas-mem.zip")), \
                 mock.patch.object(playbook, "_run_winpeas_mem", lambda *a, **k: 0):
                rc = playbook.run_peas("u@h", None, out=lambda _s: None)
            self.assertEqual(rc, 0)
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)

    def test_seatbelt_mem_artifact(self):
        from airdp_lib import catalog, security

        p = Path(__file__).resolve().parent.parent / "tools" / "seatbelt-mem.zip"
        self.assertTrue(p.is_file())
        self.assertGreater(p.stat().st_size, 10000)
        import zipfile

        with zipfile.ZipFile(p) as z:
            self.assertIn("kxzvbnm.exe", z.namelist())
        self.assertIn("tools/seatbelt-mem.zip", security.TOOL_FILES)
        rows = {r["name"]: r for r in catalog.list_tools()}
        self.assertTrue(rows["seatbelt"]["available"])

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


class MemexecTests(unittest.TestCase):
    def test_encrypt_bundle_roundtrip_and_wrapper(self):
        import zipfile
        import io

        from airdp_lib import memexec

        tmp = Path(tempfile.mkdtemp(prefix="airdp-mx-"))
        try:
            src = tmp / "hello.ps1"
            src.write_text('param([string]$N="x")\nWrite-Output $N\n', encoding="utf-8")
            ct, manifest, key, iv = memexec.encrypt_source(src, kind="powershell")
            self.assertEqual(manifest["kind"], "powershell")
            raw = memexec._aes_decrypt(key, iv, ct)
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                self.assertIn("manifest.json", z.namelist())
                self.assertIn("hello.ps1", z.namelist())
            ps = memexec._mem_wrapper(manifest, ["abc"], "l.log", "d.done", "C:\\Temp\\x.dat", key, iv)
            self.assertIn("AesCryptoServiceProvider", ps)
            self.assertIn("hello.ps1", ps)
            self.assertIn("$argv = [string[]]@('abc')", ps)
            self.assertIn("Remove-Item -LiteralPath $payloadPath", ps)
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)

    def test_memexec_local_pwsh_roundtrip(self):
        import shutil
        import subprocess

        from airdp_lib import memexec

        pwsh = shutil.which("pwsh")
        if not pwsh:
            self.skipTest("pwsh absent")
        tmp = Path(tempfile.mkdtemp(prefix="airdp-mxrun-"))
        try:
            src = tmp / "hello.ps1"
            src.write_text('param([string]$N="x")\nWrite-Output ("hi " + $N)\n', encoding="utf-8")
            ct, manifest, key, iv = memexec.encrypt_source(src, kind="powershell")
            payload = tmp / "p.dat"
            payload.write_bytes(ct)
            log = tmp / "out.log"
            done = tmp / "done.txt"
            ps = memexec._mem_wrapper(manifest, ["AirDP"], log.name, done.name, str(payload), key, iv)
            ps = ps.replace("$log = '\\\\tsclient\\airdp\\xfer\\out.log'", f"$log = '{log}'")
            ps = ps.replace("$done = '\\\\tsclient\\airdp\\xfer\\done.txt'", f"$done = '{done}'")
            wf = tmp / "w.ps1"
            wf.write_text(ps, encoding="utf-8")
            r = subprocess.run([pwsh, "-NoProfile", "-File", str(wf)], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("hi AirDP", log.read_text(errors="replace"))
            self.assertEqual(done.read_text().strip(), "0")
            self.assertFalse(payload.exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_catalog_and_args(self):
        from airdp_lib import catalog

        names = {r["name"] for r in catalog.list_tools()}
        for n in ("sharphound", "winpeas", "powerup", "powerview", "seatbelt", "rubeus", "sharpdpapi", "sharpadws", "adaclscan", "safetykatz"):
            self.assertIn(n, names)
        e, src = catalog.resolve("powerup")
        self.assertEqual(e["runner"], "powerup")
        self.assertEqual(catalog.validate_args(["a", "-p", "b"]), ["a", "-p", "b"])
        with self.assertRaises(RuntimeError):
            catalog.validate_args(["bad\x00arg"])
        with self.assertRaises(RuntimeError):
            catalog.resolve("outil-inexistant-xyz")


class ReportTests(unittest.TestCase):
    def test_render_and_generate(self):
        from airdp_lib import report

        data = {
            "generated": 1700000000.0,
            "target": "u@h",
            "session": {"rdp_up": True, "display": ":80", "cwd": "C:\\Users\\u", "broker": {"api_port": 1}},
            "pivot": {"status": "up"},
            "loot": [
                {"name": "bloodhound_x.zip", "category": "bloodhound", "size": 123, "mtime": 1700000000.0, "entries": 2},
                {"name": "kerberoast_x.txt", "category": "kerberoast", "size": 10, "mtime": 1700000000.0, "hashes": 1},
            ],
            "credentials": [{"kind": "cred", "user": "u", "domain": "D", "host": "h", "protocol": "smb", "pwned": True, "secret": "***"}],
            "playbooks": [{"command": "bloodhound", "done": False, "reason": "test"}],
            "journal": {"total": 1, "commands": [{"ts": 1700000000.0, "event": "input", "text": "whoami"}]},
            "credentials_note": "",
            "playbooks_note": "",
        }
        md = report.render_markdown(data)
        self.assertIn("# Rapport de mission AirDP - u@h", md)
        self.assertIn("bloodhound_x.zip", md)
        html_out = report.render_html(data)
        self.assertIn("<html", html_out)
        j = report.render_json(data)
        self.assertIn('"target": "u@h"', j)
        tmp = Path(tempfile.mkdtemp(prefix="airdp-rep-"))
        try:
            old_base = report.BASE
            report.BASE = tmp
            with mock.patch.object(report, "collect_report_data", lambda target: data):
                p, _ = report.generate_report("u@h", fmt="html")
                self.assertTrue(p.is_file())
                self.assertTrue(str(p).startswith(str(tmp)))
                self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")
            report.BASE = old_base
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


class ResilienceTests(unittest.TestCase):
    def test_cleanup_xfer_and_log(self):
        from airdp_lib import resilience

        tmp = Path(tempfile.mkdtemp(prefix="airdp-res-"))
        try:
            share = tmp / "share"
            xfer = share / "xfer"
            xfer.mkdir(parents=True)
            old = xfer / "old.ps1"
            new = xfer / "new.ps1"
            old.write_text("old")
            new.write_text("new")
            os.utime(old, (time.time() - 7200, time.time() - 7200))
            with mock.patch.object(resilience, "ensure_dirs", lambda t: (tmp, share)):
                removed = resilience.cleanup_xfer("u@h", age_seconds=60)
            self.assertIn("old.ps1", removed)
            self.assertTrue(new.exists())
            with mock.patch.object(resilience, "session_dir", lambda t: tmp / "sess"):
                rec = resilience.log_recovery("u@h", "test_event", ok=True)
                self.assertEqual(rec["event"], "test_event")
                self.assertTrue((tmp / "sess" / "logs" / "recovery.log").exists())
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)

    def test_recover_session_resume_only_after_reconnect(self):
        from airdp_lib import resilience

        with mock.patch("airdp_lib.rdp.is_up", return_value=True), \
             mock.patch("airdp_lib.agent.AgentClient") as ac, \
             mock.patch.object(resilience, "post_connect", return_value={"ok": True}), \
             mock.patch.object(resilience, "resume_interrupted_jobs", return_value=[{"x": 1}]) as rj:
            ac.return_value.alive.return_value = True
            info = resilience.recover_session("u@h")
            self.assertNotIn("jobs_resumed", info)
            self.assertFalse(rj.called)
        with mock.patch("airdp_lib.rdp.is_up", return_value=False), \
             mock.patch.object(resilience, "find_rdp_password", return_value="pw"), \
             mock.patch("airdp_lib.rdp.reconnect_target", return_value=({"display": ":80", "pid": 1}, True)), \
             mock.patch("airdp_lib.agent.AgentClient") as ac, \
             mock.patch.object(resilience, "post_connect", return_value={"ok": True}), \
             mock.patch.object(resilience, "resume_interrupted_jobs", return_value=[{"x": 1}]) as rj:
            ac.return_value.alive.return_value = True
            info = resilience.recover_session("u@h")
            self.assertTrue(rj.called)
            self.assertEqual(info.get("jobs_resumed"), 1)


class CredstoreTests(unittest.TestCase):
    def test_encrypted_roundtrip_and_permissions(self):
        from airdp_lib import credstore

        tmp = Path(tempfile.mkdtemp(prefix="airdp-cs-"))
        try:
            old = (credstore.BASE, credstore.FILE, credstore.KEY_FILE)
            credstore.BASE = tmp
            credstore.FILE = tmp / "rdp_creds.json"
            credstore.KEY_FILE = tmp / "rdp_creds.key"
            creds = {"rdp_login": "D\\u", "rdp_password": "Secret123!", "win_login": "D\\u", "win_password": "Secret123!"}
            self.assertTrue(credstore.save_creds("D\\u@10.0.0.1", creds))
            self.assertEqual(credstore.load_creds("D\\u@10.0.0.1"), creds)
            raw = credstore.FILE.read_text()
            self.assertNotIn("Secret123!", raw)
            self.assertEqual(oct(credstore.KEY_FILE.stat().st_mode & 0o777), "0o600")
            self.assertEqual(oct(credstore.FILE.stat().st_mode & 0o777), "0o600")
            self.assertTrue(credstore.delete_creds("D\\u@10.0.0.1"))
            self.assertIsNone(credstore.load_creds("D\\u@10.0.0.1"))
            credstore.BASE, credstore.FILE, credstore.KEY_FILE = old
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


class ArgCompletionTests(unittest.TestCase):
    def test_enum_and_privesc_argument_completion(self):
        from prompt_toolkit.document import Document

        from airdp_lib.interactive import AirDPCompleter

        c = AirDPCompleter()
        if c._Completion is None:
            self.skipTest("prompt_toolkit absent")

        def comps(text):
            return [x.text for x in c.get_completions(Document(text, len(text)), None)]

        self.assertIn("users", comps("enum "))
        self.assertIn("users", comps("enum u"))
        self.assertIn("groups", comps("enum users g"))
        self.assertIn("gpos", comps("enum users g"))
        self.assertNotIn("users", comps("enum users "))
        self.assertIn("peas", comps("privesc "))
        self.assertIn("powerup", comps("privesc p"))
        self.assertIn("systeminfo", comps("privesc winpeas "))
        self.assertIn("-group=all", comps("privesc seatbelt -"))
        self.assertIn("enum users", comps("enum"))
        self.assertIn("privesc powerup", comps("privesc"))
        # fallback readline completer
        import readline

        from airdp_lib import interactive

        old_get = readline.get_line_buffer
        try:
            readline.get_line_buffer = lambda: "enum "
            rc = interactive._ReadlineCompleter(None)
            self.assertIn("users", rc.complete("", 0))
            readline.get_line_buffer = lambda: "privesc p"
            rc = interactive._ReadlineCompleter(None)
            self.assertIn("powerup", [rc.complete("p", 0), rc.complete("p", 1)])
        finally:
            readline.get_line_buffer = old_get


class TasksTests(unittest.TestCase):
    def test_submit_attach_and_failure(self):
        from airdp_lib import tasks

        tmp = Path(tempfile.mkdtemp(prefix="airdp-tasks-"))
        try:
            with mock.patch.object(tasks, "session_dir", lambda t: tmp):
                def work(out=None):
                    out("hello task\n")
                    time.sleep(0.05)
                    return 0

                meta = tasks.submit("u@h", "test", work)
                self.assertTrue(meta["id"].startswith("t_"))
                deadline = time.time() + 5
                while time.time() < deadline:
                    m = tasks.get_task("u@h", meta["id"])
                    if m and m.get("status") != "running":
                        break
                    time.sleep(0.02)
                m = tasks.get_task("u@h", meta["id"])
                self.assertEqual(m.get("status"), "done")
                self.assertEqual(m.get("rc"), 0)
                buf = []
                rc = tasks.attach_task("u@h", meta["id"], out=buf.append)
                self.assertEqual(rc, 0)
                self.assertIn("hello task", "".join(buf))

                def fail(out=None):
                    out("starting\n")
                    raise RuntimeError("boom")

                meta2 = tasks.submit("u@h", "fail", fail)
                deadline = time.time() + 5
                while time.time() < deadline:
                    m = tasks.get_task("u@h", meta2["id"])
                    if m and m.get("status") != "running":
                        break
                    time.sleep(0.02)
                m = tasks.get_task("u@h", meta2["id"])
                self.assertEqual(m.get("status"), "failed")
                self.assertEqual(m.get("rc"), 1)
                self.assertIn("boom", m.get("error", ""))
                def returns_dict(out=None):
                    out("dict task\n")
                    return {"ok": True, "items": []}

                meta3 = tasks.submit("u@h", "dict", returns_dict)
                deadline = time.time() + 5
                while time.time() < deadline:
                    m = tasks.get_task("u@h", meta3["id"])
                    if m and m.get("status") != "running":
                        break
                    time.sleep(0.02)
                m = tasks.get_task("u@h", meta3["id"])
                self.assertEqual(m.get("status"), "done")
                self.assertEqual(m.get("rc"), 0)
                self.assertEqual(len(tasks.list_tasks("u@h")), 3)
                self.assertEqual(tasks.running_tasks("u@h"), [])
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)

    def test_bg_flags_and_components(self):
        from airdp_lib import catalog, interactive
        from airdp_lib.interactive import AirDPConsole

        c = AirDPConsole("u@h", "", "", "", "", "", "")
        fg, toks = c._pop_bg_flags(["powerup", "--fg", "x"])
        self.assertTrue(fg)
        self.assertEqual(toks, ["powerup", "x"])
        fg, toks = c._pop_bg_flags(["--bg", "peas"])
        self.assertFalse(fg)
        self.assertEqual(toks, ["peas"])
        self.assertIn("privesc", interactive.COMMANDS)
        self.assertIn("tasks", interactive.COMMANDS)
        self.assertIn("seatbelt", interactive.PRIVESC_MODULES)
        self.assertIn("winpeas", {r["name"] for r in catalog.list_tools()})

    def test_console_privesc_submits_background_task(self):
        from airdp_lib import tasks
        from airdp_lib.interactive import AirDPConsole

        tmp = Path(tempfile.mkdtemp(prefix="airdp-bgt-"))
        try:
            calls = []
            def fake_peas(target, args=None, out=None, creds=None):
                calls.append((target, args))
                out("fake privesc output\n")
                return 0

            with mock.patch.object(tasks, "session_dir", lambda t: tmp), \
                 mock.patch.object(tasks, "open_terminal", lambda *a, **k: False), \
                 mock.patch("airdp_lib.playbook.run_peas", fake_peas):
                c = AirDPConsole("u@h", "", "", "", "", "", "")
                c._run_privesc("peas", ["systeminfo"], fg=False)
                deadline = time.time() + 5
                while time.time() < deadline:
                    tks = tasks.list_tasks("u@h")
                    if tks and tks[0].get("status") != "running":
                        break
                    time.sleep(0.02)
                tks = tasks.list_tasks("u@h")
                self.assertTrue(tks)
                self.assertEqual(tks[0].get("status"), "done")
                buf = []
                tasks.attach_task("u@h", tks[0]["id"], out=buf.append)
                self.assertIn("fake privesc output", "".join(buf))
                self.assertEqual(calls[0][1], ["systeminfo"])
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


class ColorTests(unittest.TestCase):
    def test_colorize_line_when_enabled(self):
        from airdp_lib import color

        with mock.patch.dict(os.environ, {"AIRDP_COLOR": "1"}):
            self.assertTrue(color.is_enabled())
            line = color.colorize_line("USER: Domain Admins GenericAll enabled")
            self.assertIn("\x1b[1;31m", line)
            self.assertIn("Domain Admins", line)
            self.assertIn("GenericAll", line)
            self.assertIn("\x1b[32menabled\x1b[0m", line)
            self.assertIn("\x1b[1;31m[!]\x1b[0m", color.colorize_line("[!] risque"))
            self.assertIn("\x1b[1;32m[+]\x1b[0m", color.colorize_line("[+] ok"))
            self.assertIn("\x1b[1;36m[*]\x1b[0m", color.colorize_line("[*] info"))
            self.assertTrue(color.colorize_line("$krb5tgs$23$abc").startswith("\x1b[1;32m"))
            already = "\x1b[31mtest\x1b[0m"
            self.assertEqual(color.colorize_line(already), already)
            self.assertIn("\x1b[1;31m", color.colorize_line("genericall"))

    def test_colorize_structured_powerup_lines(self):
        from airdp_lib import color

        with mock.patch.dict(os.environ, {"AIRDP_COLOR": "1"}):
            h = color.colorize_line("### Modifiable Service Files")
            self.assertTrue(h.startswith("\x1b[1;34m"))
            k = color.colorize_line("  ServiceName : edgeupdate")
            self.assertIn("\x1b[1;36mServiceName\x1b[0m : edgeupdate", k)
            p = color.colorize_line("  ModifiableFilePermissions : WriteData/AddFile")
            self.assertIn("\x1b[1;33mModifiableFilePermissions\x1b[0m", p)
            self.assertIn("\x1b[1;33mWriteData/AddFile\x1b[0m", p)
            a = color.colorize_line("  AbuseFunction : Pw123 -Name 'svc'")
            self.assertIn("\x1b[1;31m", a)
            lv = color.colorize_line("2026-12-18T13:39:33-08:00|INFORMATION|LDAP")
            self.assertIn("\x1b[1;36mINFORMATION\x1b[0m", lv)

    def test_color_disabled(self):
        from airdp_lib import color

        with mock.patch.dict(os.environ, {"AIRDP_COLOR": "0"}):
            self.assertFalse(color.is_enabled())
            self.assertEqual(color.colorize_line("[!] Domain Admins"), "[!] Domain Admins")
            self.assertEqual(color.colorize_text("[+] ok\n"), "[+] ok\n")

    def test_line_colorizer_buffers_partial_lines(self):
        from airdp_lib import color

        buf = []
        with mock.patch.dict(os.environ, {"AIRDP_COLOR": "1"}):
            lc = color.LineColorizer(buf.append)
            lc.feed("user: GenericAll\npartial")
            self.assertEqual(len(buf), 1)
            self.assertIn("GenericAll", buf[0])
            self.assertTrue(buf[0].endswith("\n"))
            lc.feed(" GenericAll\n")
            lc.finish()
            self.assertEqual(len(buf), 2)
            self.assertIn("partial ", buf[1])
            self.assertIn("GenericAll", buf[1])
            self.assertIn("\x1b[", buf[1])

    def test_remote_colorizes_stream_output(self):
        from airdp_lib import interactive
        from airdp_lib.interactive import AirDPConsole

        class FakeClient:
            def __init__(self, target):
                pass

            def alive(self, max_age=10.0):
                return True

            def exec(self, cmd, timeout=300.0, stream_cb=None, parallel=False, engine="auto"):
                if stream_cb:
                    stream_cb("USER: Domain Admins GenericAll\n")
                return {"ok": True, "rc": 0, "out": "", "err": ""}

        c = AirDPConsole("u@h", "", "", "", "", "", "")
        c._journal = lambda *a, **k: None
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"AIRDP_COLOR": "1"}), \
             mock.patch.object(interactive.rdp, "is_up", lambda t: True), \
             mock.patch.object(interactive, "AgentClient", FakeClient), \
             mock.patch("airdp_lib.cli._print_exec_result", lambda *a, **k: None), \
             mock.patch("sys.stdout", out):
            c._remote("Get-DomainUser", colorize=True)
        txt = out.getvalue()
        self.assertIn("Domain Admins", txt)
        self.assertIn("GenericAll", txt)
        self.assertIn("\x1b[", txt)

        out2 = io.StringIO()
        with mock.patch.dict(os.environ, {"AIRDP_COLOR": "0"}), \
             mock.patch.object(interactive.rdp, "is_up", lambda t: True), \
             mock.patch.object(interactive, "AgentClient", FakeClient), \
             mock.patch("airdp_lib.cli._print_exec_result", lambda *a, **k: None), \
             mock.patch("sys.stdout", out2):
            c._remote("Get-DomainUser", colorize=False)
        txt2 = out2.getvalue()
        self.assertIn("Domain Admins", txt2)
        self.assertNotIn("\x1b[", txt2)


class ObfuscateTests(unittest.TestCase):
    def test_obfuscate_powershell_aliases_and_runtime(self):
        from airdp_lib import obfuscate

        src = (
            "#requires -version 2\n"
            "# commentaire sensible Invoke-ServiceAbuse\n"
            "function Get-Thing { 'hello world' }\n"
            "function Invoke-Thing { Get-Thing }\n"
        )
        out = obfuscate.obfuscate_powershell(src, add_aliases=True, use_ast=True)
        self.assertNotIn("#requires", out)
        self.assertNotIn("Get-Thing", out)
        self.assertNotIn("Invoke-ServiceAbuse", out)
        self.assertNotIn("hello world", out)
        pwsh = shutil.which("pwsh")
        if pwsh:
            tmp = Path(tempfile.mkdtemp(prefix="airdp-obf-"))
            try:
                f = tmp / "mod.ps1"
                f.write_text(out, encoding="utf-8")
                r = subprocess.run(
                    [pwsh, "-NoProfile", "-Command", f". '{f}'; Get-Thing; Invoke-Thing"],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("hello world", r.stdout)
            finally:
                import shutil as _sh
                _sh.rmtree(tmp, ignore_errors=True)

    def test_wrapper_obfuscation_hides_strings(self):
        from airdp_lib import obfuscate

        src = "$x = 'Invoke-AllChecks -Verbose'\nWrite-Output $x\n"
        out = obfuscate.obfuscate_wrapper(src)
        self.assertNotIn("Invoke-AllChecks", out)
        pwsh = shutil.which("pwsh")
        if pwsh:
            tmp = Path(tempfile.mkdtemp(prefix="airdp-obfw-"))
            try:
                f = tmp / "w.ps1"
                f.write_text(out, encoding="utf-8")
                r = subprocess.run([pwsh, "-NoProfile", "-File", str(f)], capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("Invoke-AllChecks -Verbose", r.stdout)
            finally:
                import shutil as _sh
                _sh.rmtree(tmp, ignore_errors=True)

    def test_memexec_obfuscates_ps1_entry(self):
        import io
        import zipfile

        from airdp_lib import memexec

        tmp = Path(tempfile.mkdtemp(prefix="airdp-obfm-"))
        try:
            src = tmp / "hello.ps1"
            src.write_text("Write-Output 'SENSITIVE_MARKER_123'\n", encoding="utf-8")
            ct, manifest, key, iv = memexec.encrypt_source(src, kind="powershell")
            raw = memexec._aes_decrypt(key, iv, ct)
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                payload = z.read("hello.ps1").decode("utf-8")
            self.assertNotIn("SENSITIVE_MARKER_123", payload)
        finally:
            import shutil as _sh
            _sh.rmtree(tmp, ignore_errors=True)

    def test_write_wrapper_and_staged_scripts_obfuscated(self):
        from airdp_lib import playbook, rdp

        tmp = Path(tempfile.mkdtemp(prefix="airdp-obfw2-"))
        try:
            share = tmp / "share"
            (share / "xfer").mkdir(parents=True)
            playbook._write_wrapper(share, "w.ps1", "$x = 'Invoke-AllChecks'\nWrite-Output $x\n")
            txt = (share / "xfer" / "w.ps1").read_text(encoding="utf-8")
            self.assertNotIn("Invoke-AllChecks", txt)
            src = tmp / "s.ps1"
            dst = tmp / "d.ps1"
            src.write_text("function Secret-Func { 'SENSITIVE_MARKER_XYZ' }\nSecret-Func\n", encoding="utf-8")
            rdp._copy_ps_obfuscated(src, dst)
            out = dst.read_text(encoding="utf-8")
            self.assertNotIn("SENSITIVE_MARKER_XYZ", out)
            self.assertNotIn("Secret-Func", out)
        finally:
            import shutil as _sh
            _sh.rmtree(tmp, ignore_errors=True)

    def test_bundled_modules_are_obfuscated(self):
        import gzip
        from pathlib import Path

        root = Path(__file__).resolve().parent.parent
        for name in ("PowerView.ps1.gz", "PowerUp.ps1.gz"):
            data = gzip.decompress((root / "tools" / "modules" / name).read_bytes()).decode("utf-8", "replace")
            self.assertNotIn("#requires", data.lower())
            self.assertNotIn("Invoke-AllChecks", data)
            self.assertNotIn("Get-DomainUser", data) if name.startswith("PowerView") else None


class LootTests(unittest.TestCase):
    def test_loot_dir_is_per_target_and_permissions(self):
        import stat
        from airdp_lib import ad, playbook, util

        tmp = Path(tempfile.mkdtemp(prefix="airdp-loot-"))
        try:
            target = r"us\studentuser42@192.168.100.42"
            share = tmp / "session" / "share"
            (share / "xfer").mkdir(parents=True)
            (share / "xfer" / "pw.log").write_text("ok\n", encoding="utf-8")
            with mock.patch.object(util, "BASE", tmp), \
                 mock.patch("airdp_lib.ad._loot_dir", lambda t=None: util.loot_dir(t)):
                d = util.loot_dir(target)
                self.assertEqual(d.name, target)
                self.assertEqual(d.parent, tmp / "loot")
                out_path = playbook._save_peas_loot(target, share, "pw.log", "20260101_000000", "_powerup", lambda _s: None)
                self.assertEqual(out_path.parent, d)
                self.assertTrue(out_path.is_file())
                self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
                enum_path = ad._save_loot({"users": []}, "enum_ad", "json", target=target)
                self.assertEqual(enum_path.parent, d)
                self.assertTrue(enum_path.is_file())
                self.assertEqual(stat.S_IMODE(enum_path.stat().st_mode), 0o600)
                other = util.loot_dir("other@host")
                (other / "other.log").write_text("x", encoding="utf-8")
                # report ne doit lister que le loot de la session demandée
                from airdp_lib import extras, report
                with mock.patch.object(extras, "BASE", tmp):
                    rows = report._loot_info(target)
                names = {r["name"] for r in rows}
                self.assertIn(out_path.name, names)
                self.assertIn(enum_path.name, names)
                self.assertNotIn("other.log", names)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
