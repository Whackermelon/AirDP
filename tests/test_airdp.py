import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


class TransferTests(unittest.TestCase):
    def test_http_get_range_and_resume(self):
        from airdp_lib.transfer import HttpTransferServer
        import urllib.request

        tmp = Path(tempfile.mkdtemp(prefix="airdp-t-"))
        try:
            srv = HttpTransferServer()
            srv.start()
            src = tmp / "src.bin"
            data = os.urandom(300000)
            src.write_bytes(data)
            path = srv.add_get(src)
            full = urllib.request.urlopen(f"http://127.0.0.1:{srv.port}{path}").read()
            self.assertEqual(full, data)
            req = urllib.request.Request(f"http://127.0.0.1:{srv.port}{path}", headers={"Range": "bytes=100000-"})
            r = urllib.request.urlopen(req)
            self.assertEqual(r.status, 206)
            self.assertEqual(r.read(), data[100000:])

            dest = tmp / "dst.bin"
            half = data[:150000]
            ppath, ev, res = srv.add_post(dest, 0)
            req = urllib.request.Request(
                f"http://127.0.0.1:{srv.port}{ppath}",
                data=half,
                method="POST",
                headers={"X-Total-Size": str(len(data))},
            )
            urllib.request.urlopen(req).read()
            self.assertTrue(ev.wait(3))
            self.assertFalse(res["ok"])
            part = Path(str(dest) + ".airdp.part")
            self.assertTrue(part.exists())
            self.assertEqual(part.stat().st_size, len(half))
            ppath2, ev2, res2 = srv.add_post(dest, len(half))
            rest = data[len(half):]
            req2 = urllib.request.Request(
                f"http://127.0.0.1:{srv.port}{ppath2}",
                data=rest,
                method="POST",
                headers={"X-Total-Size": str(len(data))},
            )
            urllib.request.urlopen(req2).read()
            self.assertTrue(ev2.wait(3))
            self.assertTrue(res2["ok"])
            self.assertEqual(dest.read_bytes(), data)
            srv.stop()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_rdp_relay_stream(self):
        if not shutil.which("go"):
            self.skipTest("go absent")
        from airdp_lib.rdprelay import RdpTcpRelay

        tmp = Path(tempfile.mkdtemp(prefix="airdp-relay-"))
        try:
            binp = tmp / "relay"
            r = subprocess.run(
                ["go", "build", "-o", str(binp), str(ROOT / "relay" / "airdp-relay.go")],
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            echo = socket.socket()
            echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            echo.bind(("127.0.0.1", 0))
            echo.listen(1)
            echo_port = echo.getsockname()[1]
            received = []

            def echo_thread():
                c, _ = echo.accept()
                while True:
                    d = c.recv(65536)
                    if not d:
                        break
                    c.sendall(d)
                    received.append(len(d))
                c.close()

            threading.Thread(target=echo_thread, daemon=True).start()
            rt = tmp / "rt"
            rt.mkdir()
            relay = RdpTcpRelay(rt, "127.0.0.1", echo_port)
            relay.start()
            p = subprocess.Popen(
                [str(binp), "-listen", "127.0.0.1:0", "-share", str(rt)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.3)
            # pick port: relay binary with :0 picks unknown; start with explicit free port
            p.terminate()
            p.wait(timeout=3)
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.close()
            p = subprocess.Popen(
                [str(binp), "-listen", f"127.0.0.1:{port}", "-share", str(rt)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                time.sleep(0.3)
                client = socket.create_connection(("127.0.0.1", port), timeout=5)
                client.settimeout(10)
                data = os.urandom(512 * 1024)
                threading.Thread(target=lambda: client.sendall(data), daemon=True).start()
                got = b""
                while len(got) < len(data):
                    d = client.recv(131072)
                    if not d:
                        break
                    got += d
                self.assertEqual(got, data)
                client.close()
            finally:
                (rt / "stop").write_text("stop")
                time.sleep(0.2)
                p.terminate()
                relay.stop()
                echo.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class VaultTests(unittest.TestCase):
    def test_vault_roundtrip(self):
        base = Path(tempfile.mkdtemp(prefix="airdp-vault-"))
        old = os.environ.get("AIRDP_HOME")
        os.environ["AIRDP_HOME"] = str(base)
        import importlib
        import airdp_lib.util as util
        import airdp_lib.vault as vault

        importlib.reload(util)
        importlib.reload(vault)
        try:
            secret = "S3cr3t!Pass"
            vault.vault_set("u@h", {"rdp_password": secret, "win_password": "x"}, password="masterpw")
            txt = (vault.VAULT).read_text()
            self.assertNotIn(secret, txt)
            got = vault.vault_get("u@h", password="masterpw")
            self.assertEqual(got["rdp_password"], secret)
            with self.assertRaises(Exception):
                vault.vault_get("u@h", password="wrong")
            vault.save_profile("u@h", "us\\u", "us\\u", "us", "u")
            self.assertIn("u@h", vault.load_profiles())
            blob = vault.encrypt_blob(b"secret audit line", password="masterpw")
            self.assertNotIn("secret audit line", json.dumps(blob))
            self.assertEqual(vault.decrypt_blob(blob, password="masterpw"), b"secret audit line")
            with self.assertRaises(Exception):
                vault.decrypt_blob(blob, password="wrong")
        finally:
            if old is None:
                os.environ.pop("AIRDP_HOME", None)
            else:
                os.environ["AIRDP_HOME"] = old
            shutil.rmtree(base, ignore_errors=True)


@unittest.skipUnless(shutil.which("pwsh") and shutil.which("go"), "pwsh/go absent")
class AgentChannelTests(unittest.TestCase):
    TARGET = "a@test"

    def _setup_env(self, prefix):
        base = Path(tempfile.mkdtemp(prefix=prefix))
        self.addCleanup(shutil.rmtree, base, True)
        old_home = os.environ.get("AIRDP_HOME")
        os.environ["AIRDP_HOME"] = str(base)
        self.addCleanup(lambda: os.environ.pop("AIRDP_HOME", None) if old_home is None else os.environ.__setitem__("AIRDP_HOME", old_home))
        import importlib
        import airdp_lib.util as util
        import airdp_lib.agent as agent
        import airdp_lib.broker as broker

        importlib.reload(util)
        importlib.reload(broker)
        importlib.reload(agent)
        sdir = base / "sessions" / "a_test"
        (sdir / "logs").mkdir(parents=True, exist_ok=True)
        (sdir / "session.json").write_text(json.dumps({"target": self.TARGET, "share": str(sdir / "share")}))
        info = broker.ensure_broker(self.TARGET)
        self.addCleanup(broker.stop_broker, self.TARGET)
        agentbin = base / "airdp-agentd"
        r = subprocess.run(
            ["go", "build", "-o", str(agentbin), "./relay/agentd"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        nativebin = base / "airdp-native"
        rn = subprocess.run(
            ["go", "build", "-o", str(nativebin), "./relay/nativeworker"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(rn.returncode, 0, rn.stderr)
        return base, sdir, info, agentbin, agent, broker

    def _start_agent(self, base, cfgpath, agentbin, log=None):
        cmd = [
            str(agentbin),
            "-config",
            str(cfgpath),
            "-lock",
            str(base / "agent.lock"),
        ]
        if log:
            cmd += ["-log", str(log)]
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self._stop_proc, p)
        return p

    @staticmethod
    def _stop_proc(p):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                p.kill()
                try:
                    p.wait(timeout=2)
                except Exception:
                    pass

    def _patch_cfg(self, sdir, info, **kw):
        cfgpath = sdir / "share" / "agent.json"
        cfg = json.loads(cfgpath.read_text())
        cfg["powershell"] = "pwsh"
        cfg["worker"] = str(ROOT / "windows" / "airdp-psworker.ps1")
        base_dir = Path(sdir).parent.parent
        native = base_dir / "airdp-native"
        if native.exists():
            cfg["native_worker"] = str(native)
        self.assertIn("tls_pin", cfg)
        self.assertEqual(len(str(cfg.get("tls_pin") or "")), 64)
        cfg["rdp_share"] = str(Path(sdir) / "share" / "rt_agent")
        cfg.update(kw)
        cfgpath.write_text(json.dumps(cfg))
        return cfgpath

    def _wait_alive(self, client, timeout=15.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if client.alive():
                return True
            time.sleep(0.1)
        return False

    def test_tcp_agent_stream_and_cancel(self):
        base, sdir, info, agentbin, agent, broker = self._setup_env("airdp-agent-")
        cfgpath = self._patch_cfg(sdir, info, connect=f"127.0.0.1:{info['agent_port']}")
        self._start_agent(base, cfgpath, agentbin)
        c = agent.AgentClient(self.TARGET)
        self.assertTrue(self._wait_alive(c), "agent did not connect")
        self.assertTrue(c.ping()["ok"])
        r = c.exec('$x=40; Write-Output "x=$x"')
        self.assertTrue(r["ok"], r)
        self.assertIn("x=40", r["out"])
        r = c.exec("$x+2")
        self.assertEqual(r["out"].strip(), "42")
        r = c.exec('printf "native-ok"', engine="native")
        self.assertTrue(r["ok"], r)
        self.assertIn("native-ok", r["out"])
        r = c.exec("whoami", engine="auto")
        self.assertTrue(r["ok"], r)
        self.assertTrue(r["out"].strip())
        r = c.exec("1+1", engine="auto")
        self.assertEqual(r["out"].strip(), "2")

        chunks = []
        r = c.exec(
            '1..3 | ForEach-Object { "line$_"; Start-Sleep -Milliseconds 120 }',
            stream_cb=chunks.append,
        )
        self.assertTrue(r["ok"], r)
        self.assertEqual("".join(chunks), r["out"])
        self.assertIn("line3", r["out"])

        live = threading.Event()
        live_res = {}

        def live_run():
            live_res["r"] = c.exec(
                'Write-Output "first-live"; Start-Sleep -Milliseconds 900; Write-Output "last-live"',
                timeout=10,
                stream_cb=lambda t: live.set() if "first-live" in t else None,
            )

        lt = threading.Thread(target=live_run)
        lt.start()
        self.assertTrue(live.wait(0.6), "stream output was buffered instead of live")
        lt.join(10)
        self.assertIn("last-live", live_res.get("r", {}).get("out", ""))

        par_res = {}
        t0 = time.time()

        def par_cmd(key, cmd):
            par_res[key] = c.exec(cmd, timeout=15, parallel=True)

        p1 = threading.Thread(target=par_cmd, args=("a", 'Start-Sleep -Milliseconds 1500; Write-Output "par-a"'))
        p2 = threading.Thread(target=par_cmd, args=("b", 'Start-Sleep -Milliseconds 1500; Write-Output "par-b"'))
        p1.start()
        p2.start()
        p1.join(12)
        p2.join(12)
        elapsed_par = time.time() - t0
        self.assertIn("par-a", par_res.get("a", {}).get("out", ""))
        self.assertIn("par-b", par_res.get("b", {}).get("out", ""))
        self.assertLess(elapsed_par, 2.8, f"parallel execs took {elapsed_par:.2f}s")

        res = {}

        def longrun():
            res["long"] = c.exec(
                '1..5 | ForEach-Object { "long$_"; Start-Sleep -Milliseconds 100 }',
                timeout=15,
                stream_cb=lambda t: None,
            )

        t = threading.Thread(target=longrun)
        t.start()
        time.sleep(0.3)
        t0 = time.time()
        pr = c.ping(timeout=5)
        self.assertTrue(pr["ok"])
        self.assertLess(time.time() - t0, 1.5)
        t.join(10)
        self.assertIn("long5", res.get("long", {}).get("out", ""))

        from airdp_lib import proto

        api = info["api_port"]
        s1 = socket.create_connection(("127.0.0.1", api), timeout=5)
        s1.settimeout(5)
        self.addCleanup(s1.close)
        s1.sendall(
            proto.encode_json_frame(
                {
                    "type": "exec",
                    "id": "cancelme",
                    "target": self.TARGET,
                    "cmd": '1..100 | ForEach-Object { "c$_"; Start-Sleep -Milliseconds 100 }',
                }
            )
        )
        time.sleep(0.4)
        s2 = socket.create_connection(("127.0.0.1", api), timeout=5)
        s2.settimeout(5)
        self.addCleanup(s2.close)
        s2.sendall(proto.encode_json_frame({"type": "cancel", "id": "cancelack", "target": self.TARGET, "target_id": "cancelme"}))
        r2 = proto.FrameReader(s2)
        typ2, payload2 = r2.read()
        self.assertEqual(typ2, proto.FRAME_JSON)
        ack = json.loads(payload2.decode())
        self.assertTrue(ack.get("cancelled"), ack)
        r1 = proto.FrameReader(s1)
        final = None
        while True:
            typ1, payload1 = r1.read()
            if typ1 == proto.FRAME_DATA:
                continue
            if typ1 != proto.FRAME_JSON:
                continue
            obj = json.loads(payload1.decode())
            if str(obj.get("id") or "") != "cancelme":
                continue
            final = obj
            break
        self.assertTrue(final.get("cancelled"), final)
        self.assertEqual(int(final.get("rc")), 130)

        # cancel through native worker
        s3 = socket.create_connection(("127.0.0.1", api), timeout=5)
        s3.settimeout(5)
        self.addCleanup(s3.close)
        s3.sendall(
            proto.encode_json_frame(
                {"type": "exec", "id": "natcancel", "target": self.TARGET, "engine": "native", "cmd": "sleep 5"}
            )
        )
        time.sleep(0.3)
        s4 = socket.create_connection(("127.0.0.1", api), timeout=5)
        s4.settimeout(5)
        self.addCleanup(s4.close)
        s4.sendall(proto.encode_json_frame({"type": "cancel", "id": "natcancelack", "target": self.TARGET, "target_id": "natcancel"}))
        r4 = proto.FrameReader(s4)
        typ4, payload4 = r4.read()
        self.assertEqual(typ4, proto.FRAME_JSON)
        ack2 = json.loads(payload4.decode())
        self.assertTrue(ack2.get("cancelled"), ack2)
        r3 = proto.FrameReader(s3)
        nfinal = None
        while True:
            typ3, payload3 = r3.read()
            if typ3 == proto.FRAME_DATA:
                continue
            if typ3 != proto.FRAME_JSON:
                continue
            obj3 = json.loads(payload3.decode())
            if str(obj3.get("id") or "") != "natcancel":
                continue
            nfinal = obj3
            break
        self.assertTrue(nfinal.get("cancelled"), nfinal)
        self.assertEqual(int(nfinal.get("rc")), 130)

        after = c.exec("6*7")
        self.assertTrue(after["ok"], after)
        self.assertEqual(after["out"].strip(), "42")

    def test_tunnels_transfer_and_socks(self):
        import struct
        from airdp_lib import tunnel
        from airdp_lib.transfer import agent_push_file, agent_pull_file

        base, sdir, info, agentbin, agent, broker = self._setup_env("airdp-tunnel-")
        cfgpath = self._patch_cfg(sdir, info, connect=f"127.0.0.1:{info['agent_port']}")
        self._start_agent(base, cfgpath, agentbin)
        c = agent.AgentClient(self.TARGET)
        self.assertTrue(self._wait_alive(c), "agent did not connect")

        echo = socket.socket()
        echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        echo.bind(("127.0.0.1", 0))
        echo.listen(16)
        eport = echo.getsockname()[1]
        self.addCleanup(echo.close)

        def echo_conn(cn):
            try:
                while True:
                    d = cn.recv(65536)
                    if not d:
                        break
                    cn.sendall(d)
            except Exception:
                pass
            finally:
                try:
                    cn.close()
                except Exception:
                    pass

        def echo_loop():
            while True:
                try:
                    cn, _ = echo.accept()
                except Exception:
                    break
                threading.Thread(target=echo_conn, args=(cn,), daemon=True).start()

        threading.Thread(target=echo_loop, daemon=True).start()

        tun = tunnel.open_tcp(c, "127.0.0.1", eport, timeout=10)
        tun.sendall(b"hello-tunnel")
        self.assertEqual(tun.recv(timeout=5), b"hello-tunnel")
        tun.close()

        tmp = Path(tempfile.mkdtemp(prefix="airdp-agent-xfer-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "Documents").mkdir()
        (tmp / "docs.txt").write_text("x")
        listing = tunnel.fs_list(c, str(tmp))
        self.assertTrue(listing.get("ok"), listing)
        names = {e["name"]: e["is_dir"] for e in listing.get("entries") or []}
        self.assertTrue(names.get("Documents"))
        self.assertIn("docs.txt", names)
        self.assertTrue(listing.get("sep"))
        data = os.urandom(350000)
        src = tmp / "src.bin"
        src.write_bytes(data)
        remote = tmp / "remote.bin"
        agent_push_file(c, self.TARGET, src, remote)
        self.assertEqual(remote.read_bytes(), data)
        # resume push
        part = Path(str(remote) + ".airdp.part")
        part.write_bytes(data[:100000])
        remote.unlink()
        agent_push_file(c, self.TARGET, src, remote)
        self.assertEqual(remote.read_bytes(), data)
        # resume pull
        dest = tmp / "dest.bin"
        lpart = Path(str(dest) + ".airdp.part")
        lpart.write_bytes(data[:60000])
        agent_pull_file(c, self.TARGET, remote, dest)
        self.assertEqual(dest.read_bytes(), data)

        # portfwd through agent
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        lport = s.getsockname()[1]
        s.close()
        pf = subprocess.Popen(
            [sys.executable, str(ROOT / "airdp.py"), "_portfwd", self.TARGET, str(lport), "127.0.0.1", str(eport)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(self._stop_proc, pf)
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                ec = socket.create_connection(("127.0.0.1", lport), timeout=1)
                break
            except Exception:
                time.sleep(0.1)
        else:
            self.fail("portfwd did not start")
        try:
            ec.settimeout(5)
            ec.sendall(b"via-portfwd")
            self.assertEqual(ec.recv(100), b"via-portfwd")
        finally:
            ec.close()

        # SOCKS5 through agent
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        sport = s.getsockname()[1]
        s.close()
        sp = subprocess.Popen(
            [sys.executable, str(ROOT / "airdp.py"), "_socksd", self.TARGET, str(sport)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(self._stop_proc, sp)
        deadline = time.time() + 5
        sc = None
        while time.time() < deadline:
            try:
                sc = socket.create_connection(("127.0.0.1", sport), timeout=1)
                break
            except Exception:
                time.sleep(0.1)
        self.assertIsNotNone(sc, "socks5 did not start")
        try:
            sc.settimeout(5)
            sc.sendall(b"\x05\x01\x00")
            self.assertEqual(sc.recv(2), b"\x05\x00")
            sc.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", eport))
            rep = sc.recv(10)
            self.assertTrue(rep.startswith(b"\x05\x00"), rep)
            sc.sendall(b"hello-socks")
            self.assertEqual(sc.recv(100), b"hello-socks")
        finally:
            sc.close()

    def test_worker_state_survives_reconnect(self):
        base, sdir, info, agentbin, agent, broker = self._setup_env("airdp-reconn-")
        cfgpath = self._patch_cfg(sdir, info, rdp_fallback=False, direct_tries=1)
        self._start_agent(base, cfgpath, agentbin)
        c = agent.AgentClient(self.TARGET)
        self.assertTrue(self._wait_alive(c), "agent did not connect")
        r = c.exec("$airdp_persist = 424242; Write-Output $airdp_persist")
        self.assertEqual(r["out"].strip(), "424242")
        broker.stop_broker(self.TARGET)
        time.sleep(0.6)
        info2 = broker.ensure_broker(self.TARGET)
        self._patch_cfg(sdir, info2, rdp_fallback=False, direct_tries=1)
        deadline = time.time() + 15
        while time.time() < deadline and not c.alive():
            time.sleep(0.1)
        r = c.exec("Write-Output $airdp_persist")
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["out"].strip(), "424242")

    def test_staging_agent_gz_integrity(self):
        import gzip
        import hashlib
        from airdp_lib import rdp

        tmp = Path(tempfile.mkdtemp(prefix="airdp-stage-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        share = tmp / "share"
        share.mkdir()
        rdp._stage_agent_files(share)
        gz = share / "tools" / "airdp-agentd.exe.gz"
        sha = share / "tools" / "airdp-agentd.exe.sha256"
        self.assertTrue(gz.exists())
        self.assertTrue(sha.exists())
        raw = gzip.open(gz, "rb").read()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), sha.read_text().strip())
        ngz = share / "tools" / "airdp-native.exe.gz"
        nsha = share / "tools" / "airdp-native.exe.sha256"
        self.assertTrue(ngz.exists())
        self.assertTrue(nsha.exists())
        raw_n = gzip.open(ngz, "rb").read()
        self.assertEqual(hashlib.sha256(raw_n).hexdigest(), nsha.read_text().strip())
        self.assertTrue((share / "airdp-psworker.ps1").exists())
        self.assertTrue((share / "airdp-launch.ps1").exists())

    def test_rdp_fallback_transport(self):
        base, sdir, info, agentbin, agent, broker = self._setup_env("airdp-rdpfb-")
        cfgpath = self._patch_cfg(
            sdir,
            info,
            connect="127.0.0.1:1",
            rdp_share=str(sdir / "share" / "rt_agent"),
            rdp_listen="127.0.0.1:0",
            direct_tries=1,
            rdp_fallback=True,
        )
        self._start_agent(base, cfgpath, agentbin)
        c = agent.AgentClient(self.TARGET)
        self.assertTrue(self._wait_alive(c, timeout=20), "agent did not connect via RDP relay")
        self.assertTrue(c.ping()["ok"])
        r = c.exec('"rdp-fallback-ok"')
        self.assertTrue(r["ok"], r)
        self.assertIn("rdp-fallback-ok", r["out"])


class NxcTests(unittest.TestCase):
    SAMPLE = """SMB                      192.168.100.42   445    DC01             [*] Windows Server 2019 Build 17763 (name:DC01) (domain:us.techcorp.local) (signing:True) (SMBv1:False)
SMB                      192.168.100.42   445    DC01             [+] us.techcorp.local\\Administrator:Passw0rd! (Pwn3d!)
SMB                      192.168.100.42   445    DC01             [-] us.techcorp.local\\bad:Wrong STATUS_LOGON_FAILURE
SMB                      192.168.100.42   445    DC01             [+] us.techcorp.local\\Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
SMB                      192.168.100.43   445    FILE01           [+] us.techcorp.local\\jdoe:Summer2026
WINRM                    192.168.100.43   5985   FILE01           [+] us.techcorp.local\\jdoe:Summer2026 (Pwn3d!)
LDAP                     192.168.100.44   389    DC02             [+] us.techcorp.local\\svc:0123456789abcdef0123456789abcdef
"""

    def test_parse_vault_and_playbooks(self):
        from airdp_lib.nxc import parse_nxc_output, format_summary, vault_entries, build_playbook_suggestions

        from airdp_lib.nxc import cred_nxc_args

        self.assertEqual(
            cred_nxc_args({"domain": "D", "user": "u", "password": "pw"}),
            ["-u", "u", "-p", "pw", "-d", "D"],
        )
        self.assertEqual(
            cred_nxc_args({"domain": "D", "user": "u", "hash": "a" * 32}),
            ["-u", "u", "-H", "a" * 32, "-d", "D"],
        )
        parsed = parse_nxc_output(self.SAMPLE)
        self.assertIn("192.168.100.42", parsed["pwned_hosts"])
        self.assertIn("192.168.100.43", parsed["pwned_hosts"])
        self.assertEqual(len(parsed["secrets"]), 1)
        self.assertEqual(parsed["secrets"][0]["nthash"], "31d6cfe0d16ae931b73c59d7e0c089c0")
        kinds = {c["kind"] for c in parsed["creds"]}
        self.assertIn("password", kinds)
        self.assertIn("ntlm", kinds)
        self.assertIn("hash", kinds)
        summary = format_summary(parsed)
        self.assertIn("NetExec", summary)
        self.assertNotIn("Passw0rd!", summary)
        self.assertNotIn("Summer2026", summary)

        entries = vault_entries(parsed, "a@192.168.100.42")
        self.assertGreaterEqual(len(entries), 4)

        base = Path(tempfile.mkdtemp(prefix="airdp-nxc-"))
        old = os.environ.get("AIRDP_HOME")
        os.environ["AIRDP_HOME"] = str(base)
        import importlib
        import airdp_lib.util as util
        import airdp_lib.vault as vault

        importlib.reload(util)
        importlib.reload(vault)
        try:
            added, updated, total = vault.merge_discovered(entries, password="masterpw")
            self.assertGreaterEqual(added, 4)
            raw = vault.VAULT.read_text()
            self.assertNotIn("Passw0rd!", raw)
            self.assertNotIn("Summer2026", raw)
            self.assertNotIn("31d6cfe0d16ae931b73c59d7e0c089c0", raw)
            disc = vault.vault_discovered(password="masterpw")
            self.assertEqual(len(disc), total)
            self.assertTrue(any(x.get("pwned") and x.get("user") == "Administrator" for x in disc))
            self.assertNotIn("__discovered__", vault.vault_list(password="masterpw"))
            # idempotence + update
            added2, updated2, total2 = vault.merge_discovered(entries, password="masterpw")
            self.assertEqual(added2, 0)
            self.assertEqual(total2, total)
            vault.set_active_cred("a@192.168.100.42", disc[0]["id"])
            active = vault.get_active_cred("a@192.168.100.42", password="masterpw")
            self.assertEqual(active["id"], disc[0]["id"])
            vault.clear_active_cred("a@192.168.100.42")
            self.assertIsNone(vault.get_active_cred("a@192.168.100.42", password="masterpw"))

            sugs = build_playbook_suggestions("a@192.168.100.42", parsed)
            cmds = [x["command"] for x in sugs]
            self.assertIn("secrets 192.168.100.42", cmds)
            self.assertIn("bloodhound", cmds)
            self.assertIn("winrm 192.168.100.42 -x whoami", cmds)
            added, updated, totalp = vault.add_playbooks("a@192.168.100.42", sugs, password="masterpw")
            self.assertGreater(added, 0)
            pbs = vault.list_playbooks("a@192.168.100.42", password="masterpw")
            self.assertEqual(len(pbs), totalp)
            first = pbs[0]
            self.assertTrue(vault.mark_playbook_done(first["id"], True, password="masterpw"))
            self.assertTrue(next(p for p in vault.list_playbooks("a@192.168.100.42", password="masterpw") if p["id"] == first["id"])["done"])
            # no plaintext secret in vault file
            raw = vault.VAULT.read_text()
            self.assertNotIn("Passw0rd!", raw)
            self.assertNotIn("Summer2026", raw)
        finally:
            if old is None:
                os.environ.pop("AIRDP_HOME", None)
            else:
                os.environ["AIRDP_HOME"] = old
            shutil.rmtree(base, ignore_errors=True)


@unittest.skipUnless(shutil.which("pwsh") and shutil.which("go"), "pwsh/go absent")
class GatewayTests(unittest.TestCase):
    def test_multi_target_gateway_and_token_rotation(self):
        base = Path(tempfile.mkdtemp(prefix="airdp-gw-"))
        self.addCleanup(shutil.rmtree, base, True)
        old_home = os.environ.get("AIRDP_HOME")
        old_rot = os.environ.get("AIRDP_TOKEN_ROTATE_SECS")
        os.environ["AIRDP_HOME"] = str(base)
        os.environ["AIRDP_TOKEN_ROTATE_SECS"] = "2"
        self.addCleanup(lambda: os.environ.pop("AIRDP_HOME", None) if old_home is None else os.environ.__setitem__("AIRDP_HOME", old_home))
        self.addCleanup(lambda: os.environ.pop("AIRDP_TOKEN_ROTATE_SECS", None) if old_rot is None else os.environ.__setitem__("AIRDP_TOKEN_ROTATE_SECS", old_rot))
        import importlib
        import airdp_lib.util as util
        import airdp_lib.agent as agent
        import airdp_lib.broker as broker

        importlib.reload(util)
        importlib.reload(broker)
        importlib.reload(agent)
        agentbin = base / "airdp-agentd"
        r = subprocess.run(
            ["go", "build", "-o", str(agentbin), "./relay/agentd"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        targets = ["a@test", "b@test2"]
        for t in targets:
            sdir = base / "sessions" / t.replace("@", "_")
            (sdir / "logs").mkdir(parents=True, exist_ok=True)
            (sdir / "session.json").write_text(json.dumps({"target": t, "share": str(sdir / "share")}))
        infos = {}
        procs = []
        for t in targets:
            infos[t] = broker.ensure_broker(t)
            self.addCleanup(broker.stop_broker, t)
        self.assertEqual(infos[targets[0]]["api_port"], infos[targets[1]]["api_port"])
        self.assertEqual(infos[targets[0]]["agent_port"], infos[targets[1]]["agent_port"])
        self.assertNotEqual(infos[targets[0]]["token"], infos[targets[1]]["token"])
        for t in targets:
            sdir = base / "sessions" / t.replace("@", "_")
            cfgpath = sdir / "share" / "agent.json"
            cfg = json.loads(cfgpath.read_text())
            cfg["powershell"] = "pwsh"
            cfg["worker"] = str(ROOT / "windows" / "airdp-psworker.ps1")
            cfgpath.write_text(json.dumps(cfg))
            p = subprocess.Popen(
                [str(agentbin), "-config", str(cfgpath), "-lock", str(base / (t.replace("@", "_") + ".lock"))],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(p)
            self.addCleanup(self._stop_proc, p)
        clients = {t: agent.AgentClient(t) for t in targets}
        for t in targets:
            deadline = time.time() + 15
            while time.time() < deadline and not clients[t].alive():
                time.sleep(0.1)
            self.assertTrue(clients[t].alive(), f"{t} agent not connected")
            self.assertTrue(clients[t].ping()["ok"])
        self.assertEqual(clients[targets[0]].exec("$z=1; $z")["out"].strip(), "1")
        self.assertEqual(clients[targets[1]].exec("$z=2; $z")["out"].strip(), "2")
        self.assertEqual(clients[targets[0]].exec("$z")["out"].strip(), "1")
        self.assertEqual(clients[targets[1]].exec("$z")["out"].strip(), "2")
        # token rotation
        old_token = infos[targets[0]]["token"]
        cfgpath = base / "sessions" / "a_test" / "share" / "agent.json"
        deadline = time.time() + 6
        while time.time() < deadline:
            cur = json.loads(cfgpath.read_text()).get("token")
            if cur and cur != old_token:
                break
            time.sleep(0.2)
        self.assertNotEqual(json.loads(cfgpath.read_text()).get("token"), old_token)
        self.assertTrue(clients[targets[0]].ping()["ok"])
        broker.stop_broker(targets[0])
        time.sleep(0.3)
        self.assertTrue(clients[targets[1]].alive())
        self.assertTrue(clients[targets[1]].ping()["ok"])
        broker.stop_broker(targets[1])
        deadline = time.time() + 3
        while time.time() < deadline and (base / "gateway.json").exists():
            time.sleep(0.1)
        self.assertFalse((base / "gateway.json").exists())

    @staticmethod
    def _stop_proc(p):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                p.kill()


class InteractiveCleanupTests(unittest.TestCase):
    def _console(self):
        import airdp_lib.interactive as interactive

        return interactive, interactive.AirDPConsole("u@test", "", "u", "u", "", "u", "")

    def test_quit_and_ctrl_c_close_rdp(self):
        from unittest import mock

        for action in ("quit", KeyboardInterrupt()):
            interactive, console = self._console()
            calls = []
            with mock.patch.object(interactive, "_cleanup_target_session", lambda t: calls.append(t)), \
                 mock.patch.object(console, "_journal", lambda *a, **k: None), \
                 mock.patch("builtins.input", return_value=action) if not isinstance(action, BaseException) else mock.patch("builtins.input", side_effect=action):
                console.run()
            self.assertEqual(calls, ["u@test"], f"cleanup not called for {action!r}")


class InteractiveResumeTests(unittest.TestCase):
    def test_saved_active_session_resumes_without_prompt(self):
        import importlib
        from unittest import mock

        base = Path(tempfile.mkdtemp(prefix="airdp-resume-"))
        self.addCleanup(shutil.rmtree, base, True)
        old_home = os.environ.get("AIRDP_HOME")
        os.environ["AIRDP_HOME"] = str(base)
        self.addCleanup(lambda: os.environ.pop("AIRDP_HOME", None) if old_home is None else os.environ.__setitem__("AIRDP_HOME", old_home))
        import airdp_lib.util as util
        import airdp_lib.interactive as interactive
        import airdp_lib.agent as agent
        import airdp_lib.rdp as rdp

        importlib.reload(util)
        importlib.reload(agent)
        importlib.reload(rdp)
        importlib.reload(interactive)
        target = "u@test"
        sdir = base / "sessions" / "u_test"
        (sdir / "share" / "ctl").mkdir(parents=True, exist_ok=True)
        (sdir / "logs").mkdir(parents=True, exist_ok=True)
        (sdir / "session.json").write_text(json.dumps({"target": target, "host": "test", "user": "u", "domain": "", "port": 3389, "pid": os.getpid(), "share": str(sdir / "share")}))
        (sdir / "share" / "ctl" / "hb.txt").write_text("now")
        ran = {"console": False, "prompts": []}
        def fake_run(self):
            ran["console"] = True
            ran["target"] = self.target
        def fake_ask(label, default=None):
            ran["prompts"].append(label)
            raise AssertionError("credential prompt should not be called on active resume: " + label)
        with mock.patch.object(interactive.AirDPConsole, "run", fake_run), \
             mock.patch.object(interactive, "_print_banner", lambda: None), \
             mock.patch.object(interactive, "_ask", fake_ask), \
             mock.patch.object(interactive.AgentClient, "alive", lambda self, max_age=5.0: True), \
             mock.patch.object(interactive.clipmod, "start_sync", lambda *a, **k: 0), \
             mock.patch("sys.stdin", io.StringIO("1\n")):
            # first _ask must return the saved session index; patch only subsequent prompts
            real_ask = interactive._ask
            calls = {"n": 0}
            def ask_once(label, default=None):
                calls["n"] += 1
                if calls["n"] == 1:
                    return "1"
                return fake_ask(label, default)
            with mock.patch.object(interactive, "_ask", ask_once):
                rc = interactive.run_interactive()
        self.assertEqual(rc, 0)
        self.assertTrue(ran["console"])
        self.assertEqual(ran["target"], target)


class WrapperTests(unittest.TestCase):
    def test_start_wrapper_no_duplicate_windowstyle(self):
        from airdp_lib import playbook

        captured = {}

        class Dummy:
            def exec(self, cmd, timeout=20.0, **kw):
                captured["cmd"] = cmd
                return {"ok": True, "rc": 0, "out": "123\n", "err": ""}

        pid = playbook._start_wrapper(Dummy(), "test.ps1")
        self.assertEqual(pid, 123)
        cmd = captured["cmd"]
        self.assertNotIn(") -WindowStyle Hidden -PassThru", cmd)
        self.assertIn(") -PassThru", cmd)
        self.assertEqual(cmd.count("Start-Process"), 1)


class CompletionTests(unittest.TestCase):
    def test_completion(self):
        from airdp_lib.interactive import AirDPCompleter
        from prompt_toolkit.document import Document

        c = AirDPCompleter()
        if c._Completion is None:
            self.skipTest("prompt_toolkit absent")
        texts = [x.text for x in c.get_completions(Document("piv", 3), None)]
        self.assertIn("pivot", texts)
        texts = [x.text for x in c.get_completions(Document("pivot up --mode r", 17), None)]
        self.assertIn("reverse", texts)
        texts = [x.text for x in c.get_completions(Document("creds u", 7), None)]
        self.assertIn("use", texts)
        texts = [x.text for x in c.get_completions(Document("playbook r", 10), None)]
        self.assertIn("run", texts)
        texts = [x.text for x in c.get_completions(Document("journal s", 9), None)]
        self.assertIn("search", texts)
        import asyncio

        async def async_complete():
            return [x.text async for x in c.get_completions_async(Document("piv", 3), None)]

        self.assertIn("pivot", asyncio.run(async_complete()))
        rc = AirDPCompleter("u@test")
        rc._remote_listing = lambda path: {
            "ok": True,
            "path": path,
            "sep": "\\",
            "entries": [
                {"name": "Documents", "is_dir": True},
                {"name": "Downloads", "is_dir": True},
                {"name": "docs.txt", "is_dir": False},
                {"name": "Other", "is_dir": True},
            ],
        }
        texts = [x.text for x in rc.get_completions(Document("cd Doc", 6), None)]
        self.assertEqual(texts, ["Documents\\"])
        texts = [x.text for x in rc.get_completions(Document("cd C:\\Doc", 9), None)]
        self.assertEqual(texts, ["Documents\\"])
        texts = [x.text for x in rc.get_completions(Document("type doc", 8), None)]
        self.assertIn("docs.txt", texts)
        self.assertIn("Documents\\", texts)


if __name__ == "__main__":
    unittest.main(verbosity=2)
