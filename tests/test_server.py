"""python3 -I -m unittest discover tests"""
import io
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from mockmcp import server, tools  # noqa: E402

ALL = ["echo", "get_part", "search_parts", "sleep", "stream", "whoami"]

TWO = json.dumps([{"name": "echo", "path": "/echo/mcp", "tools": ["echo"]},
                  {"name": "slow", "path": "/slow/mcp", "tools": ["sleep", "stream"], "token_env": "T_SLOW"}])


def rpc(method, mid=1, **params):
    return {"jsonrpc": "2.0", "id": mid, "method": method, "params": params}


class Registry(unittest.TestCase):
    def test_builtins(self):
        self.assertEqual(sorted(tools.load()), ALL)

    def test_extra_dir_adds_and_replaces(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "upper.py"), "w") as f:
                f.write('TOOL = {"name": "upper", "description": "u", "inputSchema": {"type": "object"}}\n'
                        'def run(args, ctx): return args.get("text", "").upper()\n')
            with open(os.path.join(d, "echo.py"), "w") as f:
                f.write('TOOL = {"name": "echo", "description": "replaced", "inputSchema": {"type": "object"}}\n'
                        'def run(args, ctx): return "x"\n')
            open(os.path.join(d, "_skip.py"), "w").close()
            open(os.path.join(d, "notes.txt"), "w").close()
            t = tools.load(d)
            self.assertEqual(sorted(t), sorted(ALL + ["upper"]))
            self.assertEqual(t["echo"].TOOL["description"], "replaced")
            s = server.load_servers('[{"name": "a", "path": "/a", "tools": ["upper"]}]', t)[0]
            r = server.handle(s, rpc("tools/call", name="upper", arguments={"text": "hi"}))
            self.assertEqual(r["result"]["content"], [{"type": "text", "text": "HI"}])

    def test_extra_dir_rejects_a_module_without_tool(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "bad.py"), "w") as f:
                f.write("x = 1\n")
            with self.assertRaises(ValueError):
                tools.load(d)


class Servers(unittest.TestCase):
    def setUp(self):
        self.t = tools.load()

    def test_default_is_one_server_with_every_tool(self):
        s = server.load_servers("", self.t)
        self.assertEqual([(x["name"], x["path"], sorted(x["tools"])) for x in s], [("mock", "/mcp", ALL)])

    def test_instances_and_tokens(self):
        os.environ["T_SLOW"] = "s3cret"
        try:
            s = server.load_servers(TWO, self.t)
        finally:
            del os.environ["T_SLOW"]
        self.assertEqual([(x["name"], sorted(x["tools"]), bool(x["token"])) for x in s],
                         [("echo", ["echo"], False), ("slow", ["sleep", "stream"], True)])

    def test_from_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('[{"name": "f", "path": "/f/mcp/", "tools": ["*"]}]')
        try:
            self.assertEqual(server.load_servers("@" + f.name, self.t)[0]["path"], "/f/mcp")
        finally:
            os.unlink(f.name)

    def test_invalid(self):
        for spec in ('[{"name": "a", "path": "x"}]', '[{"path": "/a"}]', '[{"name": "a", "path": "/healthz"}]',
                     '[{"name": "a", "path": "/a"}, {"name": "b", "path": "/a"}]',
                     '[{"name": "a", "path": "/a", "tools": ["nope"]}]', '[{"name": "a", "path": "/a", "token_env": "UNSET_X"}]',
                     '[{"name": "a", "path": "/a", "tool_suffix": "bad suffix"}]', '[{"name": "a", "path": "/a", "tool_suffix": 3}]',
                     '[{"name": "a", "path": "/a", "header_name": "x-api-key"}]'):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                server.load_servers(spec, self.t)
        os.environ["T_X"] = "v"
        try:
            with self.assertRaises(ValueError):
                server.load_servers('[{"name": "a", "path": "/a", "token_env": "T_X", "header_name": "x api"}]', self.t)
        finally:
            del os.environ["T_X"]

    def test_tool_suffix(self):
        s = server.load_servers('[{"name": "o", "path": "/o", "tools": ["echo", "whoami"], "tool_suffix": "_oauth_cc"}]', self.t)[0]
        self.assertEqual(sorted(s["tools"]), ["echo_oauth_cc", "whoami_oauth_cc"])
        listed = server.handle(s, rpc("tools/list"))["result"]["tools"]
        self.assertEqual([t["name"] for t in listed], ["echo_oauth_cc", "whoami_oauth_cc"])
        self.assertEqual(self.t["echo"].TOOL["name"], "echo")  # the registry's own definition is untouched
        r = server.handle(s, rpc("tools/call", name="echo_oauth_cc", arguments={"text": "hi"}))["result"]
        self.assertEqual(r["content"][0]["text"], "hi")
        self.assertEqual(server.handle(s, rpc("tools/call", name="echo", arguments={"text": "hi"}))["error"]["code"], -32602)


class Handle(unittest.TestCase):
    def setUp(self):
        self.s = server.load_servers("", tools.load())[0]

    def test_initialize_negotiates_protocol(self):
        r = server.handle(self.s, rpc("initialize", protocolVersion="2025-03-26"))["result"]
        self.assertEqual((r["protocolVersion"], r["serverInfo"]["name"]), ("2025-03-26", "mock"))
        self.assertEqual(server.handle(self.s, rpc("initialize", protocolVersion="1999-01-01"))["result"]["protocolVersion"],
                         server.PROTOCOLS[0])

    def test_methods_and_errors(self):
        self.assertEqual(server.handle(self.s, rpc("ping"))["result"], {})
        self.assertEqual([t["name"] for t in server.handle(self.s, rpc("tools/list"))["result"]["tools"]], ALL)
        self.assertIsNone(server.handle(self.s, {"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertEqual(server.handle(self.s, rpc("nope"))["error"]["code"], -32601)
        self.assertEqual(server.handle(self.s, rpc("tools/call", name="nope"))["error"]["code"], -32602)
        self.assertEqual(server.handle(self.s, {"id": 3})["error"]["code"], -32600)
        self.assertEqual(server.handle(self.s, [1])["error"]["code"], -32600)

    def test_tool_errors_are_results(self):
        for name, args in (("sleep", {"seconds": -1}), ("sleep", {"seconds": "x"}), ("stream", {"count": 0, "interval": 1}),
                           ("stream", {"count": "x"}), ("stream", {"count": 2, "interval": 3000})):
            with self.subTest(name=name, args=args):
                r = server.handle(self.s, rpc("tools/call", name=name, arguments=args))["result"]
                self.assertTrue(r["isError"])

    def test_sleep_and_stream_without_a_stream(self):
        t0 = time.monotonic()
        r = server.handle(self.s, rpc("tools/call", name="sleep", arguments={"seconds": 0.3}))["result"]
        self.assertGreaterEqual(time.monotonic() - t0, 0.3)
        self.assertTrue(r["content"][0]["text"].startswith("slept 0.3"))
        r = server.handle(self.s, rpc("tools/call", name="stream", arguments={"count": 3, "interval": 0}))["result"]
        self.assertEqual(r["content"][0]["text"], "streamed 3 updates")


class Echo(unittest.TestCase):
    JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"

    def test_argument_echo_combines_with_any_tool(self):
        s = server.load_servers("", tools.load())[0]
        hdr = {"Authorization": f"Bearer {self.JWT}", "X-Portkey-Api-Key": "short", "X-Trace": "abc"}
        r = server.handle(s, rpc("tools/call", name="stream", arguments={"count": 2, "interval": 0, "mock_echo": "all"}),
                          headers=hdr)["result"]
        self.assertEqual(r["content"][0]["text"], "streamed 2 updates")
        dump = json.loads(r["content"][1]["text"])
        self.assertEqual(dump["headers"]["x-trace"], "abc")
        self.assertRegex(dump["headers"]["authorization"], r"^Bearer <\d+ chars sha256:[0-9a-f]{8}>$")
        self.assertRegex(dump["headers"]["x-portkey-api-key"], r"^<5 chars sha256:")
        self.assertEqual(dump["jwt"], [{"header_name": "authorization", "header": {"alg": "HS256"},
                                        "claims": {"sub": "1234567890"}, "signature": "<12 chars>", "verified": False}])
        self.assertNotIn(self.JWT, r["content"][1]["text"])
        only = json.loads(server.handle(s, rpc("tools/call", name="echo", arguments={"text": "x", "mock_echo": "jwt"}),
                                        headers=hdr)["result"]["content"][1]["text"])
        self.assertEqual(sorted(only), ["jwt"])
        err = server.handle(s, rpc("tools/call", name="sleep", arguments={"seconds": -1, "mock_echo": "headers"}), headers=hdr)
        self.assertTrue(err["result"]["isError"])
        self.assertEqual(len(err["result"]["content"]), 2)

    def test_instance_echo(self):
        s = server.load_servers('[{"name": "e", "path": "/e", "tools": ["echo"], "echo": ["headers"]}]', tools.load())[0]
        r = server.handle(s, rpc("tools/call", name="echo", arguments={"text": "x"}), headers={"A": "1"})["result"]
        self.assertEqual(json.loads(r["content"][1]["text"]), {"headers": {"a": "1"}})
        with self.assertRaises(ValueError):
            server.load_servers('[{"name": "e", "path": "/e", "echo": ["nope"]}]', tools.load())
        self.assertIsNone(server.jwts({"x": "eyJub3Rqc29u.eyJub3Rqc29u."})[0]["claims"])


class HTTP(unittest.TestCase):
    def setUp(self):
        os.environ["T_SLOW"] = "s3cret"
        self.srv = server.serve(0, server.load_servers(TWO, tools.load()), "127.0.0.1")
        del os.environ["T_SLOW"]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def post(self, path, body, headers=None, raw=False):
        data = body if raw else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, headers={"content-type": "application/json", **(headers or {})})
        out = io.StringIO()
        with redirect_stdout(out):
            try:
                with urllib.request.urlopen(req) as r:
                    return r.status, dict(r.headers), r.read(), out
            except urllib.error.HTTPError as e:
                b = e.read()
                e.close()
                return e.code, dict(e.headers), b, out

    def test_health_and_paths(self):
        with urllib.request.urlopen(self.base + "/healthz") as r:
            self.assertEqual(json.load(r), {"ok": True, "servers": ["/echo/mcp", "/slow/mcp"]})
        for path, code in (("/echo/mcp", 405), ("/nope", 404)):
            with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(self.base + path)
            self.assertEqual(e.exception.code, code)
            e.exception.close()
        req = urllib.request.Request(self.base + "/echo/mcp", method="DELETE")
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        self.assertEqual(e.exception.code, 405)
        e.exception.close()
        self.assertEqual(self.post("/nope", rpc("ping"))[0], 404)

    def test_instances_have_their_own_tools_and_no_session(self):
        code, headers, body, out = self.post("/echo/mcp", rpc("tools/list"))
        self.assertEqual((code, [t["name"] for t in json.loads(body)["result"]["tools"]]), (200, ["echo"]))
        self.assertNotIn("mcp-session-id", {k.lower() for k in headers})
        log = json.loads(out.getvalue())
        self.assertEqual((log["server"], log["methods"]), ("echo", ["tools/list"]))
        code, _, body, _ = self.post("/echo/mcp", rpc("tools/call", name="sleep", arguments={"seconds": 0}))
        self.assertEqual(json.loads(body)["error"]["code"], -32602)

    def test_bearer_token(self):
        self.assertEqual(self.post("/slow/mcp", rpc("ping"))[0], 401)
        self.assertEqual(self.post("/slow/mcp", rpc("ping"), {"authorization": "Bearer wrong"})[0], 401)
        code, _, body, out = self.post("/slow/mcp", rpc("ping"), {"authorization": "Bearer s3cret"})
        self.assertEqual((code, json.loads(body)["result"]), (200, {}))
        self.assertNotIn("s3cret", out.getvalue())
        code, _, body, _ = self.post("/slow/mcp", rpc("tools/call", name="sleep", arguments={"seconds": 0, "mock_echo": "headers"}),
                                     {"authorization": "Bearer s3cret"})
        echoed = json.loads(json.loads(body)["result"]["content"][1]["text"])
        self.assertTrue(echoed["headers"]["authorization"].startswith("Bearer <6 chars sha256:"))

    def test_named_header_token(self):
        os.environ["T_KEY"] = "k3y-value"
        srv = server.serve(0, server.load_servers(json.dumps([{"name": "hdr", "path": "/hdr/mcp", "tools": ["echo"],
                                                                "token_env": "T_KEY", "header_name": "X-Api-Key"}]),
                                                  tools.load()), "127.0.0.1")
        del os.environ["T_KEY"]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base, self.base = self.base, f"http://127.0.0.1:{srv.server_port}"
        try:
            self.assertEqual(self.post("/hdr/mcp", rpc("ping"))[0], 401)
            self.assertEqual(self.post("/hdr/mcp", rpc("ping"), {"authorization": "Bearer k3y-value"})[0], 401)
            self.assertEqual(self.post("/hdr/mcp", rpc("ping"), {"x-api-key": "Bearer k3y-value"})[0], 401)
            code, _, body, out = self.post("/hdr/mcp", rpc("tools/call", name="echo", arguments={"text": "x", "mock_echo": "headers"}),
                                           {"x-api-key": "k3y-value"})
            self.assertEqual(code, 200)
            self.assertNotIn("k3y-value", out.getvalue() + body.decode())
            echoed = json.loads(json.loads(body)["result"]["content"][1]["text"])
            self.assertTrue(echoed["headers"]["x-api-key"].startswith("<9 chars sha256:"))
        finally:
            self.base = base
            srv.shutdown()
            srv.server_close()

    def test_parse_error_batch_and_notification(self):
        self.assertEqual(self.post("/echo/mcp", b"{", raw=True)[0], 400)
        code, _, body, _ = self.post("/echo/mcp", [rpc("ping", 1), {"jsonrpc": "2.0", "method": "notifications/initialized"},
                                                   rpc("tools/call", 2, name="echo", arguments={"text": "b"})])
        self.assertEqual([r["id"] for r in json.loads(body)], [1, 2])
        self.assertEqual(self.post("/echo/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"})[0], 202)

    def events(self, body):
        return [json.loads(line[6:]) for line in body.decode().splitlines() if line.startswith("data: ")]

    def test_stream_progress_with_and_without_token(self):
        auth = {"authorization": "Bearer s3cret", "accept": "application/json, text/event-stream"}
        msg = rpc("tools/call", name="stream", arguments={"count": 3, "interval": 0.05}, _meta={"progressToken": "p1"})
        code, headers, body, out = self.post("/slow/mcp", msg, auth)
        self.assertEqual((code, headers["content-type"], headers["x-accel-buffering"]), (200, "text/event-stream", "no"))
        ev = self.events(body)
        self.assertEqual([e["params"]["progress"] for e in ev[:3]], [1, 2, 3])
        self.assertEqual(ev[0]["params"]["progressToken"], "p1")
        self.assertEqual(ev[3]["result"]["content"][0]["text"], "streamed 3 updates")
        stream = json.loads(out.getvalue().splitlines()[1])
        self.assertEqual((stream["events"], stream["aborted"]), (4, False))
        ev = self.events(self.post("/slow/mcp", rpc("tools/call", name="stream", arguments={"count": 2, "interval": 0}), auth)[2])
        self.assertEqual([e.get("method") for e in ev], ["notifications/message", "notifications/message", None])
        ev = self.events(self.post("/slow/mcp", [rpc("tools/call", 7, name="sleep", arguments={"seconds": 0})], auth)[2])
        self.assertEqual(ev[0][0]["id"], 7)

    def test_sleep_sends_nothing_until_done(self):
        auth = b"authorization: Bearer s3cret\r\naccept: text/event-stream\r\n"
        body = json.dumps(rpc("tools/call", name="sleep", arguments={"seconds": 0.6})).encode()
        with socket.create_connection(("127.0.0.1", self.srv.server_port)) as sk, redirect_stdout(io.StringIO()):
            sk.sendall(b"POST /slow/mcp HTTP/1.1\r\nhost: x\r\n%scontent-length: %d\r\n\r\n%s" % (auth, len(body), body))
            sk.settimeout(5)
            head = sk.recv(4096)
            t0 = time.monotonic()
            rest = sk.recv(4096)
            self.assertIn(b"text/event-stream", head)
            self.assertGreater(time.monotonic() - t0, 0.4)
            self.assertIn(b"slept", rest)

    def test_abort_is_logged(self):
        auth = b"authorization: Bearer s3cret\r\naccept: text/event-stream\r\n"
        body = json.dumps(rpc("tools/call", name="stream", arguments={"count": 40, "interval": 0.05})).encode()
        out = io.StringIO()
        with redirect_stdout(out):
            with socket.create_connection(("127.0.0.1", self.srv.server_port)) as sk:
                sk.sendall(b"POST /slow/mcp HTTP/1.1\r\nhost: x\r\n%scontent-length: %d\r\n\r\n%s" % (auth, len(body), body))
                sk.recv(4096)
                sk.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
            for _ in range(60):
                if '"mock": "stream"' in out.getvalue():
                    break
                time.sleep(0.1)
        stream = json.loads(out.getvalue().splitlines()[1])
        self.assertTrue(stream["aborted"])
        self.assertLess(stream["events"], 41)


class Process(unittest.TestCase):
    def test_runs_as_a_process_and_exits_on_sigterm(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        env = dict(os.environ, PORT=str(port), MCP_SERVERS='[{"name": "e", "path": "/e/mcp", "tools": ["echo"]}]')
        p = subprocess.Popen([sys.executable, "-m", "mockmcp.server"], cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True)
        try:
            lines = [p.stdout.readline(), p.stdout.readline()]
            self.assertEqual(json.loads(lines[0])["tools"], ["echo"])
            req = urllib.request.Request(f"http://127.0.0.1:{port}/e/mcp", data=json.dumps(rpc("ping")).encode())
            with urllib.request.urlopen(req) as r:
                self.assertEqual(json.load(r)["result"], {})
        finally:
            p.send_signal(signal.SIGTERM)
            self.assertEqual(p.wait(5), 0)
            p.stdout.close()


if __name__ == "__main__":
    unittest.main()
