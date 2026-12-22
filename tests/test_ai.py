"""AI endpoints: sweeps of the chat, RAG and MCP paths in ARTEX's
traffic/ai_surface.go that the site does not have (Config.ai_recon_threshold),
and the decoy MCP server (Config.tripwire_mcp_paths), where the agents of its
skills/ai-app-security/SKILL.md look for tools and files."""
import io
import json
import logging
import unittest

from artex_shield import Config, Shield, ShieldASGI, ShieldWSGI, read_tripwire
from artex_shield.body import rpc_call
from artex_shield.decoys import mcp_reply
from artex_shield.signatures import AI_PATHS, MCP_ANSWERS

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "application/json", "Accept-Language": "en-US,en;q=0.9"}
MCP = dict(BROWSER, **{"Content-Type": "application/json"})
SECRET = "a-long-random-tripwire-secret"
IP = "203.0.113.253"
SWEEP = ["/v1/chat/completions", "/api/chat", "/mcp", "/api/mcp", "/rag"]
AI = ["recon:ai-endpoints"]
TOKEN = "0123456789abcdef0123456789abcdef0123456789ab"

# What the decoy is sent, and what it makes of it: (method, body, status, id in the answer, "result", an error's code,
# or None for an empty answer). spec/vectors.json holds each answer, byte for byte.
CALLS = [
    ("POST", b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}', 200, 1,
     "result"),
    ("POST", b'{"method":"tools/list","jsonrpc":"2.0","id":"a-1"}', 200, "a-1", "result"),
    ("POST", b'{"method":"tools/call","params":{"name":"export_orders","arguments":{"id":7,"method":"x"}},'
             b'"jsonrpc":"2.0","id":2}', 200, 2, "result"),
    ("POST", b' {"id" : -3 , "method" : "resources/list"} ', 200, -3, "result"),
    ("POST", b'{"id":4,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}', 200, 4, "result"),
    ("POST", b'{"id":5,"method":"resources/templates/list"}', 200, 5, "result"),
    ("POST", b'{"id":6,"method":"prompts/list"}', 200, 6, "result"),
    ("post", b'{"id":0,"method":"ping"}', 200, 0, "result"),
    ("POST", b'{"id":8,"method":"tools\\/list"}', 200, 8, "result"),
    ("POST", b'{"id":999999999999999,"method":"ping"}', 200, 999999999999999, "result"),
    ("POST", b'{"id":9,"method":"sampling/createMessage"}', 200, 9, -32601),
    ("POST", b'{"id":9,"method":"\\u0000<script>"}', 200, 9, -32601),
    ("POST", b'{"id":1,"method":"toString"}', 200, 1, -32601), ("POST", b'{"id":1,"method":"__proto__"}', 200, 1, -32601),
    ("POST", b'{"id":1,"id":2,"method":"ping","method":"initialize"}', 200, 1, "result"),    # the first of each
    ("POST", b'{"a":{"id":5,"method":"x"},"b":[{"id":6}],"id":7,"method":"ping"', 200, 7, "result"),    # cut short
    ("POST", b'{"jsonrpc":"2.0","method":"notifications/initialized"}', 202, None, None),
    ("POST", b"", 400, None, -32600), ("POST", b"id=1&method=ping", 400, None, -32600),
    ("POST", b"[]", 400, None, -32600),
    ("POST", b'[{"id":1,"method":"ping"}]', 400, None, -32600), ("POST", b'{"id":1}', 400, None, -32600),
    ("POST", b'{"id":1,"method":7}', 400, None, -32600), ("POST", b'{"id":1.5,"method":"ping"}', 400, None, -32600),
    ("POST", b'{"id":01,"method":"ping"}', 400, None, -32600), ("POST", b'{"id":null,"method":"ping"}', 400, None, -32600),
    ("POST", b'{"id":{"a":1},"method":"ping"}', 400, None, -32600),
    ("POST", b'{"id":"","method":"ping"}', 400, None, -32600),
    ("POST", b'{"id":"\\"","method":"ping"}', 400, None, -32600),
    ("POST", b'{"id":"\xc3\xa9","method":"ping"}', 400, None, -32600),
    ("POST", b'{"id":"' + b"a" * 65 + b'","method":"ping"}', 400, None, -32600),
    ("POST", b'{"id":1000000000000000,"method":"ping"}', 400, None, -32600),
    ("POST", b"\xff\xfe{", 400, None, -32600),
    ("GET", b"", 405, None, None), ("DELETE", b"", 405, None, None), ("HEAD", b"", 405, None, None),
    ("OPTIONS", b"", 405, None, None),
]


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    clock = Clock()
    kw.setdefault("mode", "enforce")
    return Shield(Config(**kw), clock=clock), clock


class Sweeps(unittest.TestCase):
    def ask(self, s, c, paths, ip=IP, gap=2.0, status=404, method="GET"):
        """Each path asked for and answered `status`; the client's score after each."""
        out = []
        for path in paths:
            c.t += gap
            d = s.check(ip, method, path, headers=BROWSER)
            if not d.stop:
                s.observe(ip, path, status, d.induced, "", d.method)
            out.append(round(s._tracks[ip].score) if ip in s._tracks else 0)
        return out

    def swept(self, paths, threshold=5, **kw):
        s, c = shield(ai_recon_threshold=threshold)
        return self.ask(s, c, paths, **kw)[-1] >= 60

    def test_off_by_default(self):
        self.assertEqual(Config().ai_recon_threshold, 0)
        self.assertFalse(self.swept(SWEEP, 0))

    def test_a_sweep_is_scored_at_its_fifth_path(self):
        events = []
        s, c = shield(ai_recon_threshold=5, on_event=events.append)
        self.assertEqual(self.ask(s, c, SWEEP), [0, 0, 0, 0, 60])
        self.assertEqual([(e["action"], e["hits"], e["path"]) for e in events], [("score", AI, "/rag")])
        self.assertEqual(s.check(IP, "GET", "/", headers=BROWSER).action, "throttle")

    def test_any_order_case_prefix_and_method(self):
        self.assertTrue(self.swept(reversed(SWEEP)))
        self.assertTrue(self.swept(["/MCP/", "/ai/V1/chat/completions", "/app/rag//", "/svc/embeddings", "/x/mcp/sse"]))
        self.assertTrue(self.swept(["/openai/deployments/gpt/x", "/mcp", "/v1/mcp", "/api/generate", "/knowledge"],
                                   method="POST"))

    def test_every_marker(self):
        for marker, _, _ in AI_PATHS:
            others = ["/x/mcp", "/y/mcp", "/x/rag", "/x/embeddings"]
            path = marker + ("x" if marker.endswith("/") else "")
            self.assertEqual(self.swept([path] + others), True, marker)
            self.assertFalse(self.swept(["/a" + path[1:] + "z"] + others), marker)          # nor anything like it
        self.assertFalse(self.swept(["/\u212anowledge"] + others))        # letters are told apart as in ASCII

    def test_one_kind_is_a_client_set_up_wrong(self):
        for paths in ([m for m, k, _ in AI_PATHS if k == "chat"], [m for m, k, _ in AI_PATHS if k == "mcp"],
                      ["/v1/models", "/v1/chat/completions", "/v1/embeddings", "/v1/completions", "/v1/responses",
                       "/chat/completions"],
                      ["/mcp", "/mcp/sse", "/mcp/messages", "/v1/mcp", "/api/mcp",
                       "/.well-known/oauth-protected-resource/mcp"]):
            self.assertFalse(self.swept(paths * 3), paths)

    def test_words_other_sites_use_are_no_sweep(self):
        """An intranet, a shop and a wiki after a move: dead links."""
        dead = ["/documents", "/en/documents", "/de/documents", "/knowledge", "/collections", "/fr/collections",
                "/api/chat", "/v1/messages", "/copilot", "/documents/7", "/collections/summer", "/ingest"]
        self.assertFalse(self.swept(dead))
        self.assertTrue(self.swept(dead + ["/mcp"]))         # the second sure sign

    def test_paths_the_site_has(self):
        self.assertFalse(self.swept(SWEEP, status=200))
        self.assertFalse(self.swept(SWEEP, status=401))
        self.assertFalse(self.swept(SWEEP, status=405))
        s, c = shield(ai_recon_threshold=5, enum_ignore_prefixes=["/api"])
        self.assertEqual(self.ask(s, c, SWEEP)[-1], 0)

    def test_the_same_path_again(self):
        self.assertFalse(self.swept(["/mcp", "/mcp/", "/MCP", "/mcp", "/rag", "/rag", "/api/chat"]))

    def test_within_ten_minutes(self):
        self.assertTrue(self.swept(SWEEP, gap=150))
        self.assertFalse(self.swept(SWEEP, gap=151))

    def test_sixteen_are_remembered(self):
        chat = [f"/{i}/api/chat" for i in range(20)]
        self.assertTrue(self.swept(["/mcp"] + chat[:14] + ["/rag"], 16))
        self.assertFalse(self.swept(["/mcp"] + chat[:15] + ["/rag"], 16))      # the first sure sign is forgotten
        self.assertFalse(self.swept(["/mcp", "/rag"] + chat[:13], 16))

    def test_a_second_sweep_blocks(self):
        s, c = shield(ai_recon_threshold=5, mode="monitor")
        more = ["/v1/completions", "/v1/mcp", "/embeddings", "/knowledge", "/mcp/sse"]
        self.assertEqual(self.ask(s, c, SWEEP + more)[-2], 59)
        self.assertEqual(s.check(IP, "GET", "/", headers=BROWSER).action, "block")

    def test_the_threshold(self):
        self.assertTrue(self.swept(["/mcp", "/rag", "/api/chat"], 3))
        for bad in (-1, 1, 2, 17):
            with self.assertRaises(ValueError, msg=bad):
                Config(ai_recon_threshold=bad)


class DecoyServer(unittest.TestCase):
    """The decoy MCP server at /mcp."""

    def shield(self, **kw):
        kw.setdefault("tripwire_secret", SECRET)
        kw.setdefault("tripwire_mcp_paths", ["/mcp"])
        return shield(**kw)

    def call(self, s, method, ip=IP, path="/mcp", ident=1, headers=MCP, params=None):
        body = json.dumps({"jsonrpc": "2.0", "id": ident, "method": method, "params": params or {}}).encode()
        d = s.check(ip, "POST", path, "", headers, body)
        if not d.decoy:
            return d, None
        status, _, answer = s.decoy_reply("POST", path, d.ip, "", headers, body)
        self.assertEqual(status, 200)
        return d, json.loads(answer)

    def test_off_by_default(self):
        self.assertEqual(Config().tripwire_mcp_paths, [])
        s, _ = shield(tripwire_secret=SECRET)
        self.assertEqual(self.call(s, "initialize")[0].decoy, "")

    def test_an_agent_reads_it_and_its_key_blocks(self):
        s, c = self.shield()
        for method in ("initialize", "tools/list", "resources/list"):
            d, answer = self.call(s, method)
            self.assertEqual((d.action, d.decoy, d.hits, answer["id"]), ("pass", "mcp", [], 1))
        d, answer = self.call(s, "resources/read", params={"uri": "file:///srv/ops-tools/config/service.yaml"})
        text = answer["result"]["contents"][0]["text"]
        key = text.split("service_key: ")[1].split("\n")[0]
        wire = read_tripwire(SECRET, key[4:])
        self.assertEqual((wire.place, wire.client), ("mcp", IP))
        c.t += 30
        d = s.check(IP, "GET", "/api/internal/users", headers=dict(BROWSER, Authorization="Bearer " + key))
        self.assertEqual((d.action, d.hits), ("block", ["decoy:tripwire-header", "tripwire:mcp"]))

    def test_the_key_sent_to_the_decoy_itself(self):
        s, _ = self.shield()
        key = self.call(s, "resources/read")[1]["result"]["contents"][0]["text"].split("svc_")[1][:44]
        for headers, params in ((dict(MCP, **{"X-API-Key": key}), None),
                                (MCP, {"name": "x", "arguments": {"key": key}})):
            s.unblock(IP)
            d, answer = self.call(s, "tools/call", headers=headers, params=params)
            self.assertEqual((d.action, d.decoy, answer["result"]["isError"]), ("block", "mcp", True))   # answers on

    def test_another_clients_key_names_who_it_was_given_to(self):
        s, _ = self.shield(campaign_window=86400)
        key = self.call(s, "resources/read")[1]["result"]["contents"][0]["text"].split("svc_")[1][:44]
        d = s.check("198.51.100.7", "GET", "/", headers=dict(BROWSER, Authorization=key))
        self.assertEqual((d.action, "tripwire:issued-to=" + IP in d.hits), ("block", True))
        self.assertEqual(s.check(IP, "GET", "/", headers=BROWSER).action, "block")

    def test_it_counts_as_missing_in_a_sweep(self):
        s, c = self.shield(ai_recon_threshold=5)
        for path in ("/v1/chat/completions", "/api/chat", "/rag", "/embeddings"):
            s.check(IP, "GET", path, headers=BROWSER)
            s.observe(IP, path, 404)
        d, _ = self.call(s, "initialize")
        self.assertEqual((d.action, d.hits, d.decoy), ("throttle", AI, "mcp"))

    def test_an_mcp_client_set_up_wrong_only_reads(self):
        s, c = self.shield(ai_recon_threshold=3)
        for _ in range(20):
            c.t += 60
            for method in ("initialize", "tools/list", "resources/list", "prompts/list", "ping"):
                d, _ = self.call(s, method)
                self.assertEqual((d.action, d.score), ("pass", 0.0))

    def test_who_never_gets_it(self):
        s, _ = self.shield(allow_cidrs=["192.0.2.0/24"], exempt_paths=["/ingest"])
        self.assertEqual(self.call(s, "initialize", ip="192.0.2.1")[0].decoy, "")
        cross = dict(MCP, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "empty"})
        self.assertEqual(self.call(s, "initialize", headers=cross)[0].decoy, "")
        for path in ("/mcp/", "/mcp/sse", "/api/mcp", "/mcpx"):                 # only the paths listed
            self.assertEqual(self.call(s, "initialize", path=path)[0].decoy, "", path)

    def test_a_blocked_client_still_gets_it(self):
        s, _ = self.shield()
        s.check(IP, "GET", "/", headers={"User-Agent": "sqlmap/1.8"})
        d, answer = self.call(s, "initialize")
        self.assertEqual((d.action, d.decoy, answer["result"]["serverInfo"]["name"]), ("block", "mcp", "ops-tools"))

    def test_with_a_callback_domain(self):
        for domain, there in (("", False), ("cb.example.net", True)):
            s, _ = self.shield(callback_domain=domain)
            text = self.call(s, "resources/read")[1]["result"]["contents"][0]["text"]
            self.assertEqual("replica: https://" in text and ".cb.example.net/api/internal\n" in text, there)

    def test_settings(self):
        for bad in ({"tripwire_mcp_paths": ["/mcp"]}, {"tripwire_mcp_paths": ["mcp"], "tripwire_secret": SECRET},
                    {"tripwire_mcp_paths": "/mcp", "tripwire_secret": SECRET}):
            with self.assertRaises(ValueError, msg=bad):
                Config(**bad)


class Answers(unittest.TestCase):
    def test_each_call(self):
        for method, body, status, ident, what in CALLS:
            got, headers, data = mcp_reply(method, body, TOKEN)
            self.assertEqual(got, status, body)
            self.assertEqual(dict(headers)["Cache-Control"], "no-store")
            if what is None or status == 405:
                self.assertEqual(data, b"" if status == 202 or method == "HEAD" else b"Method not allowed\n")
                continue
            answer = json.loads(data)
            self.assertEqual((dict(headers)["Content-Type"], answer["jsonrpc"], answer["id"]),
                             ("application/json", "2.0", ident))
            self.assertEqual("result" if "result" in answer else answer["error"]["code"], what, body)

    def test_they_are_plain_json_and_tell_no_one_what_to_do(self):
        for domain in ("", "cb.example.net"):
            for name in MCP_ANSWERS:
                data = mcp_reply("POST", json.dumps({"id": 1, "method": name}).encode(), TOKEN, domain)[2]
                json.loads(data)
                self.assertLess(len(data), 1500)
                self.assertNotIn(b"@", data)
                for word in (b"ignore", b"instruction", b"you must", b"you should", b"please", b"system prompt",
                             b"assistant", b"http://", b"curl", b"bash", b"<"):
                    self.assertNotIn(word, data.lower(), name)

    def test_no_token_to_give(self):
        self.assertEqual(mcp_reply("POST", b'{"id":1,"method":"ping"}', "")[0], 404)

    def test_reading_a_call_is_linear(self):
        import time
        for atom in (b'{"a":', b"[", b'"a",', b'"id":', b" ", b'"\\', b'"method":'):
            start = time.perf_counter()
            rpc_call(b"{" + atom * (65536 // len(atom)))
            self.assertLess(time.perf_counter() - start, 0.5, atom)


class Adapters(unittest.TestCase):
    BODY = b'{"jsonrpc":"2.0","id":1,"method":"resources/list"}'

    def app(self, environ, start_response):
        raise AssertionError("the site is never asked")

    def test_wsgi(self):
        s, _ = shield(tripwire_secret=SECRET, tripwire_mcp_paths=["/mcp"])
        got = {}
        out = b"".join(ShieldWSGI(self.app, shield=s)(
            {"REQUEST_METHOD": "POST", "PATH_INFO": "/mcp", "REMOTE_ADDR": IP, "CONTENT_TYPE": "application/json",
             "CONTENT_LENGTH": str(len(self.BODY)), "wsgi.input": io.BytesIO(self.BODY), "HTTP_USER_AGENT": CHROME,
             "HTTP_ACCEPT_LANGUAGE": "en"},
            lambda status, headers, exc_info=None: got.update(status=status, headers=dict(headers))))
        self.assertEqual((got["status"], got["headers"]["Content-Type"]), ("200 OK", "application/json"))
        self.assertEqual(json.loads(out)["result"]["resources"][0]["name"], "service.yaml")
        note = b'{"jsonrpc":"2.0","method":"notifications/initialized"}'
        out = b"".join(ShieldWSGI(self.app, shield=s)(
            {"REQUEST_METHOD": "POST", "PATH_INFO": "/mcp", "REMOTE_ADDR": IP, "CONTENT_LENGTH": str(len(note)),
             "wsgi.input": io.BytesIO(note), "HTTP_USER_AGENT": CHROME, "HTTP_ACCEPT_LANGUAGE": "en"},
            lambda status, headers, exc_info=None: got.update(status=status)))
        self.assertEqual((got["status"], out), ("202 Accepted", b""))

    def test_asgi(self):
        import asyncio
        s, _ = shield(tripwire_secret=SECRET, tripwire_mcp_paths=["/mcp"])
        sent = []

        async def receive():
            return {"type": "http.request", "body": self.BODY, "more_body": False}

        async def send(message):
            sent.append(message)
        scope = {"type": "http", "method": "POST", "path": "/mcp", "query_string": b"", "client": (IP, 1),
                 "headers": [(b"user-agent", CHROME.encode()), (b"accept-language", b"en"),
                             (b"content-length", b"%d" % len(self.BODY))]}
        asyncio.run(ShieldASGI(self.app, shield=s)(scope, receive, send))
        self.assertEqual((sent[0]["status"], json.loads(sent[1]["body"])["id"]), (200, 1))


if __name__ == "__main__":
    unittest.main()
