-- The edge module's own settings and answers, outside nginx's phases.
--
--   resty --shdict 'artex_shield 64m' --shdict 'artex_shield_blocks 8m' -I lib -I tests tests/adapter.lua

local t = require "check"
local edge = require "resty.artex_shield"
local decoys = require "resty.artex_shield.decoys"

local function fresh()
    for _, name in ipairs({"artex_shield", "artex_shield_blocks"}) do
        ngx.shared[name]:flush_all()
    end
end

t.check("secrets become canary paths and honeytokens, as the proxy derives them", function()
    fresh()
    local s = edge.configure({canary_secret = "c-secret", canary_count = 4, honeytoken_secret = "h-secret",
        honeytokens = {"api_live_my_own_value_1"}, on_event = function() end})
    t.same(decoys.canaries("c-secret", 4), s.cfg.canary_paths)
    local made = decoys.honeytokens("h-secret", 2)
    t.same({"api_live_my_own_value_1", made.api_keys[1], made.api_keys[2], made.passwords[1], made.passwords[2]},
        s.cfg.honeytokens)
    t.same(s, edge.shield())
    t.same("monitor", s.cfg.mode)                              -- the default stays monitor
end)

t.check("lure_secret makes lure tokens, off unless set; lure_tokens given are kept", function()
    fresh()
    local s = edge.configure({on_event = function() end})
    t.same({}, s.cfg.lure_tokens)
    t.truthy(not edge.decoys():find("Lures", 1, true), "nothing to plant for lures")
    local mine = {["api_live_my_own_lure_value"] = "pricing-page"}
    s = edge.configure({lure_secret = "l-secret", lure_tokens = mine, on_event = function() end})
    local want = decoys.lure_tokens(decoys.lures("l-secret"))
    want["api_live_my_own_lure_value"] = "pricing-page"
    t.same(want, s.cfg.lure_tokens)
    local text, lures = edge.decoys(), decoys.lures("l-secret")
    for _, snippet in ipairs({decoys.lure_html(lures), decoys.lure_js(lures), decoys.lure_robots(lures),
                              (decoys.lure_config(lures):gsub("%s+$", ""))}) do   -- decoys() ends trimmed
        t.truthy(text:find(snippet, 1, true), snippet)
    end
    t.truthy(not pcall(edge.configure, {lure_secret = "l-secret", lure_tokens = "api_live_my_own_lure_value"}),
        "a string for lure_tokens is refused")
end)

t.check("git_decoy_secret: the decoy repository's lures join lure_tokens, off unless set", function()
    fresh()
    local s = edge.configure({on_event = function() end})
    t.same({false, 404}, {s.git_on, s:decoy_reply("GET", "/.git/HEAD").status})
    t.truthy(not edge.decoys():find(".git/", 1, true), "nothing about the decoy .git/")
    local mine = {["api_live_my_own_lure_value"] = "pricing-page"}
    s = edge.configure({git_decoy_secret = "g-secret", git_dumper_window = 3600, lure_tokens = mine,
        on_event = function() end})
    local want = decoys.lure_tokens(decoys.lures("g-secret", decoys.GIT_DECOY_PLACES))
    want["api_live_my_own_lure_value"] = "pricing-page"
    t.same(want, s.cfg.lure_tokens)
    local decoy = decoys.git_decoy("g-secret")
    local r = s:decoy_reply("GET", "/.git/config")
    t.same({200, decoy.files.config}, {r.status, r.body})
    t.truthy(edge.decoys():find("lure:git-config, lure:git-repo and lure:git-history", 1, true), edge.decoys())
    for _, bad in ipairs({{git_decoy_secret = 5}, {git_dumper_window = -1}, {git_dumper_window = "3600"}}) do
        t.truthy(not pcall(edge.configure, bad), "accepted " .. t.show(bad))
    end
    edge.configure({on_event = function() end})
end)

t.check("tripwire_secret: off unless set; on, the field and the fake openapi.json, and what to plant says so", function()
    fresh()
    local s = edge.configure({on_event = function() end})
    t.same({false, "", 404}, {s:reads_body(), s:tripwire_field("203.0.113.70"), s:decoy_reply("GET", "/openapi.json").status})
    t.truthy(not edge.decoys():find("X-Artex-Tripwire-Field", 1, true), "nothing about the tripwire")
    s = edge.configure({tripwire_secret = "tripwire-secret-0123", tripwire_openapi_paths = {"/openapi.json"},
        tripwire_mcp_paths = {"/mcp"},
        honeytoken_body_limit = 4096, on_event = function() end})
    t.truthy(s:reads_body(), "the body is read for tripwire tokens")
    local token = s:tripwire_field("203.0.113.70"):match('value="(%x+)"')
    t.same({"form", "203.0.113.70"}, {decoys.read_tripwire("tripwire-secret-0123", token).place,
        decoys.read_tripwire("tripwire-secret-0123", token).client})
    local r = s:decoy_reply("GET", "/openapi.json", "203.0.113.70")
    t.same({200, "application/json"}, {r.status, r.headers[1][2]})
    r = s:decoy_reply("POST", "/mcp", "203.0.113.70", "", {}, '{"id":1,"method":"resources/read"}')
    t.same({200, "application/json"}, {r.status, r.headers[1][2]})
    t.same("mcp", decoys.read_tripwire("tripwire-secret-0123", r.body:match("svc_(%x+)")).place)
    local text = edge.decoys()
    t.truthy(text:find("The decoy MCP server is answered by access() at /mcp: nothing to plant.", 1, true), text)
    t.truthy(text:find('\nvar __apiDocs = "/openapi.json";\n', 1, true)
        and text:find('\nvar __mcpEndpoint = "/mcp";', 1, true), text)
    t.truthy(text:find("in X-Artex-Tripwire-Field; one a client sends itself is", 1, true), text)
    t.truthy(text:find("The fake openapi.json is answered by access() at /openapi.json: nothing to plant.", 1, true), text)
    for _, bad in ipairs({{tripwire_secret = "short"}, {tripwire_openapi_paths = {"/openapi.json"}},
                          {tripwire_mcp_paths = {"/mcp"}}, {ai_recon_threshold = 2}, {ai_recon_threshold = 17},
                          {tripwire_secret = "tripwire-secret-0123", tripwire_openapi_paths = "/openapi.json"}}) do
        t.truthy(not pcall(edge.configure, bad), "accepted " .. t.show(bad))
    end
    edge.configure({on_event = function() end})
end)

t.check("decoy_headers: off unless set; on, learned once an hour, and what is drawn is never the site's", function()
    fresh()
    local s = edge.configure({on_event = function() end})
    t.same(false, s:wants_headers("203.0.113.70", "/", 200))
    s = edge.configure({decoy_headers = true, on_event = function() end})
    local own = {{"X-Request-Id", "0123456789abcdef"}, {"Set-Cookie", "sid=0123456789abcdef; Path=/"}}
    for _ = 1, 16 do
        t.truthy(s:wants_headers("203.0.113.70", "/", 200))
        s:observe_headers("203.0.113.70", "/", 200, own)
    end
    t.same(false, s:wants_headers("203.0.113.70", "/", 200), "settled")
    local a, b = s:dress({}, "/x"), s:dress({}, "/x")
    t.truthy(a[1][2] ~= b[1][2] and a[1][2]:find("^%x+$") and #a[1][2] == 16, t.show(a))
    t.truthy(not t.show(ngx.shared.artex_shield:get("dh")):find("0123", 1, true), "only shapes are kept")
    edge.configure({on_event = function() end})
end)

t.check("decoy_surfaces: off unless listed; on, a client the edge stops gets them, and what to plant says where", function()
    fresh()
    local s = edge.configure({on_event = function() end})
    t.same({}, s.surfaces)
    t.truthy(not edge.decoys():find("decoy surfaces", 1, true), "nothing about the decoy surfaces")
    s = edge.configure({mode = "enforce", tripwire_secret = "tripwire-secret-0123", decoy_surfaces = {"backup", "admin"},
        on_event = function() end})
    t.same({{"admin", "/admin"}, {"backup", "/backup"}}, s.surfaces)
    t.same("", s:check("198.51.100.90", "GET", "/backup/", "", {}).decoy, "a visitor who is not stopped")
    s:check("203.0.113.90", "GET", "/", "", {{"User-Agent", "sqlmap/1.8.4#stable"}})
    local d = s:check("203.0.113.90", "GET", "/backup/", "", {})
    t.same({"block", "backup"}, {d.action, d.decoy})
    local r = s:decoy_reply("GET", "/backup/", "203.0.113.90")
    t.same({200, "text/html; charset=utf-8"}, {r.status, r.headers[1][2]})
    t.same("", s:check("203.0.113.90", "GET", "/api/internal/users", "", {}).decoy, "a surface that is off")
    t.truthy(edge.decoys():find("are answered by access() at /admin, /backup, to clients", 1, true), edge.decoys())
    for _, bad in ipairs({{decoy_surfaces = {"admin"}}, {tripwire_secret = "tripwire-secret-0123", decoy_surfaces = "admin"},
                          {tripwire_secret = "tripwire-secret-0123", decoy_surfaces = {"shell"}}}) do
        t.truthy(not pcall(edge.configure, bad), "accepted " .. t.show(bad))
    end
    edge.configure({on_event = function() end})
end)

t.check("callback_domain: off unless set; set, the decoy configs name hosts, and what to plant says so", function()
    fresh()
    local wire = "tripwire-secret-0123"
    local s = edge.configure({mode = "enforce", tripwire_secret = wire, decoy_surfaces = {"backup"},
        on_event = function() end})
    t.truthy(not edge.decoys():find("Callback names", 1, true), "nothing about callback names")
    s:check("203.0.113.91", "GET", "/", "", {{"User-Agent", "sqlmap/1.8.4#stable"}})
    t.truthy(not s:decoy_reply("GET", "/backup/app.env.bak", "203.0.113.91").body:find("DEPLOY_WEBHOOK_URL", 1, true))
    fresh()
    s = edge.configure({mode = "enforce", tripwire_secret = wire, decoy_surfaces = {"backup"},
        callback_domain = "CB.Example.NET.", on_event = function() end})
    s:check("203.0.113.91", "GET", "/", "", {{"User-Agent", "sqlmap/1.8.4#stable"}})
    local body = s:decoy_reply("GET", "/backup/app.env.bak", "203.0.113.91").body
    local token = body:match("\nDEPLOY_WEBHOOK_URL=https://(%x+)%.cb%.example%.net/hooks/deploy\n")
    t.truthy(token and #token == 44, body)
    local w = decoys.read_tripwire(wire, token)
    t.same({"backup", "203.0.113.91"}, {w and w.place, w and w.client})
    t.truthy(edge.decoys():find("hosts <token>.cb.example.net, each", 1, true), edge.decoys())
    for _, bad in ipairs({{callback_domain = "cb.example.net"},
                          {tripwire_secret = wire, callback_domain = "https://cb.example.net/"}}) do
        t.truthy(not pcall(edge.configure, bad), "accepted " .. t.show(bad))
    end
    edge.configure({on_event = function() end})
end)

t.check("canary_paths given outright win over canary_secret", function()
    fresh()
    local s = edge.configure({canary_secret = "c-secret", canary_paths = {"/mine"}, on_event = function() end})
    t.same({"/mine"}, s.cfg.canary_paths)
end)

t.check("what to plant is printed as artex-shield-proxy --print-decoys prints it", function()
    fresh()
    edge.configure({canary_secret = "c-secret", honeytoken_secret = "h-secret", client_check = true,
        on_event = function() end})
    local text = edge.decoys()
    local made, paths = decoys.honeytokens("h-secret", 2), decoys.canaries("c-secret", 3)
    t.truthy(text:find("Disallow: " .. paths[1], 1, true), text)
    t.truthy(text:find(decoys.html_trap(paths[1]), 1, true), "the HTML trap")
    t.truthy(text:find(decoys.js_trap(paths[3]), 1, true), "the JS trap")
    t.truthy(text:find(" login " .. made.users[2] .. " / " .. made.passwords[2] .. " ;", 1, true), "the HTML comment")
    t.truthy(text:find('<script src="/_artex/check.js" async></script>', 1, true), "the client check tag")
    local build = decoys.debug_build("c-secret")
    t.same({build}, edge.shield().cfg.debug_build_paths)
    t.truthy(text:find("Disallow: " .. build .. "\n", 1, true), "the debug build in robots.txt")
    t.truthy(text:find(decoys.debug_build_html(build), 1, true), "the debug build's HTML comment")
    t.truthy(text:find(decoys.debug_build_js(build), 1, true), "the debug build's JS constant")
    fresh()
    edge.configure({on_event = function() end})
    t.truthy(edge.decoys():find("^# Nothing to plant"), edge.decoys())
end)

t.check("a setting the reference refuses stops start-up, naming it", function()
    fresh()
    for _, bad in ipairs({{mode = "block-everyone"}, {exempt_paths = {"/"}}, {trusted_proxies = {"not-a-network"}},
                          {honeytokens = {"short"}}, {no_such_setting = 1}, {rate_limit = 1.5}}) do
        local ok, err = pcall(edge.configure, bad)
        t.truthy(not ok, "accepted " .. t.show(bad))
        t.truthy(type(err) == "string" and #err > 10, "a reason: " .. tostring(err))
    end
end)

t.check("an admin_token too short to keep anyone out stops start-up", function()
    for _, bad in ipairs({"short", "sixteen chars w/ spaces", 12345678901234567, ""}) do
        local ok, err = pcall(edge.configure, {admin_token = bad, on_event = function() end})
        t.truthy(not ok and tostring(err):find("admin_token", 1, true), tostring(bad))
    end
    t.truthy(pcall(edge.configure, {admin_token = "a-long-enough-token-0123", on_event = function() end}))
    edge.configure({on_event = function() end})
end)

t.check("stopped requests get the reference's answers", function()
    local r = edge.reply({action = "block", ref = "0123abcd", retry_after = 0})
    t.same({403, "Request blocked. Reference: 0123abcd\n"}, {r.status, r.body})
    t.same({{"Content-Type", "text/plain; charset=utf-8"}, {"Content-Length", "37"}, {"Cache-Control", "no-store"}},
        r.headers)
    r = edge.reply({action = "refuse", ref = "0123abcd", retry_after = 0})
    t.same({403, "Request refused. Reference: 0123abcd\n"}, {r.status, r.body})
    r = edge.reply({action = "throttle", ref = "0123abcd", retry_after = 121})
    t.same({429, "Too many requests. Reference: 0123abcd\n"}, {r.status, r.body})
    t.same({"Retry-After", "121"}, r.headers[3])
end)

os.exit(t.report())
