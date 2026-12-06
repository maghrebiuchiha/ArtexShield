-- The tamper-evident event log (event_chain; spec/SPEC.md, "Event chain").
-- Each event line also carries chain (16 hex digits, made at random when the
-- shield is made: one chain a worker), seq (0, 1, 2, ...) and prev (zeros for
-- seq 0, otherwise the link of the line before), written last. A line's link
-- is the SHA-256 of its text as written; with a secret, the HMAC-SHA256 under
-- it. `artex-shield verify-log` (the Python package) checks the lines.

local crypto = require "resty.artex_shield.crypto"

local sub, rep, format = string.sub, string.rep, string.format

local _M = {ZERO = rep("0", 64)}

-- The link of the event line text, in lower-case hex.
function _M.link(text, secret)
    if secret and secret ~= "" then
        return crypto.hex(crypto.hmac(secret, text))
    end
    return crypto.hex(crypto.sha256(text))
end

-- A new chain, with this id (16 hex digits) or a random one.
function _M.new(secret, id)
    return {id = id or crypto.hex(crypto.random(8)), seq = -1, prev = _M.ZERO, secret = secret or ""}
end

-- The line of the event whose JSON text (an object, not empty) is text, with
-- chain, seq and prev added at its end, which are set on event too. Lines are
-- to be written in the order they were sealed.
function _M.seal(chain, event, text)
    chain.seq = chain.seq + 1
    event.chain, event.seq, event.prev = chain.id, chain.seq, chain.prev
    local line = sub(text, 1, -2) .. format(',"chain":"%s","seq":%d,"prev":"%s"}', chain.id, chain.seq, chain.prev)
    chain.prev = _M.link(line, chain.secret)
    return line
end

return _M
