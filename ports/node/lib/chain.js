"use strict";
/**
 * The tamper-evident event log (eventChain; spec/SPEC.md, "Event chain").
 * Each event line also carries chain (16 hex digits, made at random when the
 * process starts), seq (0, 1, 2, ...) and prev (zeros for seq 0, otherwise the
 * link of the line before). A line's link is the SHA-256 of its text as
 * written, as UTF-8; with a secret, the HMAC-SHA256 under it. `artex-shield
 * verify-log` (the Python package) checks the lines.
 */
const crypto = require("crypto");

const ZERO = "0".repeat(64);

/** The link of the event line `text`, in lower-case hex. */
function link(text, secret = "") {
  const h = secret ? crypto.createHmac("sha256", Buffer.from(secret, "utf8")) : crypto.createHash("sha256");
  return h.update(Buffer.from(text, "utf8")).digest("hex");
}

/** One writer's chain. */
class Chain {
  constructor(secret = "", id = null) {
    this.id = id || crypto.randomBytes(8).toString("hex");
    this.seq = -1;
    this.prev = ZERO;
    this.secret = secret;
  }

  /** Add chain, seq and prev to `event` and return its line, to be written
   * before the next event is sealed. */
  seal(event) {
    this.seq += 1;
    event.chain = this.id;
    event.seq = this.seq;
    event.prev = this.prev;
    const line = JSON.stringify(event);
    this.prev = link(line, this.secret);
    return line;
  }
}

module.exports = { ZERO, link, Chain };
