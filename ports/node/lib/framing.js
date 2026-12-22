"use strict";
// Why a server refused a request for its framing (framingProbes): the port of
// the Python reference's framing.py. A server that finds two ways to read
// where a request ends answers it before any middleware runs; middleware.js's
// clientError tells the shield, with the kind worked out here from the head.
const NAMES = ["transfer-encoding", "content-length"];
const CONTROL = /[\x00-\x08\x0a-\x1f\x7f]/;
const NOT_TOKEN = /[^!#$%&'*+.^_`|~0-9A-Za-z-]+/g;

/** `s` without spaces and tabs at its ends. A loop: /[ \t]+$/ rescans a run of spaces from each one. */
function trim(s) {
  let a = 0;
  let b = s.length;
  while (a < b && (s[a] === " " || s[a] === "\t")) a += 1;
  while (b > a && (s[b - 1] === " " || s[b - 1] === "\t")) b -= 1;
  return s.slice(a, b);
}

const nameOf = (line) => (line.includes(":") ? line.slice(0, line.indexOf(":")) : line);

/** Whether this line's name is one of NAMES once what no header name may hold is taken out of it. */
const namesFraming = (line) => NAMES.includes(nameOf(line).replace(NOT_TOKEN, "").toLowerCase());

/** The kind of ambiguity in a request's head (a Buffer or a latin1 string: the
 * request line and headers as they came), or "" for none. */
function framingKind(head) {
  const lines = (Buffer.isBuffer(head) ? head.toString("latin1") : head).split("\r\n");
  const coding = [];
  const lengths = [];
  let before = "";
  for (const line of lines.slice(1)) {
    if (!line) break;
    const name = nameOf(line);
    const colon = name.length < line.length;
    const value = colon ? line.slice(name.length + 1) : "";
    const low = name.toLowerCase();
    const folded = line[0] === " " || line[0] === "\t";
    if (folded || line.includes("\r") || line.includes("\n")) {
      if (line.split(/[\r\n]/).some(namesFraming) || (folded && namesFraming(before))) return "line-break";
    } else if (NAMES.includes(low) && colon) {
      if (CONTROL.test(value)) return low === NAMES[0] ? "te-value" : "cl-value";
      (low === NAMES[0] ? coding : lengths).push(trim(value));
    } else if (namesFraming(line)) {
      const known = NAMES.find((n) => low.startsWith(n));
      const after = known ? low.slice(known.length) : "?";
      if (!colon || !after || trim(after)) return "name-other";
      return after.includes("\t") ? "name-tab" : "name-space";
    }
    if (!folded) before = line;
  }
  const codings = coding.flatMap((v) => v.split(",")).map(trim).filter(Boolean).map((c) => c.toLowerCase());
  if (codings.length) {
    if (lengths.length) return "cl-te";
    if (lines[0].endsWith(" HTTP/1.0")) return "te-http10";
    return codings.length === 1 && codings[0] === "chunked" ? "" : "te-value";
  }
  if (lengths.length > 1 || (lengths.length && lengths[0].includes(","))) return "cl-cl";
  return lengths.length && !/^[0-9]{1,18}$/.test(lengths[0]) ? "cl-value" : "";
}

module.exports = { framingKind };
