"use strict";
// Paths, decoding and the "did a page make the browser send this" test, as
// util.py does them.
const py = require("./py");

/** Undo up to two layers of URL encoding (with + as a space). */
function decode(text) {
  for (let i = 0; i < 2; i += 1) {
    const next = py.unquotePlus(text);
    if (next === text) break;
    text = next;
  }
  return text;
}

/** The path as the shield compares it: percent-decoded, // collapsed, rooted. */
function normPath(path) {
  let p = py.unquote(path || "/");
  p = p.replace(/\/{2,}/g, "/");
  return p.startsWith("/") ? p : "/" + p;
}

/** Validate path prefixes and drop trailing slashes. */
function prefixes(entries, field) {
  if (typeof entries === "string") throw new Error(`${field} must be a list of paths, not one string`);
  const out = [];
  for (const entry of entries) {
    if (typeof entry !== "string" || !entry.startsWith("/") || !entry.replace(/^\/+|\/+$/g, "")) {
      throw new Error(`${field}: ${JSON.stringify(entry)} must start with '/' and name a path below it`);
    }
    out.push(entry.replace(/\/{2,}/g, "/").replace(/\/+$/, ""));
  }
  return out;
}

/** Validate host names: letters, digits, hyphens and dots, as in
 * s3.example.com. Returned in lower case, without a trailing dot. */
function hosts(entries, field) {
  if (typeof entries === "string") throw new Error(`${field} must be a list of host names, not one string`);
  const out = [];
  for (const entry of entries) {
    const name = typeof entry === "string" ? asciiLower(entry).replace(/\.+$/, "") : "";
    if (name.length > 253 || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/.test(name)) {
      throw new Error(`${field}: ${JSON.stringify(entry)} must be a host name, such as s3.example.com`);
    }
    out.push(name);
  }
  return out;
}

/** The name a Host header holds is one of `names` or below one:
 * "s3.example.com" covers "bucket.s3.example.com". Its port and a trailing
 * dot are left out, and letters compared in ASCII lower case. */
function hostUnder(host, names) {
  if (!names.length) return false;
  const name = asciiLower(host.replace(/^[ \t]+|[ \t]+$/g, "").split(":", 1)[0].replace(/\.+$/, ""));
  return names.some((n) => name === n || name.endsWith("." + n));
}

function asciiLower(text) {
  return text.replace(/[A-Z]+/g, (s) => s.toLowerCase());
}

/** Is this path segment a step up, as some server reads it? "..", and also
 * "..;param" (Tomcat, Jetty and Spring drop the parameter), ".." cut short by
 * a NUL, and dots and spaces after it, which some servers trim away. */
function climbs(segment) {
  for (const stop of [";", "\0"]) {
    const cut = segment.indexOf(stop);
    if (cut >= 0) segment = segment.slice(0, cut);
  }
  return segment.startsWith("..") && segment.replace(/[. ]/g, "") === "";
}

/** `path` is one of `prefixes` or below one, by whole segments, and never
 * when it climbs (see climbs) at any depth of encoding. */
function under(path, list) {
  if (!list.length) return false;
  const p = (path || "/").replace(/\/{2,}/g, "/");
  if (decode(p).replace(/\\/g, "/").split("/").some(climbs)) return false;
  return list.some((prefix) => p === prefix || p.startsWith(prefix + "/"));
}

/** Lower-case extension of the last path segment, without the dot. */
function extension(path) {
  const name = path.slice(path.lastIndexOf("/") + 1);
  return name.includes(".") ? name.slice(name.lastIndexOf(".") + 1).toLowerCase() : "";
}

/** Did a web page, not the person, make the browser send this request? */
function induced(h) {
  const site = py.strip(h.get("sec-fetch-site") || "").toLowerCase();
  if (site === "cross-site" || site === "same-site") return true;
  if (site === "same-origin") {
    return !["", "document", "empty", "websocket"].includes(py.strip(h.get("sec-fetch-dest") || "").toLowerCase());
  }
  if (site) return false;
  const host = py.strip(h.get("host") || "").toLowerCase();
  if (!host) return false;
  // Browsers send Origin with a form a page posts, also over plain HTTP where there are no Sec-Fetch-* headers
  // and the page can withhold the Referer: "null" from an opaque origin, else the page's own.
  const sent = py.strip(h.get("origin") || "").toLowerCase();
  if (sent === "null") return true;
  for (const header of [sent, h.get("referer") || ""]) {
    if (!header) continue;
    let origin;
    try {
      origin = py.netloc(py.strip(header));
    } catch {
      return false;
    }
    origin = origin.slice(origin.lastIndexOf("@") + 1).toLowerCase();
    if (origin && origin !== host) return true;
  }
  return false;
}

/** Did a page of this site send it: a link followed, a form, the site's own
 * script? Sec-Fetch-Site: same-origin, or without it a Referer from the same host. */
function ownPage(h) {
  const site = py.strip(h.get("sec-fetch-site") || "").toLowerCase();
  if (site) return site === "same-origin";
  const referer = h.get("referer") || "";
  const host = py.strip(h.get("host") || "").toLowerCase();
  if (!referer || !host) return false;
  let origin;
  try {
    origin = py.netloc(py.strip(referer));
  } catch {
    return false;
  }
  return origin.slice(origin.lastIndexOf("@") + 1).toLowerCase() === host;
}

/** The distinct query parameter names, decoded as the payload scan decodes
 * them, in the order they came: at most 64. */
function paramNames(query) {
  const names = [];
  const seen = new Set();
  for (const pair of query.split("&")) {
    if (!pair) continue;
    const eq = pair.indexOf("=");
    const name = decode(eq < 0 ? pair : pair.slice(0, eq));
    if (name && !seen.has(name)) {
      seen.add(name);
      names.push(name);
      if (names.length === 64) break;
    }
  }
  return names;
}

/** UNION/**\/SELECT with the comments turned into spaces; MySQL's
 * /*!50000 ... *\/ keeps its contents. Returns null when there is nothing to strip. */
function stripSqlComments(text) {
  if (!text.includes("/*")) return null;
  const out = [];
  let i = 0;
  for (;;) {
    const a = text.indexOf("/*", i);
    if (a < 0) {
      out.push(text.slice(i));
      break;
    }
    out.push(text.slice(i, a), " ");
    const b = text.indexOf("*/", a + 2);
    if (b < 0) break;
    if (text.startsWith("!", a + 2)) out.push(text.slice(a + 3, b).replace(/^[0-9]+/, ""), " ");
    i = b + 2;
  }
  return out.join("");
}

/** `text` with fullwidth characters as the ASCII ones they stand for, as an app reads them that brings text to one
 * form; but a run of nothing but the marks Chinese and Japanese prose is typed with, space ! ( ) , : ; ? ~, stays. */
function halfwidth(text) {
  return !/[\u3000\uff01-\uff5e]/.test(text) ? text : text.replace(/[\u3000\uff01-\uff5e]+/g, (run) => (!/[^\u3000\uff01\uff08\uff09\uff0c\uff1a\uff1b\uff1f\uff5e]/.test(run)
    ? run : run.replace(/[^]/g, (c) => (c === "\u3000" ? " " : String.fromCharCode(c.charCodeAt(0) - 0xfee0)))));
}

/** The decoded path, then each decoded query name and value, joined by NUL. With SQL comments in it, the same twice
 * more, the comments as spaces: taken over the whole (a comment can run from one value into the next), and in each
 * part alone (a slash-star in one value hides nothing of the next). With fullwidth characters in it, all of these
 * again with the ASCII they stand for. */
function urlTexts(path, query) {
  const parts = [decode(path)];
  for (const pair of query.split("&")) {
    if (!pair) continue;
    const eq = pair.indexOf("=");
    parts.push(decode(eq < 0 ? pair : pair.slice(0, eq)), decode(eq < 0 ? "" : pair.slice(eq + 1)));
  }
  const texts = new Set();
  for (const some of [parts, parts.map(halfwidth)]) {
    const text = some.join("\x00");
    if (texts.has(text)) break;                     // nothing fullwidth in it
    texts.add(text);
    const whole = stripSqlComments(text);
    if (whole !== null) texts.add(whole).add(some.map((part) => stripSqlComments(part) ?? part).join("\x00"));
  }
  return Array.from(texts);
}

module.exports = {
  decode, normPath, prefixes, hosts, hostUnder, under, extension, induced, ownPage, paramNames, stripSqlComments,
  urlTexts, halfwidth,
};
