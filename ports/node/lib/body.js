"use strict";
// What a request body says, as the app behind the shield would read it, for
// payload matching (inspectBody): the port of the Python reference's body.py.
// The charset is undone, then the escapes, then each field is read on its own
// and repeated ones joined as well. Nothing here throws on a broken or
// cut-off body: it reads what is there.
const { BODY_CHARSETS, EBCDIC } = require("./signatures");
const { decode } = require("./util");

const BLANK = " \t\r\n";
const ESCAPES = { b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
const HEX4 = /^[0-9A-Fa-f]{4}$/;
const LONE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

const blank = (c) => c === " " || c === "\t" || c === "\r" || c === "\n";
/** `s` without the characters of `chars` at its ends. A loop: /[ \t]+$/ rescans a run of spaces from each one. */
function strip(s, chars = BLANK) {
  let a = 0;
  let b = s.length;
  while (a < b && chars.includes(s[a])) a += 1;
  while (b > a && chars.includes(s[b - 1])) b -= 1;
  return s.slice(a, b);
}

/** `form-data; name="a"` as ["form-data", Map {name => "a"}]: names in lower
 * case, the first of a repeated one kept, a ";" inside quotes part of the value. */
function headerParams(value) {
  const cut = value.indexOf(";");
  const base = cut < 0 ? value : value.slice(0, cut);
  const rest = cut < 0 ? "" : value.slice(cut + 1);
  const n = rest.length;
  const params = new Map();
  let i = 0;
  while (i < n) {
    const eq = rest.indexOf("=", i);
    if (eq < 0) break;
    const semi = rest.lastIndexOf(";", eq);         // words with no value come before it
    if (semi >= i) i = semi + 1;
    const name = strip(rest.slice(i, eq)).toLowerCase();
    i = eq + 1;
    while (i < n && blank(rest[i])) i += 1;
    let text = "";
    let end;
    if (rest[i] === '"') {
      i += 1;
      const from = [];
      while (i < n && rest[i] !== '"') {
        if (rest[i] === "\\" && (rest[i + 1] === '"' || rest[i + 1] === "\\")) i += 1;
        from.push(rest[i]);
        i += 1;
      }
      text = from.join("");
      end = rest.indexOf(";", i);
    } else {
      end = rest.indexOf(";", i);
      text = strip(rest.slice(i, end < 0 ? n : end));
    }
    if (name && !params.has(name)) params.set(name, text);
    if (end < 0) break;
    i = end + 1;
  }
  return [strip(base).toLowerCase(), params];
}

function utf16(data, order) {
  const even = Buffer.from(data.subarray(0, data.length & ~1));       // a copy: swap16 works in place
  if (order === "be") even.swap16();
  return even.toString("utf16le").replace(LONE, "\ufffd") + (data.length & 1 ? "\ufffd" : "");
}

/** `data` as text: as UTF-8 always, and as the charset named, or UTF-16 told
 * by its byte order mark or a zero byte in the first two. */
function readings(data, charset) {
  const out = [data.toString("utf8")];
  const key = charset.toLowerCase().replace(/[^a-z0-9]/g, "");
  const name = Object.hasOwn(BODY_CHARSETS, key) ? BODY_CHARSETS[key] : "";
  if (Object.hasOwn(EBCDIC, name)) {
    const table = EBCDIC[name];
    out.push(Array.from(data, (b) => table[b]).join(""));
    return out;
  }
  const [a, b] = data;
  let orders;
  if (data.length >= 2 && ((a === 0xff && b === 0xfe) || (a === 0xfe && b === 0xff))) {
    orders = [a === 0xff ? "le" : "be"];
    data = data.subarray(2);
  } else if (name === "utf-16") orders = ["be", "le"];
  else if (name) orders = [name.slice(-2)];
  else if (data.length >= 2 && (a === 0) !== (b === 0)) orders = [a === 0 ? "be" : "le"];
  else return out;
  return out.concat(orders.map((order) => utf16(data, order)));
}

/** The string whose opening quote is before `i`, escapes undone, and where it ends. */
function jsonString(text, i) {
  const n = text.length;
  const out = [];
  let from = i;
  for (;;) {
    while (i < n && text[i] !== '"' && text[i] !== "\\") i += 1;
    out.push(text.slice(from, i));
    if (i >= n) return [out.join(""), n];
    if (text[i] === '"') return [out.join(""), i + 1];
    i += 1;
    if (i >= n) return [out.join(""), n];
    const c = String.fromCodePoint(text.codePointAt(i));
    i += c.length;
    if (c !== "u") {
      out.push(Object.hasOwn(ESCAPES, c) ? ESCAPES[c] : c);
    } else {
      const h = text.slice(i, i + 4);
      if (!HEX4.test(h)) {
        out.push("u");
      } else {
        let code = parseInt(h, 16);
        i += 4;
        if (code >= 0xd800 && code < 0xdc00 && text.startsWith("\\u", i) && HEX4.test(text.slice(i + 2, i + 6))) {
          const low = parseInt(text.slice(i + 2, i + 6), 16);
          if (low >= 0xdc00 && low < 0xe000) {
            code = 0x10000 + ((code - 0xd800) << 10) + low - 0xdc00;
            i += 6;
          }
        }
        out.push(code >= 0xd800 && code < 0xe000 ? "\ufffd" : String.fromCodePoint(code));
      }
    }
    from = i;
  }
}

/** Every key and string of a JSON text, each with the key it is under; what is under an exempt key left out. */
function json(text, exempt) {
  const out = [];
  const stack = [];                      // {object, inherited, key, skip} for each open { or [
  const structure = /["{}[\],]/g;
  for (let m = structure.exec(text); m !== null; m = structure.exec(text)) {
    const c = m[0];
    const top = stack[stack.length - 1];
    if (c === '"') {
      const [s, end] = jsonString(text, structure.lastIndex);
      structure.lastIndex = end;
      if (!top) {
        out.push(["", s]);
        continue;
      }
      if (top.object) {
        let j = end;
        while (j < text.length && blank(text[j])) j += 1;
        if (text[j] === ":") {
          top.key = s;
          top.skip = exempt(s);
          structure.lastIndex = j + 1;
          if (!top.inherited) out.push([s, s]);
          continue;
        }
      }
      if (!top.inherited && !top.skip) out.push([top.key, s]);
    } else if (c === "{" || c === "[") {
      stack.push({ object: c === "{", inherited: Boolean(top && (top.inherited || top.skip)), key: top ? top.key : "", skip: false });
    } else if (c === ",") {
      if (top && top.object) {
        top.key = "";
        top.skip = false;
      }
    } else {
      stack.pop();
    }
  }
  return out;
}

/** Fields and their values, for `joined`. */
function add(values, name, value) {
  const sent = values.get(name);
  if (sent) sent.push(value);
  else values.set(name, [value]);
}

/** Each field sent more than once, its values joined with commas, as ASP.NET hands them to the app. */
const joined = (values) => Array.from(values).filter(([, sent]) => sent.length > 1).map(([name, sent]) => [name, sent.join(",")]);

function form(text, exempt) {
  const out = [];
  const values = new Map();
  for (const pair of text.split("&")) {
    if (!pair) continue;
    const eq = pair.indexOf("=");
    const name = decode(eq < 0 ? pair : pair.slice(0, eq));
    out.push([name, name]);
    if (exempt(name)) continue;
    const value = decode(eq < 0 ? "" : pair.slice(eq + 1));
    out.push([name, value]);
    add(values, name, value);
  }
  return out.concat(joined(values));
}

/** The fields of a multipart form. Of an upload, its name alone. */
function multipart(data, boundary, exempt) {
  const out = [];
  const values = new Map();
  const delim = Buffer.from("--" + boundary, "latin1");
  const next = Buffer.concat([Buffer.from("\n"), delim]);
  let at = 0;
  if (!data.subarray(0, delim.length).equals(delim)) {
    at = data.indexOf(next) + 1;
    if (at === 0) return out;
  }
  for (;;) {
    const start = at + delim.length;
    if (data[start] === 0x2d && data[start + 1] === 0x2d) break;
    const after = data.indexOf(next, start);
    const part = data.subarray(start, after < 0 ? data.length : after);
    const lines = [];
    let value = null;
    let i = part.indexOf(10) + 1;
    while (i > 0) {
      const end = part.indexOf(10, i);
      if (end < 0) break;                        // the headers never end: cut off
      let stop = end;
      while (stop > i && part[stop - 1] === 13) stop -= 1;
      const line = part.toString("utf8", i, stop);
      i = end + 1;
      if (!line) {
        value = part.subarray(i);
        break;
      }
      if ((line[0] === " " || line[0] === "\t") && lines.length) lines[lines.length - 1].push(line);
      else lines.push([line]);
    }
    if (value !== null) {
      if (after >= 0 && value[value.length - 1] === 13) value = value.subarray(0, -1);
      const head = new Map();
      for (const pieces of lines) {
        const line = pieces.join("");
        const colon = line.indexOf(":");
        const key = strip(colon < 0 ? line : line.slice(0, colon)).toLowerCase();
        if (!head.has(key)) head.set(key, colon < 0 ? "" : line.slice(colon + 1));
      }
      const params = headerParams(head.get("content-disposition") || "")[1];
      const name = params.get("name") || "";
      out.push([name, name]);
      if (params.has("filename")) {
        out.push([name, params.get("filename")]);
      } else if (!exempt(name)) {
        const texts = readings(value, headerParams(head.get("content-type") || "")[1].get("charset") || "");
        for (const text of texts) out.push([name, text]);
        add(values, name, texts[texts.length - 1]);
      }
    }
    if (after < 0) break;
    at = after + 1;
  }
  return out.concat(joined(values));
}

/** `text` with its line breaks as spaces, but for the first when no space or
 * tab comes before it: `127.0.0.1` then a line `id -a` is an injection, a
 * message whose third line is `curl https://...` says what someone ran. */
function flat(text) {
  let at = text.search(/[\r\n]/);
  if (at < 0) return text;
  if (/[ \t]/.test(text.slice(0, at))) at = 0;
  else while (at < text.length && (text[at] === "\r" || text[at] === "\n")) at += 1;
  return text.slice(0, at) + text.slice(at).replace(/[\r\n]/g, " ");
}

/** The field's name for an event: 64 characters, printable ASCII. */
const fieldLabel = (name) => name.replace(/[^\x21-\x7e]/gu, ".").slice(0, 64);

/** Whether a field name is exempt: the whole of it, or any part between dots and brackets, whatever its case. */
function exempts(fields) {
  const names = new Set(fields.map((f) => f.toLowerCase()));
  if (!names.size) return () => false;
  return (name) => {
    const low = name.toLowerCase();
    return names.has(low) || low.split(/[[\].]/).some((part) => part && names.has(part));
  };
}

/** The texts in a form, multipart or JSON body, each with its field, in order. */
function entries(contentType, data, exempt) {
  const [base, params] = headerParams(contentType);
  let found = [];
  if (base === "multipart/form-data") {
    const boundary = params.get("boundary") || "";
    if (boundary) found = multipart(data, boundary, exempt);
  } else {
    const known = base.includes("json") ? "json" : base === "application/x-www-form-urlencoded" ? "form" : "";
    if (!known && base !== "" && base !== "text/plain") return found;
    for (const text of readings(data, params.get("charset") || "")) {
      let kind = known;
      if (!kind) {
        const bare = strip(text, BLANK + "\ufeff");
        kind = bare[0] === "{" || bare[0] === "[" ? "json" : bare.includes("=") && !/[ \t\r\n]/.test(bare) ? "form" : "";
      }
      if (kind) found = found.concat(kind === "json" ? json(text, exempt) : form(text, exempt));
    }
  }
  return found.filter(([, text]) => text).map(([name, text]) => [name, flat(text)]);
}

module.exports = { entries, exempts, fieldLabel };
