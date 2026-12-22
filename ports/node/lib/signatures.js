"use strict";
// The signature patterns, compiled from patterns.json: a copy of
// spec/patterns.json, which is generated from the Python reference's
// signatures.py. Every pattern runs on text a client chose, on every request,
// and test/cost.test.js times each one against hostile input.
const { compile } = require("./py");
const P = require("./patterns.json");

module.exports = {
  HARD_UA: P.hard_ua.map(([src, points, label]) => [compile(src), points, label]),
  SOFT_UA: P.soft_ua.map(([src, points, label]) => [compile(src), points, label]),
  ASSESSMENT_UA: compile(P.assessment_ua),
  BROWSER_UA: compile(P.browser_ua),
  CRAWLER_UA: compile(P.crawler_ua),
  SENSITIVE_PATHS: compile(P.sensitive_paths),
  MISSING_SENSITIVE: compile(P.missing_sensitive),
  RECON_PATHS: compile(P.recon_paths),
  SERIALIZED_ARTIFACT: compile(P.serialized_artifact),
  ARTIFACT_LISTING: compile(P.artifact_listing),
  TRIPWIRE_TOKEN: compile(P.tripwire_token),
  AWS_SIGNATURE: compile(P.aws_signature),
  S3_HOST: compile(P.s3_host),
  AMZ_HEADER_PREFIX: P.amz_header_prefix,
  AMZ_HEADER_SKIP: P.amz_header_skip,
  PAYLOADS: P.payloads.map(([src, label]) => [compile(src), label]),
  OOB: P.oob.map(([src, label]) => [compile(src), label]),
  BODY_CHARSETS: P.body_charsets,
  EBCDIC: P.ebcdic,
  ODD_METHODS: new Set(P.odd_methods),
  SOFT_METHODS: new Set(P.soft_methods),
  WORDLIST_PATHS: P.wordlist_paths,
  MATRIX_METHODS: P.matrix_methods,
  FRAMING_KINDS: new Set(P.framing_kinds),
  RACE_METHODS: new Set(P.race_methods),
  RELAY_HEADERS: new Set(P.relay_headers),
  OPENING_PROBE_PATHS: P.opening_probe_paths,
  AI_PATHS: P.ai_paths,
  SITE_HEADERS: P.site_headers,
  MCP_ANSWERS: new Map(Object.entries(P.mcp_answers)),
  TRACKING_PARAM_PREFIXES: P.tracking_param_prefixes,
  TRACKING_PARAMS: new Set(P.tracking_params),
  CACHE_BUSTER_PARAMS: new Set(P.cache_buster_params),
  CACHE_BUSTER_NAME: compile(P.cache_buster_name),
  SEARCH_PARAMS: new Set(P.search_params),
  SEARCH_PATH: compile(P.search_path),
};
