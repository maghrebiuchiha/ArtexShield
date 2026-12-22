<?php
/**
 * Settings, with the defaults and checks of the Python reference's Config,
 * under the same snake_case names. See spec/SPEC.md for what each means.
 */
declare(strict_types=1);

namespace ArtexShield;

final class Config
{
    public const DEFAULTS = [
        'mode' => 'monitor',
        'throttle_score' => 50.0,
        'block_score' => 100.0,
        'half_life' => 600.0,
        'block_ttl' => 3600.0,
        'max_block_ttl' => 86400.0,
        'retry_after' => 120,
        'ignored_throttle_points' => 5.0,
        'trusted_proxies' => [],
        'allow_cidrs' => [],
        'exempt_paths' => [],
        'engagements' => [],
        'canary_paths' => [],
        'debug_build_paths' => [],
        // Archive-only tripwires, off unless listed: paths a web archive captured
        // and your site no longer has or links to. Only someone reading the
        // archive's list of your URLs knows them, so a request for one is a hard
        // signal (decoy:archive-url, 100).
        'archive_paths' => [],
        'enum_404_threshold' => 15,
        'enum_window' => 60.0,
        'rate_limit' => 240,
        'rate_window' => 60.0,
        'script_rate_limit' => 960,      // the site's own scripts' requests per rate_window, counted apart; 0: with the rest
        'cadence_samples' => 30,
        'cadence_min_mean' => 0.15,
        'cadence_max_mean' => 2.0,
        'cadence_max_cv' => 0.35,
        'tls_header' => null,
        'tls_denylist' => [],
        'max_tracks' => 50000,
        'soft_cap' => null,
        'enum_ignore_prefixes' => [],
        'enum_ignore_extensions' => ['js', 'mjs', 'css', 'map', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'avif', 'ico',
            'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp3', 'mp4', 'webm'],
        'score_induced' => false,
        'induced_budget' => 60,          // induced misses per address per induced_window, each kind apart; 0: off
        'induced_window' => 600.0,
        'event_budget' => 100,           // repeatable events per address per half_life; 0: no limit
        'max_blocks' => 100000,
        'strike_memory' => 604800.0,
        'max_strike_memory' => 100000,
        'v6_escalate_after' => 0,
        'slow_enum_budget' => 60,
        'slow_enum_window' => 3600.0,
        'slow_enum_points' => 10.0,
        'wordlist_threshold' => 8,
        'wordlist_window' => 600.0,
        'method_matrix_threshold' => 4,
        'method_matrix_window' => 300.0,
        'param_guess_threshold' => 12,
        'param_guess_window' => 600.0,
        'opening_probe_window' => 10.0,
        'client_check' => false,
        'client_check_secret' => null,
        'client_check_path' => '/_artex/check',
        'client_check_cookie' => 'artex_check',
        'client_check_api_prefixes' => ['/api'],
        'client_check_grace' => 30.0,
        'client_check_ttl' => 86400.0,
        'client_check_points' => 20.0,
        'honeytokens' => [],
        'honeytoken_body_limit' => 65536,
        // Body inspection, off by default: attack payloads in form, multipart and JSON bodies, matched as those in the
        // URL are, in the first inspect_body_limit bytes. The body is read as the app would read it first: IBM037,
        // IBM500 and UTF-16 decoded, JSON escapes undone, repeated fields joined; the contents of uploaded files are
        // not looked at. The first kind of payload in a body scores 50 (body:sqli, body:xss, ...) and any other 0, so
        // one body never blocks on its own; body:field=<name> says where it was. Where people write code or HTML on
        // purpose, list the path in body_exempt_paths or the field in body_exempt_fields: the whole name, or any part
        // between dots and brackets, and any key above it in JSON.
        'inspect_body' => false,
        'inspect_body_limit' => 16384,
        'body_exempt_paths' => [],
        'body_exempt_fields' => [],
        // Encoding disguises, off by default: two hard signals, 60 points each. A form
        // (application/x-www-form-urlencoded or multipart/form-data) whose Content-Type declares the charset IBM037,
        // IBM500 or UTF-16 (encoding:form-ibm037, -ibm500, -utf-16): no browser sends one. And one request sent in
        // three different encodings by one client within ten minutes (encoding:variants), told by what its body says:
        // the charset, quoted or added Content-Type parameters, letters written as JSON escapes, odd multipart
        // headers. The first 16 KB of a body are read for it. A site that does take such forms lists where in
        // encoding_ignore_prefixes: neither counts there.
        'encoding_probes' => false,
        'encoding_ignore_prefixes' => [],
        // Race bursts, off unless set: how many times a client may send one and the same POST, PUT, PATCH or DELETE
        // within a fifth of a second before it counts as an attempt to win a race (behavior:race-burst, 40, hard). The
        // same means everything is: path, query, headers (cookies too) and body; one whose body is not seen whole, or
        // is 16 KB or longer, never counts. From 8 to 32: people clicking, clients trying again and uploads in
        // parallel stay well below that; 10 is a reasonable setting. One burst stops no one by itself, and what a page
        // of the site says it sent is soft evidence only. This sees a race; it does not prevent one: that takes
        // idempotency keys and locking in the app. Where many identical requests at once are normal, list the path in
        // race_ignore_prefixes.
        'race_threshold' => 0,
        'race_ignore_prefixes' => [],
        // Smuggling probes, off by default: requests that the server refused because two servers could read where they
        // end in two ways (Content-Length beside Transfer-Encoding, two lengths, a disguised header name). A web
        // server answers them before PHP runs, so this is for PHP application servers that can say so, with
        // Shield::malformed(). The first kind from a client is a soft signal, 20, however often it comes: a broken
        // client is always broken the same way. Each other kind within ten minutes of it is hard, 60. Nothing changes
        // in what is refused.
        'framing_probes' => false,
        // Sweeps of AI endpoints, off unless set: a client told 404 for this many different paths of an AI surface
        // (patterns.json's ai_paths, from ARTEX's traffic/ai_surface.go) within ten minutes scores 60, a hard signal,
        // when they are of at least two of its kinds (an LLM API, RAG, an MCP server) and at least two of them mean
        // nothing else. From 3 to 16; 5 is a reasonable setting. An LLM or MCP client set up with your address by
        // mistake asks for one kind; dead links to /documents or /collections are of no kind for sure. Paths the site
        // serves never count, nor those under enum_ignore_prefixes; those of the decoy MCP server do.
        'ai_recon_threshold' => 0,
        // Lure credentials with provenance (Decoys::lures, Decoys::lureTokens):
        // each planted value => the place it was planted. They are honeytokens
        // too; a request presenting one also gets `lure:<place>` among its hits.
        'lure_tokens' => [],
        // Serialized and bytecode artifact probes, off unless true. A 404 for a
        // pickle, a joblib bundle or a compiled module under __pycache__/ (*.pkl,
        // *.pickle, *.joblib, __pycache__/*.pyc) scores 60, and a 404 for a listing
        // of /backup/, /debug/ or /static/models/ (or of a directory below one)
        // scores 40, both hard. A site that really serves such files lists where in
        // artifact_ignore_prefixes: 404s there never count.
        'artifact_probes' => false,
        'artifact_ignore_prefixes' => [],
        // git-dumper and the like: two of /.git/ (git-dumper's listing check),
        // /.git/HEAD, /.git/config, /.git/index and anything under /.git/objects/
        // within this many seconds score 100, a hard signal, on the second request.
        // 0 is off; 3600 is a reasonable setting.
        'git_dumper_window' => 0.0,
        // An inert decoy .git/ (Decoys::gitDecoy), off unless set: requests for /.git
        // and under it are answered from a fake repository derived from this secret,
        // whatever the decision (Decision::$decoy, Shield::decoyReply). Its lures join
        // lure_tokens as git-config, git-repo and git-history.
        'git_decoy_secret' => null,
        // The hidden-field tripwire (Shield::tripwireField), off unless set: a
        // secret of 16 bytes or more. Each client is given tokens of its own,
        // plain text sealed with it, in a hidden form field a browser never
        // sends and in a fake openapi.json. A request carrying one anywhere (a
        // header, a cookie, the query, the path or the body) is blocked on the
        // spot, and its event says where the token was planted (tripwire:form
        // or tripwire:openapi) and, when it was given to another client, which
        // one (tripwire:issued-to=<address>). Bodies are read up to
        // honeytoken_body_limit bytes.
        'tripwire_secret' => null,
        // Paths where the shield answers with the fake openapi.json itself,
        // never the site: ones the site does not serve, such as /openapi.json.
        // Needs tripwire_secret.
        'tripwire_openapi_paths' => [],
        // Paths where the shield answers as a small MCP server, never the site: ones the site does not serve, such as
        // /mcp. Fixed JSON: it runs no tool and opens no file. The one file it shows holds a service key, the asking
        // client's own tripwire token, so whoever uses it is blocked (tripwire:mcp). Needs tripwire_secret; given to
        // and kept from the same clients as the fake openapi.json.
        'tripwire_mcp_paths' => [],
        // Cloud-credential misuse, off unless true: for a site that is no cloud
        // service. A request whose Authorization holds an AWS signature
        // (AWS4-HMAC-SHA256, AWS4-ECDSA-P256-SHA256, or the older "AWS <key
        // id>:<signature>"), that carries an X-Amz-* header, or whose Host names
        // an S3 endpoint (s3.<domain> or <bucket>.s3.<domain>) scores 60, a hard
        // signal, once however many of these it shows. The headers AWS sends to
        // ordinary sites never count: CloudFront's X-Amz-Cf-*, SNS's X-Amz-Sns-*
        // and Firehose's X-Amz-Firehose-*. A site that does take such requests
        // says where: cloud_ignore_prefixes (paths, and what is under them) and
        // cloud_ignore_hosts (host names, and the names under them).
        'cloud_probes' => false,
        'cloud_ignore_prefixes' => [],
        'cloud_ignore_hosts' => [],
        // Decoy surfaces (Shield::decoyReply), off unless listed: "admin" (a
        // staff sign-in at /admin/login and a console behind it), "api" (the
        // internal API at /api/internal that the fake openapi.json describes)
        // and "backup" (a listing at /backup/ and the files in it). Only
        // clients the shield is stopping see them, and only in enforce mode: a
        // request there that would be answered 403 or 429 gets the surface's
        // answer instead. They hold plain HTML, JSON, CSV and text, seeded with
        // tripwire tokens made for that client; a credential the shield
        // planted signs in, and what a signed-in client sends is logged. Needs
        // tripwire_secret.
        'decoy_surfaces' => [],
        // Callback names, off unless set: a domain of yours where nothing real
        // lives, such as cb.example.com. The fake openapi.json and the configs
        // among the decoy surfaces then name hosts under it, <token>.<domain>,
        // each a tripwire token of the client they were made for. A client that
        // later looks one up or connects to it is seen by the domain's DNS query
        // log or by the receiver (artex-shield callbacks, in the Python package),
        // which links it back to that client. Letters are lower-cased and
        // trailing dots dropped. Needs tripwire_secret.
        'callback_domain' => '',
        // Decoys that look like the site, off by default. ARTEX calls an answer a trap when its path was only seen where
        // a browser shows nothing and it lacks the headers the site's other answers carry (traffic/deception.go). With
        // this on, every decoy the shield answers carries them (patterns.json's site_headers, and cookies), learned
        // from what PHP answers: 16 answers, then again an hour later. Request ids, nonces and cookie values are never
        // copied: a decoy gets new ones of the same shape, and its cookies are for its own path alone, so they never
        // reach the site. The decoy surfaces set none of the site's.
        'decoy_headers' => false,
        // Campaign linking, off unless set: a number of seconds. A tripwire
        // token given to one client that comes back from another address
        // within this long of being given puts both in one campaign, and every
        // address in it is blocked, as long as the one that presented it.
        // Campaigns merge when an address in one presents a token of an address
        // in another; the older one keeps its name, c-<the address whose token
        // first linked it>. Up to 64 addresses a campaign; one is kept until
        // this long after its last link. Allowlisted addresses are never
        // linked, nor is a request a page induced. Needs tripwire_secret; 86400
        // is a reasonable setting.
        'campaign_window' => 0.0,
        // Sequence linking, off unless set: a number of seconds. Each client's
        // sequence is the paths it was told do not exist, in order (those the
        // enumeration sensor counts), and, while it is blocked in enforce mode,
        // those it asks for. When an address is blocked, the runs of
        // sequence_length paths in a row in its sequence are kept for this long,
        // and so is each run its sequence ends with as it goes on while blocked.
        // Another address told that sequence_length paths, one after another, do
        // not exist, in the same order as one kept, is carrying on where the
        // blocked one left off: it is blocked (sequence:continues=<the other>),
        // and both join one campaign. Pages the site serves are never in anyone's
        // sequence, so visitors browsing the same pages, in whatever order, are
        // never linked. 3600 is a reasonable setting. Needs no tripwire_secret.
        'sequence_window' => 0.0,
        // How many missing paths in a row must match, from 3 to 32: more is stricter.
        'sequence_length' => 6,
        // A tamper-evident event log, off unless set: each event also carries
        // chain (16 hex digits), seq (its place in it) and prev (the SHA-256 of
        // the event line before it, all zeros for the first), so changing,
        // adding or taking out a line breaks the chain from there.
        // `artex-shield verify-log` (the Python package) checks it. With
        // event_chain_secret, prev is an HMAC-SHA256 under that secret instead,
        // which only its holder can make or check. One chain for every PHP
        // worker sharing the store; on_event is then called with the event and
        // its line, which it must write as it is.
        'event_chain' => false,
        'event_chain_secret' => '',
        // Wiring, not behaviour: called with each event array.
        'on_event' => null,
    ];

    private const FLOATS = ['throttle_score', 'block_score', 'half_life', 'block_ttl', 'max_block_ttl', 'ignored_throttle_points',
        'enum_window', 'rate_window', 'cadence_min_mean', 'cadence_max_mean', 'cadence_max_cv', 'slow_enum_window',
        'slow_enum_points', 'wordlist_window', 'method_matrix_window',
        'param_guess_window', 'opening_probe_window', 'client_check_grace', 'client_check_ttl', 'client_check_points',
        'strike_memory', 'git_dumper_window', 'campaign_window', 'induced_window', 'sequence_window'];
    private const INTS = ['retry_after', 'enum_404_threshold', 'rate_limit', 'cadence_samples', 'max_tracks', 'max_blocks',
        'v6_escalate_after', 'slow_enum_budget', 'wordlist_threshold', 'method_matrix_threshold',
        'param_guess_threshold', 'honeytoken_body_limit', 'inspect_body_limit', 'race_threshold', 'ai_recon_threshold',
        'max_strike_memory', 'induced_budget', 'script_rate_limit', 'event_budget', 'sequence_length'];

    /** A complete, checked config. Throws \InvalidArgumentException on anything the reference refuses. */
    public static function make(array $options = []): array
    {
        $unknown = array_diff(array_keys($options), array_keys(self::DEFAULTS));
        if ($unknown) {
            throw new \InvalidArgumentException('unknown settings: ' . implode(', ', $unknown));
        }
        $c = array_merge(self::DEFAULTS, $options);
        foreach (self::FLOATS as $k) {
            if (!is_int($c[$k]) && !is_float($c[$k])) {
                throw new \InvalidArgumentException("$k must be a number");
            }
            $c[$k] = (float) $c[$k];
        }
        foreach (self::INTS as $k) {
            if (!is_int($c[$k]) && !(is_float($c[$k]) && floor($c[$k]) === $c[$k])) {
                throw new \InvalidArgumentException("$k must be a whole number");
            }
            $c[$k] = (int) $c[$k];
        }
        if ($c['mode'] !== 'monitor' && $c['mode'] !== 'enforce') {
            throw new \InvalidArgumentException("mode must be 'monitor' or 'enforce'");
        }
        foreach (['rate_limit' => 1, 'cadence_samples' => 2, 'enum_404_threshold' => 1, 'max_tracks' => 1, 'max_blocks' => 1,
                     'max_strike_memory' => 1,
                     'v6_escalate_after' => 0, 'slow_enum_budget' => 0, 'wordlist_threshold' => 0, 'induced_budget' => 0,
                     'script_rate_limit' => 0, 'event_budget' => 0,
                     'method_matrix_threshold' => 0, 'param_guess_threshold' => 0] as $name => $least) {
            if ($c[$name] < $least) {
                throw new \InvalidArgumentException("$name must be at least $least");
            }
        }
        if ($c['v6_escalate_after'] === 1) {
            throw new \InvalidArgumentException('v6_escalate_after must be 0 (off) or at least 2');
        }
        if ($c['method_matrix_threshold'] === 1) {
            throw new \InvalidArgumentException('method_matrix_threshold must be 0 (off) or at least 2');
        }
        if ($c['param_guess_threshold'] === 1 || $c['param_guess_threshold'] > 64) {
            throw new \InvalidArgumentException('param_guess_threshold must be 0 (off) or from 2 to 64');
        }
        if (!($c['opening_probe_window'] >= 0)) {
            throw new \InvalidArgumentException('opening_probe_window must be 0 (off) or positive');
        }
        if (!($c['git_dumper_window'] >= 0)) {
            throw new \InvalidArgumentException('git_dumper_window must be 0 (off) or positive');
        }
        if (!($c['campaign_window'] >= 0)) {
            throw new \InvalidArgumentException('campaign_window must be 0 (off) or positive');
        }
        if (!($c['sequence_window'] >= 0)) {
            throw new \InvalidArgumentException('sequence_window must be 0 (off) or positive');
        }
        if ($c['sequence_length'] < 3 || $c['sequence_length'] > 32) {
            throw new \InvalidArgumentException('sequence_length must be from 3 to 32');
        }
        if (!($c['strike_memory'] >= 0)) {
            throw new \InvalidArgumentException('strike_memory must be 0 or more');
        }
        foreach (['half_life', 'rate_window', 'enum_window', 'slow_enum_window', 'block_ttl', 'wordlist_window',
                     'method_matrix_window', 'param_guess_window', 'induced_window'] as $name) {
            if (!($c[$name] > 0)) {
                throw new \InvalidArgumentException("$name must be positive");
            }
        }
        $c['exempt_paths'] = Util::prefixes($c['exempt_paths'], 'exempt_paths');
        $c['enum_ignore_prefixes'] = Util::prefixes($c['enum_ignore_prefixes'], 'enum_ignore_prefixes');
        $c['artifact_ignore_prefixes'] = Util::prefixes($c['artifact_ignore_prefixes'], 'artifact_ignore_prefixes');
        $c['cloud_ignore_prefixes'] = Util::prefixes($c['cloud_ignore_prefixes'], 'cloud_ignore_prefixes');
        $c['encoding_ignore_prefixes'] = Util::prefixes($c['encoding_ignore_prefixes'], 'encoding_ignore_prefixes');
        $c['race_ignore_prefixes'] = Util::prefixes($c['race_ignore_prefixes'], 'race_ignore_prefixes');
        if ($c['race_threshold'] !== 0 && ($c['race_threshold'] < 8 || $c['race_threshold'] > 32)) {
            throw new \InvalidArgumentException('race_threshold must be 0 (off) or from 8 to 32: fewer can be a person '
                . 'clicking or a client trying again');
        }
        if ($c['ai_recon_threshold'] !== 0 && ($c['ai_recon_threshold'] < 3 || $c['ai_recon_threshold'] > 16)) {
            throw new \InvalidArgumentException('ai_recon_threshold must be 0 (off) or from 3 to 16: fewer can be a '
                . 'client set up with the wrong address');
        }
        $c['cloud_ignore_hosts'] = Util::hosts($c['cloud_ignore_hosts'], 'cloud_ignore_hosts');
        if (is_string($c['honeytokens'])) {
            throw new \InvalidArgumentException('honeytokens must be a list of values, not one string');
        }
        if (isset($c['honeytokens']['api_keys'])) {
            $c['honeytokens'] = Decoys::watched($c['honeytokens']);   // straight from Decoys::honeytokens()
        }
        $c['lure_tokens'] = self::lures($c['lure_tokens']);
        $git = $c['git_decoy_secret'];
        if ($git !== null && !is_string($git)) {
            throw new \InvalidArgumentException('git_decoy_secret must be a string');
        }
        if ($git !== null && $git !== '') {         // the decoy repository's lures, unless the same value is given
            $c['lure_tokens'] += Decoys::lureTokens(Decoys::lures($git, Decoys::GIT_DECOY_PLACES));
        }
        $tripwire = $c['tripwire_secret'];
        if ($tripwire !== null && !is_string($tripwire)) {
            throw new \InvalidArgumentException('tripwire_secret must be a string');
        }
        if ($tripwire !== null && $tripwire !== '' && strlen($tripwire) < 16) {
            throw new \InvalidArgumentException('tripwire_secret must be at least 16 bytes: tokens sealed with a short one could be forged');
        }
        $c['tripwire_openapi_paths'] = Util::prefixes($c['tripwire_openapi_paths'], 'tripwire_openapi_paths');
        if ($c['tripwire_openapi_paths'] && ($tripwire === null || $tripwire === '')) {
            throw new \InvalidArgumentException('tripwire_openapi_paths needs tripwire_secret');
        }
        $c['tripwire_mcp_paths'] = Util::prefixes($c['tripwire_mcp_paths'], 'tripwire_mcp_paths');
        if ($c['tripwire_mcp_paths'] && ($tripwire === null || $tripwire === '')) {
            throw new \InvalidArgumentException('tripwire_mcp_paths needs tripwire_secret');
        }
        if (is_string($c['decoy_surfaces'])) {
            throw new \InvalidArgumentException('decoy_surfaces must be a list of names (admin, api, backup), not one string');
        }
        $c['decoy_surfaces'] = array_values((array) $c['decoy_surfaces']);
        foreach ($c['decoy_surfaces'] as $name) {
            if (!in_array($name, Decoys::SURFACES, true)) {
                throw new \InvalidArgumentException('decoy_surfaces: ' . var_export($name, true) . ' is not one of '
                    . implode(', ', Decoys::SURFACES));
            }
        }
        if ($c['decoy_surfaces'] && ($tripwire === null || $tripwire === '')) {
            throw new \InvalidArgumentException('decoy_surfaces needs tripwire_secret: the credentials they hand out are tripwire tokens');
        }
        if (!is_string($c['callback_domain'])) {
            throw new \InvalidArgumentException('callback_domain must be a domain name, such as cb.example.com');
        }
        $c['callback_domain'] = Decoys::callbackDomain($c['callback_domain']);
        if ($c['callback_domain'] !== '' && ($tripwire === null || $tripwire === '')) {
            throw new \InvalidArgumentException('callback_domain needs tripwire_secret: the names it makes hold tripwire tokens');
        }
        if ($c['campaign_window'] && ($tripwire === null || $tripwire === '')) {
            throw new \InvalidArgumentException('campaign_window needs tripwire_secret: campaigns are linked by tripwire tokens');
        }
        if (!is_bool($c['event_chain']) || !is_string($c['event_chain_secret'])) {
            throw new \InvalidArgumentException('event_chain must be true or false, and event_chain_secret a string');
        }
        if ($c['event_chain_secret'] !== '' && !$c['event_chain']) {
            throw new \InvalidArgumentException('event_chain_secret needs event_chain');
        }
        $c['honeytokens'] = array_values(array_unique(array_map('strval',
            array_merge((array) $c['honeytokens'], array_keys($c['lure_tokens'])))));
        foreach ($c['honeytokens'] as $token) {
            if (Py::length($token) < 12 || Py::hasSpace($token)) {
                throw new \InvalidArgumentException('honeytoken ' . Py::slice($token, 4) . '... must be at least 12 characters '
                    . 'with no whitespace: anything shorter could turn up in ordinary requests');
            }
        }
        if ($c['honeytoken_body_limit'] < 0) {
            throw new \InvalidArgumentException('honeytoken_body_limit must not be negative');
        }
        if ($c['inspect_body_limit'] < 1) {
            throw new \InvalidArgumentException('inspect_body_limit must be at least 1');
        }
        $c['body_exempt_paths'] = Util::prefixes($c['body_exempt_paths'], 'body_exempt_paths');
        if (is_string($c['body_exempt_fields'])) {
            throw new \InvalidArgumentException('body_exempt_fields must be a list, not one string');
        }
        $c['body_exempt_fields'] = array_values((array) $c['body_exempt_fields']);
        foreach ($c['body_exempt_fields'] as $name) {
            if (!is_string($name) || trim($name) === '') {
                throw new \InvalidArgumentException("body_exempt_fields: each must be a field's name");
            }
        }
        $c['client_check_api_prefixes'] = Util::prefixes($c['client_check_api_prefixes'], 'client_check_api_prefixes');
        Util::prefixes([$c['client_check_path']], 'client_check_path');
        if (!is_string($c['client_check_cookie']) || !preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $c['client_check_cookie'])) {
            throw new \InvalidArgumentException('client_check_cookie must be 1 to 64 letters, digits, - or _');
        }
        foreach (['client_check_ttl', 'client_check_points'] as $name) {
            if (!($c[$name] > 0)) {
                throw new \InvalidArgumentException("$name must be positive");
            }
        }
        if ($c['client_check_grace'] < 0) {
            throw new \InvalidArgumentException('client_check_grace must not be negative');
        }
        if (!($c['throttle_score'] > 0 && $c['throttle_score'] <= $c['block_score'])) {
            throw new \InvalidArgumentException('need 0 < throttle_score <= block_score');
        }
        $c['soft_cap'] = $c['soft_cap'] === null ? 0.8 * $c['throttle_score'] : (float) $c['soft_cap'];
        if (!($c['soft_cap'] >= 0 && $c['soft_cap'] < $c['throttle_score'])) {
            throw new \InvalidArgumentException('need 0 <= soft_cap < throttle_score');
        }
        foreach (['trusted_proxies', 'allow_cidrs', 'canary_paths', 'debug_build_paths', 'archive_paths', 'tls_denylist',
                     'enum_ignore_extensions'] as $name) {
            if (is_string($c[$name])) {
                throw new \InvalidArgumentException("$name must be a list, not one string");
            }
            $c[$name] = array_values((array) $c[$name]);
        }
        Util::prefixes($c['archive_paths'], 'archive_paths');      // checked as paths; matched as they are
        $c['engagements'] = array_map(static function ($e): array {
            if (!is_array($e) || !isset($e['reference'], $e['cidrs'], $e['start'], $e['end'])) {
                throw new \InvalidArgumentException('an engagement needs reference, cidrs, start and end');
            }
            return ['reference' => (string) $e['reference'], 'cidrs' => array_values((array) $e['cidrs']),
                'start' => self::seconds($e['start']), 'end' => self::seconds($e['end'])];
        }, array_values((array) $c['engagements']));
        return $c;
    }

    /** Unix seconds from a number, a DateTimeInterface, or an ISO time with a timezone. */
    private static function seconds(mixed $v): float
    {
        if (is_int($v) || is_float($v)) {
            return (float) $v;
        }
        if ($v instanceof \DateTimeInterface) {
            return (float) $v->format('U.u');
        }
        if (is_string($v) && preg_match('/(?:Z|[+-]\d\d:?\d\d)$/i', trim($v))) {
            $t = strtotime($v);
            if ($t !== false) {
                return (float) $t;
            }
        }
        throw new \InvalidArgumentException('engagement times must be Unix seconds, a DateTime, or an ISO time with a timezone');
    }

    /** lure_tokens as token => place: a map, not a list or one string, with every place a lure name. */
    private static function lures(mixed $value): array
    {
        if (!is_array($value) || ($value && array_is_list($value))) {
            throw new \InvalidArgumentException('lure_tokens must map each planted value to its place (Decoys::lureTokens(...))');
        }
        $out = [];
        foreach ($value as $token => $place) {
            if (!is_string($place) || !preg_match(Decoys::LURE_NAME, $place)) {
                throw new \InvalidArgumentException('lure place ' . json_encode($place)
                    . ': lower-case letters, digits and hyphens, up to 32');
            }
            $out[(string) $token] = $place;
        }
        return $out;
    }
}
