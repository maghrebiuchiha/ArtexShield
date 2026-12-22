<?php
/**
 * artex-shield for any PHP site, run before every script by PHP's
 * auto_prepend_file. Nothing in the site changes.
 *
 *   php.ini, a .user.ini, or the PHP-FPM pool:
 *     auto_prepend_file = /opt/artex-shield/examples/prepend.php
 *     (PHP-FPM pool: php_admin_value[auto_prepend_file] = ...; Apache: php_value auto_prepend_file ...)
 *
 * Edit the settings below, or set them in the environment PHP runs with
 * (PHP-FPM passes it on with clear_env = no, or env[NAME] = value lines).
 * It starts in monitor mode: it logs what it would stop to the PHP error log
 * and stops nothing.
 *
 * It sees the requests PHP handles. With a front controller (Laravel,
 * Symfony, Drupal, most frameworks) that is every request; files the web
 * server serves itself never reach PHP, so their 404s are not counted.
 */
declare(strict_types=1);

if (PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg') {
    return;                                        // cron jobs and command-line tools are not requests
}

require_once __DIR__ . '/../artex-shield/autoload.php';

(static function (): void {
    $env = static fn (string $name): string => (string) (getenv("ARTEX_SHIELD_$name") ?: '');
    $list = static fn (string $name): array => array_values(array_filter(preg_split('/[\s,]+/', $env($name)) ?: []));
    $secret = $env('SECRET');                      // a long random string you keep: decides the decoys
    if ($secret !== '' && strlen($secret) < 16) {  // a short one lets anyone work the decoys out: none, and say so
        error_log('artex-shield: ARTEX_SHIELD_SECRET must be at least 16 bytes; the decoys are off until it is');
        $secret = '';
    }
    $on = static fn (string $name): bool => in_array($env($name), ['1', 'true', 'yes', 'on'], true);
    $settings = [
        'mode' => $env('MODE') ?: 'monitor',
        'trusted_proxies' => $list('TRUSTED_PROXIES'),     // your load balancer or CDN, if any
        'allow_cidrs' => $list('ALLOW_CIDRS'),
        'exempt_paths' => $list('EXEMPT_PATHS'),           // e.g. /healthz
        'client_check' => $on('CLIENT_CHECK'),
        // Repository dumpers, off unless ARTEX_SHIELD_GIT_DUMPER is on: two of the
        // .git/ files a dumper fetches first, within an hour, are a hard signal.
        'git_dumper_window' => $on('GIT_DUMPER') ? 3600.0 : 0.0,
        // Serialized and bytecode artifacts, off unless ARTEX_SHIELD_ARTIFACT_PROBES is on:
        // a 404 for *.pkl, *.pickle, *.joblib or __pycache__/*.pyc, or for a listing of
        // /backup/, /debug/ or /static/models/, is a hard signal. Where the site really
        // serves such files, list it in ARTEX_SHIELD_ARTIFACT_IGNORE_PREFIXES.
        'artifact_probes' => $on('ARTIFACT_PROBES'),
        'artifact_ignore_prefixes' => $list('ARTIFACT_IGNORE_PREFIXES'),     // e.g. /static/models
        // Archive-only tripwires, off unless ARTEX_SHIELD_ARCHIVE_PATHS lists paths that a
        // web archive captured and the site no longer has or links to (artex-shield
        // archive-tripwire makes one and says how): a request for one is a hard signal.
        'archive_paths' => $list('ARCHIVE_PATHS'),
        // Body inspection, off unless ARTEX_SHIELD_INSPECT_BODY is on: attack payloads in form,
        // multipart and JSON bodies, in their first ARTEX_SHIELD_INSPECT_BODY_LIMIT bytes (16384).
        // Where people write code or HTML on purpose, list the paths in
        // ARTEX_SHIELD_BODY_EXEMPT_PATHS or the fields in ARTEX_SHIELD_BODY_EXEMPT_FIELDS.
        'inspect_body' => $on('INSPECT_BODY'),
        'inspect_body_limit' => $env('INSPECT_BODY_LIMIT') === '' ? 16384 : (int) $env('INSPECT_BODY_LIMIT'),
        'body_exempt_paths' => $list('BODY_EXEMPT_PATHS'),         // e.g. /editor
        'body_exempt_fields' => $list('BODY_EXEMPT_FIELDS'),       // e.g. content
        // Encoding disguises, off unless ARTEX_SHIELD_ENCODING_PROBES is on: a form declared as
        // IBM037, IBM500 or UTF-16, or one request sent in three encodings by one client within
        // ten minutes, is a hard signal. Where the site really takes such forms, list its paths
        // in ARTEX_SHIELD_ENCODING_IGNORE_PREFIXES.
        'encoding_probes' => $on('ENCODING_PROBES'),
        'encoding_ignore_prefixes' => $list('ENCODING_IGNORE_PREFIXES'),     // e.g. /edi
        // Race bursts, off unless ARTEX_SHIELD_RACE_THRESHOLD is set, from 8 to 32 (10 is reasonable):
        // that many copies of one POST, PUT, PATCH or DELETE from one client within a fifth of a
        // second is a hard signal. Where many identical requests at once are normal, list the paths
        // in ARTEX_SHIELD_RACE_IGNORE_PREFIXES.
        'race_threshold' => (int) $env('RACE_THRESHOLD'),
        'race_ignore_prefixes' => $list('RACE_IGNORE_PREFIXES'),             // e.g. /graphql
        // Sweeps of AI endpoints, off unless ARTEX_SHIELD_AI_RECON_THRESHOLD is set, from 3 to 16 (5 is
        // reasonable): that many different chat, RAG and MCP paths the site does not have, of two kinds
        // or more, asked for by one client within ten minutes are a hard signal.
        'ai_recon_threshold' => (int) $env('AI_RECON_THRESHOLD'),
        // Cloud-credential misuse, off unless ARTEX_SHIELD_CLOUD_PROBES is on: a request
        // signed for AWS (Authorization: AWS4-HMAC-SHA256), carrying an X-Amz-* header,
        // or whose Host names an S3 endpoint (s3.<domain>, <bucket>.s3.<domain>) is a hard
        // signal. CloudFront's, SNS's and Firehose's own headers never count. Where the
        // site really takes such requests, list its paths in ARTEX_SHIELD_CLOUD_IGNORE_PREFIXES
        // and its host names (with the names under them) in ARTEX_SHIELD_CLOUD_IGNORE_HOSTS;
        // list the site's own name there too if it starts with s3. or holds .s3.
        'cloud_probes' => $on('CLOUD_PROBES'),
        'cloud_ignore_prefixes' => $list('CLOUD_IGNORE_PREFIXES'),           // e.g. /storage
        'cloud_ignore_hosts' => $list('CLOUD_IGNORE_HOSTS'),                 // e.g. s3.example.com
        // Decoys that look like the site, off unless ARTEX_SHIELD_DECOY_HEADERS is on: every
        // decoy is sent with the headers the site's own pages have (Server, X-Powered-By, a
        // request id, a content policy, cookies), as learned from them. Ids, nonces and
        // cookies are made up, never a visitor's, and cookies are for the decoy's path alone.
        'decoy_headers' => $on('DECOY_HEADERS'),
        // A tamper-evident log, off unless ARTEX_SHIELD_EVENT_CHAIN is on: each event line
        // carries the hash of the one before it (artex-shield verify-log checks them), or,
        // with ARTEX_SHIELD_EVENT_CHAIN_SECRET, an HMAC under that secret.
        'event_chain' => $on('EVENT_CHAIN'),
        'event_chain_secret' => $on('EVENT_CHAIN') ? $env('EVENT_CHAIN_SECRET') : '',
        // Each event, one JSON line in the PHP error log, as the WordPress plugin writes them;
        // with the chain on, the line as sealed.
        'on_event' => static fn (array $event, ?string $line = null) =>
            error_log('artex-shield: ' . ($line ?? ArtexShield\Shield::line($event))),
    ];
    if ($secret !== '') {
        $settings['canary_paths'] = ArtexShield\Decoys::canaries($secret);
        $settings['debug_build_paths'] = [ArtexShield\Decoys::debugBuild($secret)];
        $settings['honeytokens'] = ArtexShield\Decoys::honeytokens($secret);
        $settings['client_check_secret'] = hash_hmac('sha256', 'client-check', $secret);
        // The decoy .git/, off unless ARTEX_SHIELD_GIT_DECOY is on: /.git/ is answered
        // from a fake repository of plain text files with lure credentials in it.
        // The web server must hand /.git/ to PHP (to the front controller) for it.
        if ($on('GIT_DECOY')) {
            $settings['git_decoy_secret'] = $secret;
        }
        // The hidden-field tripwire, off unless ARTEX_SHIELD_TRIPWIRE is on: each client
        // gets a hidden field of its own in $_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD'], for
        // your forms to print. Browsers never send it back; the token in it, sent back
        // in any request, blocks the client. ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS (e.g.
        // /openapi.json) answers a fake API description whose key is such a token, and
        // ARTEX_SHIELD_TRIPWIRE_MCP_PATHS (e.g. /mcp) a fake MCP server, fixed JSON whose
        // one file holds one; the web server must hand those paths to PHP (to the front
        // controller) for it.
        if ($on('TRIPWIRE')) {
            $settings['tripwire_secret'] = hash_hmac('sha256', 'tripwire', $secret);
            $settings['tripwire_openapi_paths'] = $list('TRIPWIRE_OPENAPI_PATHS');
            $settings['tripwire_mcp_paths'] = $list('TRIPWIRE_MCP_PATHS');
        }
        // Decoy surfaces, off unless ARTEX_SHIELD_DECOY_SURFACES names them (admin, api,
        // backup): in enforce mode, a client the shield is stopping that asks for /admin,
        // /api/internal or /backup gets a fake staff console, internal API or backup
        // listing instead of the 403: plain pages and data holding tripwire tokens of its
        // own, sealed with the tripwire's secret. Visitors who are not stopped always get
        // the site. The web server must hand those paths to PHP (to the front controller).
        if ($list('DECOY_SURFACES')) {
            $settings['tripwire_secret'] = hash_hmac('sha256', 'tripwire', $secret);
            $settings['decoy_surfaces'] = $list('DECOY_SURFACES');
        }
        // Callback names, off unless ARTEX_SHIELD_CALLBACK_DOMAIN names a domain of
        // yours where nothing real lives (cb.example.com), with the tripwire or the
        // decoy surfaces on: the fake openapi.json, the fake MCP server's file and the
        // decoy configs then name hosts under it, one per client. Point the domain at `artex-shield callbacks serve`,
        // or log its DNS queries, to see who reaches one (see the README).
        if (isset($settings['tripwire_secret']) && $env('CALLBACK_DOMAIN') !== '') {
            $settings['callback_domain'] = $env('CALLBACK_DOMAIN');
        }
        // Campaign linking, off unless ARTEX_SHIELD_CAMPAIGN_WINDOW is a number of
        // seconds (86400 is reasonable), with the tripwire or the decoy surfaces on: a
        // token given to one address and sent back from another within that long
        // links the two, and every address linked is blocked.
        if (isset($settings['tripwire_secret']) && $env('CAMPAIGN_WINDOW') !== '') {
            $settings['campaign_window'] = is_numeric($env('CAMPAIGN_WINDOW')) ? (float) $env('CAMPAIGN_WINDOW') : -1.0;
        }
    }
    // Sequence linking, off unless ARTEX_SHIELD_SEQUENCE_WINDOW is a number of seconds
    // (3600 is reasonable): an address told ARTEX_SHIELD_SEQUENCE_LENGTH (default 6)
    // missing paths in a row, in the same order as one blocked within that long asked
    // for them, is carrying on its run. It is blocked, and the two are linked.
    if ($env('SEQUENCE_WINDOW') !== '') {
        $settings['sequence_window'] = is_numeric($env('SEQUENCE_WINDOW')) ? (float) $env('SEQUENCE_WINDOW') : -1.0;
    }
    if ($env('SEQUENCE_LENGTH') !== '') {
        $settings['sequence_length'] = is_numeric($env('SEQUENCE_LENGTH')) ? (int) $env('SEQUENCE_LENGTH') : 0;
    }
    // Lure credentials, off unless ARTEX_SHIELD_LURES is on: a different fake
    // login for each place you plant one (examples/decoys.php prints them), and
    // the fake config file, served here as plain text.
    $lures = $secret !== '' && $on('LURES') ? ArtexShield\Decoys::lures($secret) : null;
    if ($lures !== null) {
        $settings['lure_tokens'] = ArtexShield\Decoys::lureTokens($lures);
    }
    // Scores and blocks, shared by every PHP worker. Keep it out of the document root.
    $dir = $env('DATA_DIR') ?: sys_get_temp_dir() . '/artex-shield';
    try {
        $store = new ArtexShield\Store\FileStore($dir);
        $shield = new ArtexShield\Shield($settings, $store);
        ArtexShield\Guard::protect($shield);
        if ($lures !== null) {
            ArtexShield\Guard::serveText($env('LURE_CONFIG_PATH') ?: '/config/production.yml',
                ArtexShield\Decoys::lureConfig($lures), null, $shield);
        }
        if (random_int(1, 1000) === 1) {
            register_shutdown_function([$store, 'prune']);     // now and then, remove expired entries
        }
    } catch (Throwable $e) {
        // A bad setting or an unwritable directory must not take the site down.
        error_log('artex-shield: ' . $e->getMessage());
    }
})();
