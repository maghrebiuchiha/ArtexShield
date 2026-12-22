<?php
/**
 * The WordPress plugin's own code: its request path under PHP's built-in
 * server, in front of the stand-in site in tests/wp/, and its settings
 * handling in the CLI.
 *
 *   php tests/plugin.php
 */
declare(strict_types=1);

require __DIR__ . '/check.php';
require_once dirname(__DIR__) . '/artex-shield/autoload.php';

const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
const BROWSER = ['User-Agent' => CHROME, 'Accept' => 'text/html', 'Accept-Language' => 'en-GB'];
const SCANNER = ['User-Agent' => 'sqlmap/1.8.4#stable'];
const SECRET = 'plugin-test-secret-0123456789';

$tmp = sys_get_temp_dir() . '/artex-plugin-test-' . getmypid();
@mkdir($tmp, 0700, true);
$optionsFile = "$tmp/options.json";
$content = "$tmp/wp-content";
@mkdir($content);
putenv("ARTEX_TEST_OPTIONS=$optionsFile");
putenv("ARTEX_TEST_CONTENT=$content");

/** Settings for the next requests, and a clean slate of scores and blocks. */
function site(array $settings = [], array $options = []): void
{
    global $optionsFile, $content;
    // The decoys are off on a new install; most checks here run with them on, as a site that turned them on.
    file_put_contents($optionsFile, json_encode(['artex_shield_settings' => $settings + ['secret' => SECRET, 'decoys' => true,
        'honeytokens' => true]] + $options));
    exec('rm -rf ' . escapeshellarg("$content/artex-shield-data"));
}

$probe = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) explode(':', stream_socket_get_name($probe, false))[1];
fclose($probe);
$server = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", __DIR__ . '/wp/index.php'], [1 => ['file', "$tmp/server.log", 'a'],
    2 => ['file', "$tmp/server.log", 'a']], $pipes, null, ['ARTEX_TEST_OPTIONS' => $optionsFile, 'ARTEX_TEST_CONTENT' => $content]);
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(50000);
}

/** One HTTP/1.1 request over a fresh connection: [status, headers (lower-case), body]. */
function http(string $method, string $path, array $headers = BROWSER, string $body = '', bool $chunked = false): array
{
    global $port;
    $sock = stream_socket_client("tcp://127.0.0.1:$port", $errno, $error, 5);
    $head = "$method $path HTTP/1.1\r\nHost: " . ($headers['Host'] ?? 'shop.example') . "\r\nConnection: close\r\n";
    foreach ($headers as $k => $v) {
        if ($k !== 'Host') {
            $head .= "$k: $v\r\n";
        }
    }
    if ($chunked) {
        $head .= "Transfer-Encoding: chunked\r\n";
        $body = dechex(strlen($body)) . "\r\n$body\r\n0\r\n\r\n";
    } elseif ($body !== '' || in_array($method, ['POST', 'PUT'], true)) {
        $head .= 'Content-Length: ' . strlen($body) . "\r\n";
    }
    fwrite($sock, "$head\r\n$body");
    $raw = stream_get_contents($sock);
    fclose($sock);
    [$top, $rest] = array_pad(explode("\r\n\r\n", (string) $raw, 2), 2, '');
    $lines = explode("\r\n", $top);
    $status = (int) (explode(' ', $lines[0])[1] ?? 0);
    $hs = [];
    foreach (array_slice($lines, 1) as $line) {
        [$k, $v] = array_pad(explode(':', $line, 2), 2, '');
        $hs[strtolower(trim($k))][] = trim($v);
    }
    return [$status, $hs, $rest];
}

check('monitor mode, the default, lets a scanner through and keeps the event', function () use ($content) {
    site();
    same(200, http('GET', '/', SCANNER)[0]);
    $events = glob("$content/artex-shield-data/*.php") ?: [];
    truthy(count($events) > 2, 'state was written');
    $log = implode('', array_map('file_get_contents', $events));
    truthy(str_contains($log, '"action":"block"') && str_contains($log, 'tool:sqlmap'), 'the block is in the recent events');
});

check('enforce mode blocks a scanner before the site, and its address stays blocked', function () {
    site(['mode' => 'enforce']);
    [$status, $headers, $body] = http('GET', '/', SCANNER);
    same(403, $status);
    truthy(str_starts_with($body, 'Request blocked. Reference: '), $body);
    same(['no-store'], $headers['cache-control'] ?? null);
    same(403, http('GET', '/')[0]);
});

check('a stopped HEAD request gets no body', function () {
    site(['mode' => 'enforce']);
    [$status, , $body] = http('HEAD', '/', SCANNER);
    same([403, ''], [$status, $body]);
});

check('a payload is throttled with Retry-After', function () {
    site(['mode' => 'enforce']);
    [$status, $headers] = http('GET', '/search?q=%3Cscript%3Ealert(1)%3C/script%3E');
    same(429, $status);
    truthy((int) ($headers['retry-after'][0] ?? 0) >= 120, 'Retry-After');
});

check('404s the site answers build a score', function () {
    site(['mode' => 'enforce']);
    same(404, http('GET', '/old-site-backup.sql')[0]);
    same(429, http('GET', '/')[0]);                       // 60 points for asking for a missing dump
});

check('the decoys are planted, and a canary blocks', function () {
    site(['mode' => 'enforce', 'client_check' => true]);
    [, , $robots] = http('GET', '/robots.txt');
    truthy(str_contains($robots, "Disallow: /wp-admin/\n") && preg_match('~Disallow: (/api/v1/internal/audit-[0-9a-f]{10})~', $robots, $m), $robots);
    [, , $page] = http('GET', '/');
    foreach (['rel="nofollow" tabindex="-1"', 'var __legacyApi', 'var __stagingConfig', 'TODO(ops): remove before release',
                 '<script src="/_artex/check.js" async></script>'] as $planted) {
        truthy(str_contains($page, $planted), $planted);
    }
    same(403, http('GET', $m[1])[0]);
    // The decoy debug build: in robots.txt, a comment and the script, and fetching it blocks.
    truthy(preg_match('~Disallow: (/downloads/agent-[0-9.]+-win64-debug-[0-9a-f]{8}\.zip)~', $robots, $b) === 1,
        $robots);
    truthy(str_contains($page, \ArtexShield\Decoys::debugBuildHtml($b[1])), 'the HTML comment');
    truthy(str_contains($page, "var __debugBuild = \"{$b[1]}\";"), 'the script constant');
    site(['mode' => 'enforce']);
    same(403, http('GET', $b[1])[0]);
});

check('a new install plants no decoys until they are turned on', function () {
    same(false, ArtexShield\WordPress\Plugin::DEFAULTS['decoys']);
    same(false, ArtexShield\WordPress\Plugin::DEFAULTS['honeytokens']);
});

check('decoys off plants nothing', function () {
    site(['decoys' => false]);
    [, , $page] = http('GET', '/');
    truthy(!str_contains($page, '__stagingConfig') && !str_contains($page, 'nofollow'), $page);
});

check('lures are off unless turned on; on, each place has its own and the event names it', function () use ($content) {
    site(['mode' => 'enforce']);
    [, , $robots] = http('GET', '/robots.txt');
    [, , $page] = http('GET', '/');
    truthy(!str_contains($robots, 'Staging mirror') && !str_contains($page, '__opsConfig'), 'off by default');
    same(404, http('GET', '/config/production.yml')[0]);
    $lures = ArtexShield\Decoys::lures(SECRET);
    same(200, http('POST', '/wp-login.php', BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'],
        http_build_query(['log' => 'x', 'pwd' => $lures['robots-txt']['password']]))[0]);   // not watched while off

    site(['mode' => 'enforce', 'lures' => true]);
    [, , $robots] = http('GET', '/robots.txt');
    truthy(str_contains($robots, ArtexShield\Decoys::lureRobots($lures)) && str_contains($robots, "Disallow: /wp-admin/\n"), $robots);
    [, , $page] = http('GET', '/');
    truthy(str_contains($page, ArtexShield\Decoys::lureHtml($lures)), 'the comment');
    truthy(str_contains($page, ArtexShield\Decoys::lureJs($lures, '__opsConfig')), 'the script');
    [$status, $headers, $yml] = http('GET', '/config/production.yml');
    same([200, ['text/plain; charset=utf-8'], ArtexShield\Decoys::lureConfig($lures)], [$status, $headers['content-type'], $yml]);
    same([200, ''], array_values(array_intersect_key(http('HEAD', '/config/production.yml'), [0 => 1, 2 => 1])));
    same(404, http('POST', '/config/production.yml', BROWSER, 'x')[0]);              // served to GET and HEAD only
    foreach (['robots-txt' => 'pwd', 'fake-config' => 'pwd', 'js-bundle' => 'key', 'html-comment' => 'key'] as $place => $field) {
        site(['mode' => 'enforce', 'lures' => true]);
        $value = $field === 'pwd' ? $lures[$place]['password'] : $lures[$place]['api_key'];
        [$status, , $body] = http('POST', '/wp-login.php', BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'],
            http_build_query(['log' => $lures[$place]['user'], $field => $value]));
        same(403, $status, $body);
        $log = implode('', array_map('file_get_contents', glob("$content/artex-shield-data/*.php") ?: []));
        truthy(str_contains($log, '"lure:' . $place . '"'), "the event names $place");
    }
});

check('repository dumpers and the decoy .git/ are off unless turned on; on, a dumper takes the decoy home', function () use ($content) {
    $log = static fn (): string => implode('', array_map('file_get_contents', glob("$content/artex-shield-data/*.php") ?: []));
    site(['mode' => 'enforce']);
    [$status, , $body] = http('GET', '/.git/HEAD');
    truthy($status !== 200 && !str_contains($body, 'refs/heads'), "off by default: $status");
    truthy(!str_contains($log(), 'git-dumper'), 'and nothing named git-dumper');

    site(['mode' => 'enforce', 'git_dumper' => true, 'git_decoy' => true]);
    $decoy = ArtexShield\Decoys::gitDecoy(SECRET);
    $object = array_keys($decoy['files'])[0];
    // git-dumper's order: HEAD, the directory (blocked here), then the rest, all from the decoy, never the site.
    foreach (['HEAD' => 200, '' => 404, 'config' => 200, 'index' => 200, $object => 200, 'info/refs' => 404] as $rel => $want) {
        [$status, $headers, $body] = http('GET', "/.git/$rel");
        same([$want, $want === 200 ? $decoy['files'][$rel] : "Not found\n"], [$status, $body], "/.git/$rel");
        same([false, ['no-store']], [isset($headers['retry-after']), $headers['cache-control'] ?? null], "/.git/$rel");
    }
    same([200, ''], array_values(array_intersect_key(http('HEAD', '/.git/config'), [0 => 1, 2 => 1])));
    same([405, ['GET, HEAD']], [($r = http('POST', '/.git/config', BROWSER, 'x'))[0], $r[1]['allow'] ?? null]);
    same(403, http('GET', '/')[0], 'the dumper is blocked from the site');
    truthy(str_contains($log(), '"behavior:git-dumper"'), 'the event names git-dumper');

    site(['mode' => 'enforce', 'git_decoy' => true]);         // the git-config lure, presented: blocked, and named
    $lure = $decoy['lures']['git-config'];
    same(403, http('POST', '/wp-login.php', BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'],
        http_build_query(['log' => $lure['user'], 'pwd' => $lure['password']]))[0]);
    truthy(str_contains($log(), '"lure:git-config"'), 'the event says where it was harvested');
});

check('artifact probes are off unless turned on; on, a hunt for pickles is stopped, except where the site serves them', function () use ($content) {
    $log = static fn (): string => implode('', array_map('file_get_contents', glob("$content/artex-shield-data/*.php") ?: []));
    site(['mode' => 'enforce']);
    foreach (['/backup/', '/backup/session_store.pkl', '/static/models/', '/app/__pycache__/views.cpython-312.pyc'] as $path) {
        same(404, http('GET', $path)[0], $path);
    }
    same(200, http('GET', '/')[0], 'off by default');
    site(['mode' => 'enforce', 'artifacts' => true, 'artifact_ignore_prefixes' => ['/static/models']]);
    same(404, http('GET', '/static/models/churn_model.joblib')[0]);           // where the site serves them: never counted
    same(200, http('GET', '/')[0]);
    same(404, http('GET', '/backup/session_store.pkl')[0]);                     // 60
    same(429, http('GET', '/')[0]);
    truthy(str_contains($log(), '"recon:serialized-artifact"'), 'the event names it');
    site(['mode' => 'enforce', 'artifacts' => true]);                           // a fresh start
    same(404, http('GET', '/backup/')[0]);                                      // 40
    same(404, http('GET', '/debug/')[0]);                                       // 40, and 25 as a recon path
    same(403, http('GET', '/')[0]);
    truthy(str_contains($log(), '"recon:artifact-listing"'), 'the event names it');
});

check("cloud probes are off unless turned on; on, an S3 client is stopped, except where the site takes it and at its own address", function () use ($content) {
    $log = static fn (): string => implode('', array_map('file_get_contents', glob("$content/artex-shield-data/*.php") ?: []));
    // What boto3 sends for ListBuckets with an endpoint_url pointed at the site.
    $s3 = ['User-Agent' => 'Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.8.0 lang/python#3.12.3 Botocore/1.35.36',
        'Authorization' => 'AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY000001/20261204/us-east-1/s3/aws4_request, '
            . 'SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=' . str_repeat('5d', 32),
        'X-Amz-Date' => '20261204T101500Z',
        'X-Amz-Content-SHA256' => 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'];
    site(['mode' => 'enforce']);
    same(200, http('GET', '/', ['Host' => 'backups.s3.example.org'] + $s3)[0], 'off by default');
    site(['mode' => 'enforce', 'cloud' => true, 'cloud_ignore_prefixes' => ['/echo'], 'cloud_ignore_hosts' => ['s3.media.example']]);
    same(200, http('GET', '/', BROWSER + ['X-Amz-Cf-Id' => 'f2Cp9yXwQ-HnvZ8kTq1mL0aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2u=='])[0],
        "CloudFront's own header never counts");
    same(200, http('POST', '/echo', $s3)[0], 'a path where the site takes such requests');
    same(200, http('GET', '/', ['Host' => 'files.s3.media.example'] + BROWSER)[0], 'a host the site serves');
    same(429, http('GET', '/', ['Host' => 'backups.s3.example.org'] + $s3)[0]);      // 60, however many signs
    same(429, http('GET', '/')[0]);
    $logged = $log();
    foreach (['cloud:aws-signature', 'cloud:amz-header', 'cloud:s3-host'] as $label) {
        truthy(str_contains($logged, "\"$label\""), "the event names $label");
    }
    truthy(!str_contains($logged, 'AKIAEXAMPLEKEY000001'), 'the access key ID is not logged');
    // A site whose own address looks like an S3 endpoint: every visitor sends it.
    site(['mode' => 'enforce', 'cloud' => true], ['home' => 'https://s3.shop.example', 'siteurl' => 'https://wp.s3.shop.example']);
    same(200, http('GET', '/', ['Host' => 'S3.shop.example'] + BROWSER)[0], "the site's own address never counts");
    same(200, http('GET', '/wp-login.php', ['Host' => 'wp.s3.shop.example'] + BROWSER)[0], 'nor does the WordPress address');
    same(429, http('GET', '/', ['Host' => 's3.example.org'] + BROWSER)[0], 'another one does');
});

check("the tripwire is off unless turned on; on, wp-login.php's forms carry a field of the visitor's own, and it blocks", function () use ($content) {
    $log = static fn (): string => implode('', array_map('file_get_contents', glob("$content/artex-shield-data/*.php") ?: []));
    $post = BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'];
    site(['mode' => 'enforce', 'tripwire_openapi_paths' => ['/openapi.json']]);
    truthy(!str_contains(http('GET', '/wp-login.php')[2], 'type="hidden"'), 'off by default: no field');
    same(404, http('GET', '/openapi.json')[0], 'and no openapi.json, even with paths set');
    site(['mode' => 'enforce', 'tripwire' => true, 'tripwire_openapi_paths' => ['/openapi.json']]);
    $wire = hash_hmac('sha256', 'tripwire', SECRET);
    foreach (['', '?action=register', '?action=lostpassword'] as $query) {
        [$status, $headers, $page] = http('GET', "/wp-login.php$query");
        truthy(preg_match('~<input type="hidden" name="__state" value="([0-9a-f]{44})" form="__state-sync" disabled>\n'
            . '<input type="submit"~', $page, $m) === 1, "/wp-login.php$query: $page");
        same(['form', '127.0.0.1'], [ArtexShield\Decoys::readTripwire($wire, $m[1])['place'] ?? null,
            ArtexShield\Decoys::readTripwire($wire, $m[1])['client'] ?? null]);
    }
    [, , $page] = http('GET', '/my-account');                  // a theme's own form, with the plugin's action in it
    truthy(str_contains($page, '<form id="account"><input type="hidden" name="__state" value="'), $page);
    same(200, http('POST', '/wp-login.php', $post, 'log=ann&pwd=hunter2&wp-submit=Log+In')[0], 'a browser leaves the field out');
    same(403, http('POST', '/wp-login.php', $post, "log=ann&pwd=x&__state=$m[1]&wp-submit=Log+In")[0], 'an agent sends it back');
    same(403, http('GET', '/')[0], 'and stays blocked');
    truthy(str_contains($log(), '"decoy:tripwire-body"') && str_contains($log(), '"tripwire:form"'), 'the event names the form');
    site(['mode' => 'enforce', 'tripwire' => true, 'tripwire_openapi_paths' => ['/openapi.json']]);    // a fresh start
    [$status, $headers, $json] = http('GET', '/openapi.json');
    same([200, ['application/json'], ['no-store']], [$status, $headers['content-type'] ?? null, $headers['cache-control'] ?? null]);
    truthy(preg_match('~"svc_([0-9a-f]{44})"~', $json, $key) === 1, $json);
    same(200, http('GET', '/')[0], 'fetching it is not counted');
    same(403, http('GET', '/wp-json/wp/v2/users', BROWSER + ['Authorization' => "Bearer svc_$key[1]"])[0], 'its key is');
    truthy(str_contains($log(), '"decoy:tripwire-header"') && str_contains($log(), '"tripwire:openapi"'), 'the event names it');
});

check('the fake MCP server is the tripwire\'s, and a sweep of AI paths is hard, each off unless turned on', function () use ($content) {
    $log = static fn (): string => implode('', array_map('file_get_contents', glob("$content/artex-shield-data/*.php") ?: []));
    $call = static fn (string $method): array => http('POST', '/mcp', BROWSER + ['Content-Type' => 'application/json'],
        '{"jsonrpc":"2.0","id":1,"method":"' . $method . '"}');
    $sweep = static function (): void {
        foreach (['/v1/chat/completions', '/api/chat', '/api/mcp', '/rag', '/embeddings'] as $path) {
            same(404, http('GET', $path)[0], $path);
        }
    };
    site(['mode' => 'enforce', 'tripwire_mcp_paths' => ['/mcp']]);
    same(404, $call('initialize')[0], 'off with the tripwire');
    $sweep();
    same(200, http('GET', '/')[0], 'and no sweep counts');
    site(['mode' => 'enforce', 'tripwire' => true, 'tripwire_mcp_paths' => ['/mcp']]);
    [$status, $headers, $json] = $call('resources/read');
    same([200, ['application/json']], [$status, $headers['content-type'] ?? null]);
    truthy(preg_match('~service_key: svc_([0-9a-f]{44})\\\\n~', $json, $key) === 1, $json);
    same(405, http('GET', '/mcp')[0]);
    same(200, http('GET', '/')[0], 'reading it is not counted');
    same(403, http('GET', '/wp-json/wp/v2/users', BROWSER + ['Authorization' => "Bearer svc_$key[1]"])[0], 'its key is');
    truthy(str_contains($log(), '"tripwire:mcp"'), 'the event names it');
    site(['mode' => 'enforce', 'ai_recon' => true]);
    $sweep();
    same(429, http('GET', '/')[0], 'the fifth throttles');
    truthy(str_contains($log(), '"recon:ai-endpoints"'), 'and says why');
});

check('the decoys carry the headers of the site\'s own pages when told to, and no visitor\'s cookie', function () {
    $worn = static function (string $path): array {
        $h = http('GET', $path)[1];
        return [$h['x-request-id'][0] ?? '', $h['content-security-policy'][0] ?? '', $h['set-cookie'] ?? []];
    };
    $on = ['mode' => 'enforce', 'tripwire' => true, 'tripwire_openapi_paths' => ['/openapi.json'], 'lures' => true];
    site($on);
    http('GET', '/shop');
    same(['', '', []], $worn('/openapi.json'), 'off by default');
    site($on + ['decoy_headers' => true]);
    same(['', '', []], $worn('/openapi.json'), 'nothing to learn from yet');
    [$id, $policy, $cookies] = $worn('/shop');
    foreach (['/openapi.json', '/config/production.yml'] as $path) {
        [$fresh, $same, $own] = $worn($path);
        truthy(preg_match('/^[0-9a-f]{16}$/', $fresh) === 1 && $fresh !== $id, "$path: $fresh");
        same($policy, $same);
        same(2, count($own), implode(' | ', $own));
        truthy(preg_match('~^shop_session=([a-z0-9]{19}); Path=' . $path . '; HttpOnly$~', $own[0], $m) === 1
            && !str_contains($cookies[0], $m[1]), $own[0]);
        truthy(preg_match("~^theme=[a-z]{4}; Path=$path$~", $own[1]) === 1, $own[1]);
    }
});

check('decoy surfaces are off unless turned on; on, a stopped client explores a fake console, API and backups', function () use ($content) {
    $log = static fn (): string => implode('', array_map('file_get_contents', glob("$content/artex-shield-data/*.php") ?: []));
    $post = BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'];
    site(['mode' => 'enforce']);
    same(403, http('GET', '/', SCANNER)[0]);
    same(403, http('GET', '/backup/')[0], 'off by default: the 403');
    site(['mode' => 'enforce', 'decoy_surfaces' => true]);
    same(404, http('GET', '/backup/')[0], 'a visitor who is not stopped gets the site');
    same(403, http('GET', '/', SCANNER)[0]);
    [$status, $headers] = http('GET', '/backup');
    same([301, ['/backup/']], [$status, $headers['location'] ?? null]);
    [$status, , $listing] = http('GET', '/backup/');
    same(200, $status);
    truthy(str_contains($listing, '<a href="app.env.bak">app.env.bak</a>'), $listing);
    [$status, $headers, $env] = http('GET', '/backup/app.env.bak');
    same([200, ['text/plain; charset=utf-8']], [$status, $headers['content-type'] ?? null]);
    truthy(preg_match('~BREAKGLASS_PASSWORD=([0-9a-f]{44})~', $env, $m) === 1, $env);
    $wire = ArtexShield\Decoys::readTripwire(hash_hmac('sha256', 'tripwire', SECRET), $m[1]);
    same(['backup', '127.0.0.1'], [$wire['place'] ?? null, $wire['client'] ?? null]);
    [$status, $headers] = http('POST', '/admin/login', $post, "username=ops-breakglass&password={$m[1]}");
    same([303, ['/admin/']], [$status, $headers['location'] ?? null]);
    $cookie = explode(';', $headers['set-cookie'][0] ?? '')[0];
    [$status, $headers, $page] = http('GET', '/admin/', BROWSER + ['Cookie' => $cookie]);
    same([200, ["default-src 'none'; form-action 'self'; frame-ancestors 'none'"]],
        [$status, $headers['content-security-policy'] ?? null]);
    truthy(str_contains($page, 'Signed in as ops-breakglass.'), $page);
    same(303, http('POST', '/admin/users', $post + ['Cookie' => $cookie], 'username=backdoor&role=admin')[0]);
    truthy(str_contains($log(), 'username=backdoor&role=admin'), 'what it did in the console is logged');
    same([401, ''], array_values(array_intersect_key(http('HEAD', '/api/internal/users'), [0 => 1, 2 => 1])));
});

check('a login with a planted password is blocked before the site', function () {
    site(['mode' => 'enforce']);
    $tokens = ArtexShield\Decoys::honeytokens(SECRET);
    $form = http_build_query(['log' => 'admin-legacy', 'pwd' => $tokens['passwords'][1]]);
    [$status, , $body] = http('POST', '/wp-login.php', BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'], $form);
    same(403, $status, $body);
});

check('a planted key in a chunked JSON body, and in a multipart form, is blocked', function () {
    site(['mode' => 'enforce']);
    $tokens = ArtexShield\Decoys::honeytokens(SECRET);
    same(403, http('POST', '/echo', BROWSER + ['Content-Type' => 'application/json'], json_encode(['k' => $tokens['api_keys'][0]]), true)[0]);
    site(['mode' => 'enforce']);
    $form = "--b\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\n{$tokens['api_keys'][1]}\r\n--b--\r\n";
    same(403, http('POST', '/echo', BROWSER + ['Content-Type' => 'multipart/form-data; boundary=b'], $form)[0]);
});

check('request bodies: off unless turned on; on, a payload is stopped in a form, JSON and multipart, but not in the editor', function () {
    $sqli = "1' OR '1'='1";
    $code = "<script>track();</script>";
    $multi = static fn (string $name, string $value): array => [['Content-Type' => 'multipart/form-data; boundary="b"'],
        "--b\r\nContent-Disposition: form-data; name=\"$name\"\r\n\r\n$value\r\n--b--\r\n"];
    $form = ['Content-Type' => 'application/x-www-form-urlencoded'];
    $json = ['Content-Type' => 'application/json'];
    $ask = static fn (array $kind, string $body): int => http('POST', '/echo', BROWSER + $kind, $body)[0];
    site(['mode' => 'enforce']);
    same(200, $ask($form, http_build_query(['id' => $sqli])), 'off');
    foreach ([[$form, http_build_query(['id' => $sqli])], [$json, json_encode(['a' => [['id' => $sqli]]])], $multi('meta[id]', $sqli),
                 [['Content-Type' => 'application/x-www-form-urlencoded; charset=utf-16le'],
                     implode("\0", str_split(http_build_query(['id' => $sqli]))) . "\0"]] as [$kind, $body]) {
        site(['mode' => 'enforce', 'inspect_body' => true]);
        same(429, $ask($kind, $body), $body);
    }
    site(['mode' => 'enforce', 'inspect_body' => true]);
    same(200, $ask($form, http_build_query(['post_title' => "It's here", 'content' => $code])), 'the editor');
    same(200, $ask(...$multi('content', $code)));
    same(200, $ask($json, json_encode(['content' => ['raw' => $code]])));
    same(429, $ask($form, http_build_query(['author' => $code])), 'any other field');
});

check('encoding disguises: a form in another charset, or one request in three encodings, is stopped', function () {
    $form = 'application/x-www-form-urlencoded';
    $body = 'user=sam&pass=x';
    $utf16 = implode("\0", str_split($body)) . "\0";
    $ask = static fn (string $kind, string $body): int => http('POST', '/echo', BROWSER + ['Content-Type' => $kind], $body)[0];
    site(['mode' => 'enforce']);
    same(200, $ask("$form; charset=utf-16le", $utf16), 'off');
    site(['mode' => 'enforce', 'encodings' => true]);
    same([429, 403], [$ask("$form; charset=utf-16le", $utf16), $ask("$form; charset=utf-16le", $utf16)]);
    site(['mode' => 'enforce', 'encodings' => true]);
    same([200, 200, 429], [$ask($form, $body), $ask("$form; charset=\"utf-8\"", $body), $ask("$form; x-ark=1", $body)]);
    site(['mode' => 'enforce', 'encodings' => true]);
    $multi = "--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nsam\r\n--b--\r\n";       // PHP parses it first
    same([200, 200, 429], [$ask('multipart/form-data; boundary=b', $multi), $ask('multipart/form-data; boundary="b"', $multi),
        $ask('multipart/form-data; boundary=b; x-ark=1', $multi)]);
    site(['mode' => 'enforce', 'encodings' => true, 'encoding_ignore_prefixes' => ['/echo']]);
    same([200, 200], [$ask("$form; charset=utf-16le", $utf16), $ask("$form; charset=utf-16le", $utf16)], 'a path that takes them');
});

check('race bursts: copies of one request at once are counted by when they came, and stopped in the end', function () {
    $form = BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded', 'Cookie' => 'session=0a1b2c'];
    $race = static function (int $n, array $headers, ?callable $body = null): array {
        global $port;
        $sockets = [];
        for ($i = 0; $i < $n; $i++) {                       // as ARTEX does: everything but the last byte, then all of those
            $sent = $body === null ? 'coupon=WELCOME10' : $body($i);
            $head = "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: " . strlen($sent) . "\r\n";
            foreach ($headers as $k => $v) {
                $head .= "$k: $v\r\n";
            }
            $sockets[$i] = stream_socket_client("tcp://127.0.0.1:$port", $errno, $error, 5);
            fwrite($sockets[$i], "$head\r\n" . substr($sent, 0, -1));
            $last[$i] = substr($sent, -1);
        }
        foreach ($sockets as $i => $socket) {
            fwrite($socket, $last[$i]);
        }
        return array_count_values(array_map(static function ($socket): int {
            $status = (int) explode(' ', (string) fgets($socket))[1];
            fclose($socket);
            return $status;
        }, $sockets));
    };
    site(['mode' => 'enforce']);
    same([200 => 32], $race(32, $form), 'off');
    site(['mode' => 'enforce', 'races' => true]);
    $got = $race(32, $form);
    truthy(($got[200] ?? 0) <= 19 && array_sum($got) === 32 && isset($got[403]), json_encode($got));
    site(['mode' => 'enforce', 'races' => true]);
    same([200 => 32], $race(32, $form, static fn (int $i): string => sprintf('item=%03d', $i)), 'different requests');
    // Uploads in parallel, their files the same size: PHP has taken the files out, so the body is not seen whole.
    $multi = ['Content-Type' => 'multipart/form-data; boundary=b'] + $form;
    same([200 => 32], $race(32, $multi, static fn (int $i): string => "--b\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n1"
        . "\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"p\"\r\n\r\n" . str_repeat(chr(65 + $i), 99) . "\r\n--b--\r\n"));
    site(['mode' => 'enforce', 'races' => true, 'race_ignore_prefixes' => ['/echo']]);
    same([200 => 32], $race(32, $form), 'a path where it is normal');
});

check('the site still reads every body whole', function () {
    site(['mode' => 'enforce']);
    foreach ([1, 70000, 300000] as $size) {
        $blob = random_bytes($size);
        [$status, , $body] = http('POST', '/echo', BROWSER + ['Content-Type' => 'application/octet-stream'], $blob);
        same([200, $size, hash('sha256', $blob)], [$status, json_decode($body, true)['input'] ?? null, json_decode($body, true)['sha'] ?? null]);
    }
    [, , $body] = http('POST', '/echo', BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'], 'a=1&b=2');
    same(2, json_decode($body, true)['post']);
});

check("the client check's script and endpoint are answered by the plugin", function () {
    site(['client_check' => true]);
    [$status, $headers, $body] = http('GET', '/_artex/check.js');
    same([200, ['text/javascript; charset=utf-8']], [$status, $headers['content-type'] ?? null]);
    truthy(str_contains($body, '"/_artex/check"'), $body);
    [$status, $headers] = http('GET', '/_artex/check?v=1&f=0');
    same(204, $status);
    truthy((bool) preg_match('/^artex_check=1\.\d+\.0\.[\w-]{22}; Path=\/; Max-Age=86400; HttpOnly; SameSite=Lax$/', $headers['set-cookie'][0] ?? ''),
        $headers['set-cookie'][0] ?? 'no cookie');
});

check('X-Forwarded-For is believed only from a trusted proxy', function () {
    site(['mode' => 'enforce', 'trusted_proxies' => ['127.0.0.1/32']]);
    same(403, http('GET', '/', SCANNER + ['X-Forwarded-For' => '203.0.113.7'])[0]);
    same(403, http('GET', '/', BROWSER + ['X-Forwarded-For' => '203.0.113.7'])[0]);
    same(200, http('GET', '/', BROWSER + ['X-Forwarded-For' => '198.51.100.9'])[0]);
    site(['mode' => 'enforce']);
    same(403, http('GET', '/', SCANNER + ['X-Forwarded-For' => '203.0.113.7'])[0]);
    same(403, http('GET', '/', BROWSER + ['X-Forwarded-For' => '198.51.100.9'])[0]);   // it was 127.0.0.1 all along
});

check('allowlisted addresses and exempt paths are never scored', function () {
    site(['mode' => 'enforce', 'exempt_paths' => ['/healthz']]);
    same(404, http('GET', '/healthz', SCANNER)[0]);
    site(['mode' => 'enforce', 'allow_cidrs' => ['127.0.0.0/8']]);
    same(200, http('GET', '/', SCANNER)[0]);
});

check('a broken setting leaves the site up', function () {
    site(['mode' => 'enforce', 'trusted_proxies' => ['not-a-network']]);
    same(200, http('GET', '/', SCANNER)[0]);
});

check('callback names: off without a callback domain; with one, the decoy configs name hosts of the visitor\'s own', function () {
    $wires = hash_hmac('sha256', 'tripwire', SECRET);
    site(['mode' => 'enforce', 'decoy_surfaces' => true]);
    same(403, http('GET', '/', SCANNER)[0]);
    $env = http('GET', '/backup/app.env.bak')[2];
    truthy(!str_contains($env, 'DEPLOY_WEBHOOK_URL') && !str_contains($env, 'REPLICA'), $env);
    site(['mode' => 'enforce', 'decoy_surfaces' => true, 'tripwire_openapi_paths' => ['/openapi.json'],
        'callback_domain' => 'cb.example.net']);
    same(404, http('GET', '/openapi.json')[0], 'the openapi.json is the tripwire\'s: off with it');
    same(403, http('GET', '/', SCANNER)[0]);
    $env = http('GET', '/backup/app.env.bak')[2];
    truthy(preg_match('~^DEPLOY_WEBHOOK_URL=https://([0-9a-f]{44})\.cb\.example\.net/hooks/deploy$~m', $env, $m) === 1, $env);
    $wire = ArtexShield\Decoys::readTripwire($wires, $m[1]);
    same(['backup', '127.0.0.1'], [$wire['place'] ?? null, $wire['client'] ?? null]);
    site(['mode' => 'enforce', 'tripwire' => true, 'tripwire_openapi_paths' => ['/openapi.json'],
        'callback_domain' => 'cb.example.net']);
    $doc = json_decode(http('GET', '/openapi.json')[2], true);
    truthy(preg_match('~^https://([0-9a-f]{44})\.cb\.example\.net/api/internal$~', $doc['servers'][1]['url'] ?? '', $m) === 1,
        json_encode($doc['servers'] ?? null));
    same('openapi', ArtexShield\Decoys::readTripwire($wires, $m[1])['place'] ?? null);
});

check('campaigns: off unless turned on with the tripwire; on, a token sent back from another address blocks both', function () {
    $other = ArtexShield\Decoys::tripwireToken(hash_hmac('sha256', 'tripwire', SECRET), 'form', '198.51.100.150', time());
    $replay = BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded', 'X-Forwarded-For' => '203.0.113.151'];
    $reader = BROWSER + ['X-Forwarded-For' => '198.51.100.150'];
    site(['mode' => 'enforce', 'tripwire' => true, 'trusted_proxies' => ['127.0.0.1/32']]);
    same(403, http('POST', '/wp-login.php', $replay, "log=a&__state=$other")[0], 'the replay is blocked');
    same(200, http('GET', '/', $reader)[0], 'off: the address it was given to is not');
    site(['mode' => 'enforce', 'tripwire' => true, 'campaigns' => true, 'trusted_proxies' => ['127.0.0.1/32']]);
    same(403, http('POST', '/wp-login.php', $replay, "log=a&__state=$other")[0]);
    same(403, http('GET', '/', $reader)[0], 'on: that address is blocked too');
});

check('archive paths: off unless listed; listed, a request for one blocks the address', function () {
    $from = BROWSER + ['X-Forwarded-For' => '203.0.113.175'];
    site(['mode' => 'enforce', 'trusted_proxies' => ['127.0.0.1/32']]);
    same(404, http('GET', '/legacy/admin-0123456789/login', $from)[0], 'off: an ordinary missing page');
    site(['mode' => 'enforce', 'archive_paths' => ['/legacy/admin-0123456789/login'], 'trusted_proxies' => ['127.0.0.1/32']]);
    same(403, http('GET', '/legacy/admin-0123456789/login', $from)[0]);
    same(403, http('GET', '/', $from)[0], 'and the address stays blocked');
});

check('sequences: off unless turned on; on, an address going on with a blocked one\'s missing paths is blocked', function () {
    $first = BROWSER + ['X-Forwarded-For' => '203.0.113.171'];
    $next = BROWSER + ['X-Forwarded-For' => '198.51.100.172'];
    $run = function () use ($first, $next): array {
        foreach (range(0, 5) as $i) {
            same(404, http('GET', "/old/w$i", $first)[0]);
        }
        same(403, http('GET', '/', SCANNER + ['X-Forwarded-For' => '203.0.113.171'])[0]);
        foreach (range(6, 11) as $i) {
            same(403, http('GET', "/old/w$i", $first)[0]);                 // turned away, and still asking
        }
        $got = [];
        foreach (range(6, 12) as $i) {
            $got[] = http('GET', "/old/w$i", $next)[0];
        }
        return $got;
    };
    site(['mode' => 'enforce', 'trusted_proxies' => ['127.0.0.1/32']]);
    same([404, 404, 404, 404, 404, 404, 404], $run(), 'off: the next address goes on');
    site(['mode' => 'enforce', 'sequences' => true, 'trusted_proxies' => ['127.0.0.1/32']]);
    same([404, 404, 404, 404, 404, 404, 403], $run(), 'on: blocked after six in a row');
});

check('a tamper-evident log: off unless turned on; on, each event line names the hash of the one before', function () {
    global $tmp;
    $lines = function (callable $make) use ($tmp): array {
        clearstatcache();
        $from = filesize("$tmp/server.log");
        $make();
        clearstatcache();
        $text = (string) file_get_contents("$tmp/server.log", false, null, $from);
        preg_match_all('~artex-shield: (\{.*\})$~m', $text, $m);
        return $m[1];
    };
    $scan = function (): void {
        foreach (['203.0.113.161', '203.0.113.162', '198.51.100.163'] as $addr) {
            same(403, http('GET', '/', SCANNER + ['X-Forwarded-For' => $addr])[0]);
        }
    };
    site(['mode' => 'enforce', 'trusted_proxies' => ['127.0.0.1/32']]);
    $plain = $lines($scan);
    same([3, false], [count($plain), isset(json_decode($plain[0], true)['chain'])]);
    site(['mode' => 'enforce', 'trusted_proxies' => ['127.0.0.1/32'], 'event_chain' => true]);
    $chained = $lines($scan);
    same(3, count($chained));
    $prev = ArtexShield\Chain::ZERO;
    foreach ($chained as $k => $line) {                                    // each request is a worker of its own
        $e = json_decode($line, true);
        same([$k, $prev, json_decode($chained[0], true)['chain']], [$e['seq'], $e['prev'], $e['chain']]);
        $prev = ArtexShield\Chain::link($line);
    }
});

// ---- settings, in the CLI ----------------------------------------------------------
require __DIR__ . '/wp/stubs.php';
require dirname(__DIR__) . '/artex-shield/artex-shield.php';

check('the settings page keeps what is valid and refuses the rest', function () {
    site(['mode' => 'monitor', 'trusted_proxies' => ['10.0.0.0/8']]);
    $GLOBALS['__settings_errors'] = [];
    $out = ArtexShield\WordPress\Admin::sanitize(['mode' => 'enforce', 'secret' => 'short', 'decoys' => '1',
        'trusted_proxies' => "10.0.0.0/8\nnot-a-network", 'allow_cidrs' => "192.0.2.0/24  # monitoring\n\n2001:db8::/32",
        'exempt_paths' => "/healthz\n/status/", 'artifact_ignore_prefixes' => "/static/models/\n/ml", 'store' => 'files',
        'tripwire' => '1', 'tripwire_openapi_paths' => "/openapi.json\n/api/v2/swagger.json",
        'tripwire_mcp_paths' => "/mcp/\n/api/mcp", 'ai_recon' => '1', 'decoy_headers' => '1',
        'cloud' => '1', 'cloud_ignore_prefixes' => "/storage/\n/api/sigv4", 'cloud_ignore_hosts' => "S3.Media.Example.\nlocalhost",
        'decoy_surfaces' => '1', 'callback_domain' => ' CB.Example.NET. ', 'campaigns' => '1', 'sequences' => '1',
        'event_chain' => '1', 'archive_paths' => "/legacy/admin-0123456789/login\n/old/staff/",
        'inspect_body' => '1', 'body_exempt_fields' => "content\n my_code # ours", 'body_exempt_paths' => "/editor/",
        'encodings' => '1', 'encoding_ignore_prefixes' => "/edi/",
        'races' => '1', 'race_ignore_prefixes' => "/graphql\n/wp-json/batch/"]);
    same('enforce', $out['mode']);
    same(SECRET, $out['secret']);                                  // too short: kept
    same(['10.0.0.0/8'], $out['trusted_proxies']);                 // one bad line: the old list kept
    same(['192.0.2.0/24', '2001:db8::/32'], $out['allow_cidrs']);
    same(['/healthz', '/status'], $out['exempt_paths']);
    same(['/static/models', '/ml'], $out['artifact_ignore_prefixes']);
    same(['/openapi.json', '/api/v2/swagger.json'], $out['tripwire_openapi_paths']);
    same([true, ['/mcp', '/api/mcp'], true], [$out['ai_recon'], $out['tripwire_mcp_paths'], $out['decoy_headers']]);
    same(['/storage', '/api/sigv4'], $out['cloud_ignore_prefixes']);
    same(['s3.media.example', 'localhost'], $out['cloud_ignore_hosts']);
    same('cb.example.net', $out['callback_domain']);
    same(['/legacy/admin-0123456789/login', '/old/staff/'], $out['archive_paths']);     // kept as given
    same([true, ['content', 'my_code'], ['/editor']], [$out['inspect_body'], $out['body_exempt_fields'], $out['body_exempt_paths']]);
    same([true, ['/edi']], [$out['encodings'], $out['encoding_ignore_prefixes']]);
    same([true, ['/graphql', '/wp-json/batch']], [$out['races'], $out['race_ignore_prefixes']]);
    same([true, false, false, false, false, false, true, true, true, true, true, true], [$out['decoys'],
        $out['honeytokens'], $out['client_check'], $out['git_dumper'], $out['git_decoy'], $out['artifacts'],
        $out['tripwire'], $out['cloud'], $out['decoy_surfaces'], $out['campaigns'], $out['sequences'],
        $out['event_chain']]);
    same(['secret', 'trusted_proxies'], array_column($GLOBALS['__settings_errors'], 0));
    $bad = ArtexShield\WordPress\Admin::sanitize(['mode' => 'block-everyone', 'exempt_paths' => '/', 'artifact_ignore_prefixes' => 'models',
        'tripwire_openapi_paths' => 'openapi.json', 'cloud_ignore_prefixes' => 'storage',
        'cloud_ignore_hosts' => "s3.example.org\nhttps://s3.example.org/", 'store' => 'redis',
        'callback_domain' => 'https://cb.example.net/']);
    same(['monitor', [], [], [], [], [], 'auto', ''], [$bad['mode'], $bad['exempt_paths'], $bad['artifact_ignore_prefixes'],
        $bad['tripwire_openapi_paths'], $bad['cloud_ignore_prefixes'], $bad['cloud_ignore_hosts'], $bad['store'],
        $bad['callback_domain']]);
    $GLOBALS['__settings_errors'] = [];
    ArtexShield\WordPress\Admin::sanitize(['secret' => SECRET, 'allow_cidrs' => '<img src=x onerror=alert(1)>']);
    same([['allow_cidrs', 'Allowlist: not a network: &lt;img src=x onerror=alert(1)&gt;. Not changed.']],
        $GLOBALS['__settings_errors'], 'WordPress prints messages as HTML: what was typed is escaped');
});

check('switching to enforce does not shut out the admin who saves it', function () {
    global $tmp;
    site(['mode' => 'monitor']);
    ini_set('error_log', "$tmp/cli.log");                                   // the events, out of the test's output
    $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
    $shield = ArtexShield\WordPress\Plugin::shield();
    $shield->check('203.0.113.9', 'GET', '/', '', ['user-agent' => SCANNER['User-Agent']]);     // their own scan, in monitor mode
    $shield->check('198.51.100.7', 'GET', '/', '', ['user-agent' => SCANNER['User-Agent']]);    // somebody else's
    $blocked = array_keys($shield->blocklist());
    sort($blocked);
    same(['198.51.100.7', '203.0.113.9'], $blocked, 'both blocked');
    $GLOBALS['__settings_errors'] = [];
    ArtexShield\WordPress\Admin::sanitize(['mode' => 'monitor', 'secret' => SECRET]);
    truthy(isset($shield->blocklist()['203.0.113.9']), 'saving monitor mode changes nothing');
    ArtexShield\WordPress\Admin::sanitize(['mode' => 'enforce', 'secret' => SECRET]);
    same(['198.51.100.7'], array_keys($shield->blocklist()), 'only their own address is unblocked');
    same(['unblocked'], array_column($GLOBALS['__settings_errors'], 0));
    truthy(str_contains($GLOBALS['__settings_errors'][0][1], '203.0.113.9'), 'the notice names it');
    ArtexShield\WordPress\Admin::sanitize(['mode' => 'enforce', 'secret' => SECRET]);   // WordPress may sanitize twice
    same(1, count($GLOBALS['__settings_errors']), 'said once');
    unset($_SERVER['REMOTE_ADDR']);
});

proc_terminate($server);
proc_close($server);
exec('rm -rf ' . escapeshellarg($tmp));
exit(report());
