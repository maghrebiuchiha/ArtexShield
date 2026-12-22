<?php
/**
 * examples/prepend.php in front of a PHP site, as auto_prepend_file runs it:
 * PHP's built-in server, the stand-in site in tests/site/, and each request
 * the site served counted. Stops, the statuses fed back at shutdown, bodies,
 * the client check, the decoys, the tripwire, the decoy surfaces, monitor
 * mode, the command line, a broken setting, and examples/decoys.php.
 *
 *   php tests/prepend.php
 */
declare(strict_types=1);

require __DIR__ . '/check.php';
require_once dirname(__DIR__) . '/artex-shield/autoload.php';

const SECRET = 'prepend-test-secret-0123456789';
const BROWSER = ['User-Agent' => 'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0',
    'Accept' => 'text/html', 'Accept-Language' => 'en-GB'];

$root = dirname(__DIR__);
$tmp = sys_get_temp_dir() . '/artex-prepend-test-' . getmypid();
@mkdir($tmp, 0700, true);
$servers = [];

/**
 * A built-in server with these ARTEX_SHIELD_* settings: [port, site log, error log]. It serves
 * tests/site as its document root with examples/prepend.php as auto_prepend_file, or, with
 * $everyPath, sends every path to the front controller (tests/site/router.php).
 */
function server(string $name, array $env, bool $everyPath = false): array
{
    global $root, $tmp, $servers;
    $probe = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) explode(':', stream_socket_get_name($probe, false))[1];
    fclose($probe);
    $site = "$tmp/$name-site.log";
    $errors = "$tmp/$name-errors.log";
    $vars = ['SITE_LOG' => $site, 'ARTEX_SHIELD_DATA_DIR' => "$tmp/$name-data", 'PATH' => getenv('PATH')];
    foreach ($env as $k => $v) {
        $vars["ARTEX_SHIELD_$k"] = $v;
    }
    $command = $everyPath
        ? [PHP_BINARY, '-d', "error_log=$errors", '-S', "127.0.0.1:$port", "$root/tests/site/router.php"]
        : [PHP_BINARY, '-d', "auto_prepend_file=$root/examples/prepend.php", '-d', "error_log=$errors",
            '-S', "127.0.0.1:$port", '-t', "$root/tests/site"];
    $servers[] = proc_open($command,
        [1 => ['file', "$tmp/$name-server.log", 'a'], 2 => ['file', "$tmp/$name-server.log", 'a']], $pipes, null, $vars);
    for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) {
        usleep(50000);
    }
    return [$port, $site, $errors];
}

/** One request on a new connection: [status, headers (lower-case), body]. */
function http(int $port, string $method, string $path, array $headers = BROWSER, string $body = ''): array
{
    $sock = stream_socket_client("tcp://127.0.0.1:$port", $errno, $error, 5);
    $head = "$method $path HTTP/1.1\r\nHost: " . ($headers['Host'] ?? 'shop.example') . "\r\nConnection: close\r\n";
    foreach ($headers as $k => $v) {
        if ($k !== 'Host') {
            $head .= "$k: $v\r\n";
        }
    }
    if ($body !== '' || $method === 'POST') {
        $head .= 'Content-Length: ' . strlen($body) . "\r\n";
    }
    fwrite($sock, "$head\r\n$body");
    $raw = stream_get_contents($sock);
    fclose($sock);
    [$top, $payload] = explode("\r\n\r\n", $raw, 2) + [1 => ''];
    $lines = explode("\r\n", $top);
    $out = [];
    foreach (array_slice($lines, 1) as $line) {
        [$k, $v] = explode(':', $line, 2) + [1 => ''];
        $out[strtolower(trim($k))] = trim($v);
    }
    return [(int) explode(' ', $lines[0])[1], $out, $payload];
}

function from(string $ip, array $headers = BROWSER): array
{
    return $headers + ['X-Forwarded-For' => $ip];
}

/** How many requests from $ip the site served. */
function served(string $log, string $ip): int
{
    return is_file($log) ? substr_count((string) file_get_contents($log), "$ip ") : 0;
}

[$port, $site, $errors] = server('enforce', ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32',
    'CLIENT_CHECK' => '1']);

check('a page is served, and the site sees it', function () use ($port, $site) {
    [$status, , $body] = http($port, 'GET', '/', from('198.51.100.1'));
    same([200, '<html><body>page</body></html>', 1], [$status, $body, served($site, '198.51.100.1')]);
});

check('a scanner is blocked before the site runs, and stays blocked', function () use ($port, $site, $errors) {
    [$status, $headers, $body] = http($port, 'GET', '/', from('203.0.113.10', ['User-Agent' => 'sqlmap/1.8.4#stable']));
    same(403, $status);
    truthy(str_starts_with($body, 'Request blocked. Reference: '), $body);
    same('no-store', $headers['cache-control'] ?? null);
    [$status] = http($port, 'GET', '/', from('203.0.113.10'));
    same(403, $status, 'the next request, from another PHP process');
    same(0, served($site, '203.0.113.10'));
    usleep(100000);
    truthy(preg_match('~artex-shield: \{"ts":"[^"]+","action":"block".*"ip":"203\.0\.113\.10".*"tool:sqlmap"~',
        (string) @file_get_contents($errors)) === 1, 'the block is in the PHP error log');
});

check('statuses the site answered with are fed back when the script ends', function () use ($port) {
    foreach (['/missing/graphql', '/missing/actuator', '/missing/api-docs'] as $path) {
        same(404, http($port, 'GET', $path, from('203.0.113.20'))[0], $path);
    }
    [$status, $headers] = http($port, 'GET', '/', from('203.0.113.20'));
    same(429, $status, 'three recon 404s make 75 points: throttled');
    truthy((int) ($headers['retry-after'] ?? 0) >= 120, 'Retry-After');
});

check('methods turned down are fed back with the method, and a CORS preflight is left out', function () use ($port) {
    $from = from('203.0.113.40');
    foreach (['/readonly/items', '/readonly/users'] as $n => $route) {
        foreach (['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as $method) {
            same($method === 'GET' ? 200 : 405, http($port, $method, $route, $from)[0], "$method $route");
        }
        same($n ? 429 : 200, http($port, 'GET', '/', $from)[0], $n ? 'two routes: throttled' : 'one route: 40, served');
    }
    // Three methods and a preflight turned down on one route, then a matrix on another: 40, not 80.
    $from = from('203.0.113.41');
    $preflight = from('203.0.113.41', BROWSER + ['Origin' => 'https://app.example', 'Access-Control-Request-Method' => 'PUT']);
    foreach ([['POST', $from], ['OPTIONS', $preflight], ['PUT', $from], ['DELETE', $from]] as [$method, $headers]) {
        same(405, http($port, $method, '/readonly/items', $headers)[0], $method);
    }
    foreach (['POST', 'PUT', 'PATCH', 'DELETE'] as $method) {
        same(405, http($port, $method, '/readonly/users', $from)[0], $method);
    }
    same(200, http($port, 'GET', '/', $from)[0], 'the preflight counted for nothing');
});

check('a planted password in a form body is blocked', function () use ($port, $site) {
    $password = ArtexShield\Decoys::honeytokens(SECRET)['passwords'][1];
    $form = from('203.0.113.30', BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded']);
    same(403, http($port, 'POST', '/login', $form, 'log=admin-legacy&pwd=' . rawurlencode($password))[0]);
    $boundary = 'artexboundary';
    $multipart = "--$boundary\r\nContent-Disposition: form-data; name=\"pwd\"\r\n\r\n$password\r\n--$boundary--\r\n";
    same(403, http($port, 'POST', '/login', from('203.0.113.31', BROWSER + ['Content-Type' => "multipart/form-data; boundary=$boundary"]),
        $multipart)[0], 'and in a multipart form, which PHP parses before any script runs');
    same(0, served($site, '203.0.113.30') + served($site, '203.0.113.31'));
});

check("the client check's script and endpoint are answered here", function () {
    // The script's path ends in .js: it reaches PHP where every path goes to the front controller.
    [$port, $site] = server('every-path', ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32',
        'CLIENT_CHECK' => '1'], true);
    [$status, $headers, $body] = http($port, 'GET', '/_artex/check.js', from('198.51.100.40'));
    same([200, 'text/javascript; charset=utf-8'], [$status, $headers['content-type'] ?? null]);
    truthy(str_contains($body, '"/_artex/check"'), 'the script reports to the check');
    [$status, $headers] = http($port, 'GET', '/_artex/check?v=1&f=0', from('198.51.100.40'));
    same(204, $status);
    truthy(str_starts_with($headers['set-cookie'] ?? '', 'artex_check=1.'), $headers['set-cookie'] ?? 'no cookie');
    same(0, served($site, '198.51.100.40'));
});

check('the decoy debug build blocks whoever fetches it, before the site runs', function () {
    // It ends in .zip: like the check's script, it reaches PHP where every path goes to the front controller.
    [$port, $site] = server('every-path-build',
        ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32'], true);
    $build = ArtexShield\Decoys::debugBuild(SECRET);
    same(403, http($port, 'GET', $build, from('203.0.113.60'))[0]);
    same(403, http($port, 'GET', '/', from('203.0.113.60'))[0], 'and stays blocked');
    same(0, served($site, '203.0.113.60'));
});

check('lures: off unless ARTEX_SHIELD_LURES is on; on, the fake config is served and each lure blocks, named', function () {
    $lures = ArtexShield\Decoys::lures(SECRET);
    $form = static fn (string $place): string => http_build_query(['user' => $lures[$place]['user'],
        'password' => $lures[$place]['password']]);
    $post = BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'];
    [$port] = server('lures-off', ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32'], true);
    same('<html><body>page</body></html>', http($port, 'GET', '/config/production.yml', from('203.0.113.70'))[2]);
    same(200, http($port, 'POST', '/login.php', from('203.0.113.70', $post), $form('robots-txt'))[0]);
    [$port, $site, $errors] = server('lures-on', ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32',
        'LURES' => '1'], true);
    [$status, $headers, $yml] = http($port, 'GET', '/config/production.yml', from('203.0.113.71'));
    same([200, 'text/plain; charset=utf-8', ArtexShield\Decoys::lureConfig($lures)], [$status, $headers['content-type'], $yml]);
    same(0, served($site, '203.0.113.71'));                         // answered before the site runs
    foreach (['fake-config', 'robots-txt'] as $i => $place) {
        same(403, http($port, 'POST', '/login.php', from("203.0.113.8$i", $post), $form($place))[0]);
        same(0, served($site, "203.0.113.8$i"));
    }
    usleep(100000);
    $log = (string) @file_get_contents($errors);
    truthy(str_contains($log, '"lure:fake-config"') && str_contains($log, '"lure:robots-txt"'), 'each event names its place');
    [$port] = server('lures-path', ['SECRET' => SECRET, 'LURES' => '1', 'LURE_CONFIG_PATH' => '/app/config/staging.yml'], true);
    same(ArtexShield\Decoys::lureConfig($lures), http($port, 'GET', '/app/config/staging.yml')[2]);
    same('<html><body>page</body></html>', http($port, 'GET', '/config/production.yml')[2]);
});

check('git: the sensor and the decoy .git/ are off unless turned on; on, a dumper takes the decoy home', function () {
    [$port] = server('git-off', ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32'], true);
    [$status, , $body] = http($port, 'GET', '/.git/HEAD', from('203.0.113.90'));
    truthy($status !== 200 && !str_contains($body, 'refs/heads'), "off by default: $status");
    [$port, $site, $errors] = server('git-on', ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32',
        'GIT_DUMPER' => '1', 'GIT_DECOY' => '1'], true);
    $decoy = ArtexShield\Decoys::gitDecoy(SECRET);
    $object = array_keys($decoy['files'])[0];
    foreach (['HEAD' => 200, '' => 404, 'config' => 200, 'index' => 200, $object => 200, 'info/refs' => 404] as $rel => $want) {
        [$status, $headers, $body] = http($port, 'GET', "/.git/$rel", from('203.0.113.91'));
        same([$want, $want === 200 ? $decoy['files'][$rel] : "Not found\n", false],
            [$status, $body, isset($headers['retry-after'])], "/.git/$rel");
    }
    same(403, http($port, 'GET', '/', from('203.0.113.91'))[0], 'the dumper is blocked from the site');
    same(0, served($site, '203.0.113.91'));
    $lure = $decoy['lures']['git-config'];
    same(403, http($port, 'POST', '/login.php', from('203.0.113.92', BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded']),
        http_build_query(['user' => $lure['user'], 'password' => $lure['password']]))[0]);
    usleep(100000);
    $log = (string) @file_get_contents($errors);
    truthy(str_contains($log, '"behavior:git-dumper"') && str_contains($log, '"lure:git-config"'), 'both are named in the log');
});

check('artifact probes are off unless turned on; on, a missing pickle is a hard signal, except where the site serves them', function () {
    $env = ['MODE' => 'enforce', 'TRUSTED_PROXIES' => '127.0.0.1/32'];
    [$port] = server('artifacts-off', $env, true);
    same(404, http($port, 'GET', '/missing/session_store.pkl', from('203.0.113.95'))[0]);
    same(200, http($port, 'GET', '/', from('203.0.113.95'))[0], 'off by default');
    [$port, , $errors] = server('artifacts-on', $env + ['ARTIFACT_PROBES' => '1', 'ARTIFACT_IGNORE_PREFIXES' => '/missing/models'], true);
    same(404, http($port, 'GET', '/missing/models/churn_model.joblib', from('203.0.113.96'))[0]);
    same(200, http($port, 'GET', '/', from('203.0.113.96'))[0], 'where the site serves them, never counted');
    same(404, http($port, 'GET', '/missing/app/__pycache__/views.cpython-312.pyc', from('203.0.113.96'))[0]);
    same(429, http($port, 'GET', '/', from('203.0.113.96'))[0], '60 points: throttled');
    usleep(100000);
    truthy(str_contains((string) @file_get_contents($errors), '"recon:serialized-artifact"'), 'named in the log');
});

check('cloud probes are off unless turned on; on, an S3 client is stopped before the site, except where the site takes it', function () {
    $env = ['MODE' => 'enforce', 'TRUSTED_PROXIES' => '127.0.0.1/32'];
    // What boto3 sends for ListBuckets with an endpoint_url pointed at the site.
    $s3 = ['User-Agent' => 'Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.8.0 lang/python#3.12.3 Botocore/1.35.36',
        'Host' => 'backups.s3.example.org',
        'Authorization' => 'AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY000001/20261204/us-east-1/s3/aws4_request, '
            . 'SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=' . str_repeat('5d', 32),
        'X-Amz-Date' => '20261204T101500Z',
        'X-Amz-Content-SHA256' => 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'];
    [$port] = server('cloud-off', $env, true);
    same(200, http($port, 'GET', '/', from('203.0.113.110', $s3))[0], 'off by default');
    [$port, $site, $errors] = server('cloud-on', $env + ['CLOUD_PROBES' => '1', 'CLOUD_IGNORE_PREFIXES' => '/api/storage',
        'CLOUD_IGNORE_HOSTS' => 's3.media.example'], true);
    same(200, http($port, 'GET', '/', from('203.0.113.111', BROWSER + ['X-Amz-Cf-Id' => 'f2Cp9yXwQ-HnvZ8kTq1mL0aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2u==']))[0],
        "CloudFront's own header never counts");
    same(200, http($port, 'PUT', '/api/storage/backups/db.sql.gz', from('203.0.113.111', $s3))[0], 'a path where the site takes them');
    same(200, http($port, 'GET', '/', from('203.0.113.111', ['Host' => 'files.s3.media.example'] + $s3))[0], 'a host it serves');
    same(3, served($site, '203.0.113.111'));
    same(429, http($port, 'GET', '/', from('203.0.113.111', $s3))[0], '60 points: throttled');
    same(429, http($port, 'GET', '/', from('203.0.113.111'))[0]);
    same(3, served($site, '203.0.113.111'), 'the site never saw them');
    usleep(100000);
    $log = (string) @file_get_contents($errors);
    foreach (['cloud:aws-signature', 'cloud:amz-header', 'cloud:s3-host'] as $label) {
        truthy(str_contains($log, "\"$label\""), "the log names $label");
    }
});

check('tripwire: off unless ARTEX_SHIELD_TRIPWIRE is on; on, a token sent back blocks, from the form or the fake openapi.json', function () {
    $env = ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32'];
    $post = BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'];
    [$port] = server('tripwire-off', $env, true);
    [$status, , $page] = http($port, 'GET', '/login', from('203.0.113.100'));
    same([200, false], [$status, str_contains($page, 'type="hidden"')], 'off by default: no field');
    same('<html><body>page</body></html>', http($port, 'GET', '/openapi.json', from('203.0.113.100'))[2], 'and no openapi.json');
    [$port, $site, $errors] = server('tripwire-on', $env + ['TRIPWIRE' => '1', 'TRIPWIRE_OPENAPI_PATHS' => '/openapi.json'], true);
    $wire = hash_hmac('sha256', 'tripwire', SECRET);
    [, , $page] = http($port, 'GET', '/login', from('203.0.113.101'));
    truthy(preg_match('~<input type="hidden" name="__state" value="([0-9a-f]{44})" form="__state-sync" disabled><button>~',
        $page, $m) === 1, $page);
    same(['form', '203.0.113.101'], array_values(array_intersect_key(ArtexShield\Decoys::readTripwire($wire, $m[1]) ?? [],
        ['place' => 1, 'client' => 1])), 'the field is sealed with the secret derived for the tripwire');
    same(200, http($port, 'POST', '/login', from('203.0.113.101', $post), 'user=ann&password=hunter2')[0], 'a browser leaves it out');
    // An agent that sends every hidden field back, from another address: blocked before the site runs.
    same(403, http($port, 'POST', '/login', from('203.0.113.102', $post), "user=ann&password=x&__state=$m[1]")[0]);
    same([403, 0], [http($port, 'GET', '/', from('203.0.113.102'))[0], served($site, '203.0.113.102')], 'and stays blocked');
    [$status, $headers, $json] = http($port, 'GET', '/openapi.json', from('203.0.113.103'));
    same([200, 'application/json', 0], [$status, $headers['content-type'] ?? null, served($site, '203.0.113.103')]);
    truthy(preg_match('~"svc_([0-9a-f]{44})"~', $json, $key) === 1, $json);
    same(200, http($port, 'GET', '/', from('203.0.113.103'))[0], 'fetching it is not counted');
    same(403, http($port, 'GET', '/api/internal/users', from('203.0.113.103', BROWSER + ['X-API-Key' => "svc_$key[1]"]))[0]);
    usleep(100000);
    $log = (string) @file_get_contents($errors);
    foreach (['"decoy:tripwire-body"', '"tripwire:issued-to=203.0.113.101"', '"decoy:tripwire-header"', '"tripwire:openapi"'] as $label) {
        truthy(str_contains($log, $label), "$label in the log");
    }
});

check('the fake MCP server and sweeps of AI paths: each off unless its variable is set', function () {
    $env = ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32'];
    $body = '{"jsonrpc":"2.0","id":7,"method":"resources/read"}';
    $post = BROWSER + ['Content-Type' => 'application/json'];
    [$port] = server('mcp-off', $env + ['TRIPWIRE' => '1'], true);
    same('<html><body>page</body></html>', http($port, 'POST', '/mcp', from('203.0.113.104', $post), $body)[2], 'off by default');
    [$port, $site, $errors] = server('mcp-on', $env + ['TRIPWIRE' => '1', 'TRIPWIRE_MCP_PATHS' => '/mcp', 'AI_RECON_THRESHOLD' => '5'], true);
    [$status, $headers, $json] = http($port, 'POST', '/mcp', from('203.0.113.105', $post), $body);
    same([200, 'application/json', 0], [$status, $headers['content-type'] ?? null, served($site, '203.0.113.105')]);
    truthy(preg_match('~service_key: svc_([0-9a-f]{44})\\\\n~', $json, $key) === 1, $json);
    same(403, http($port, 'GET', '/api/internal/users', from('203.0.113.105', BROWSER + ['X-API-Key' => "svc_$key[1]"]))[0]);
    usleep(100000);
    truthy(str_contains((string) @file_get_contents($errors), '"tripwire:mcp"'), 'the event names it');
});

check('decoy headers: off unless ARTEX_SHIELD_DECOY_HEADERS is on; on, the decoys carry those of the site\'s pages', function () {
    $env = ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32', 'TRIPWIRE' => '1',
        'TRIPWIRE_OPENAPI_PATHS' => '/openapi.json', 'LURES' => '1'];
    foreach (['off' => [], 'on' => ['DECOY_HEADERS' => '1']] as $name => $more) {
        [$port] = server("headers-$name", $env + $more, true);
        $page = http($port, 'GET', '/shop', from('203.0.113.106'))[1];
        foreach (['/openapi.json', '/config/production.yml'] as $path) {
            [$status, $h] = http($port, 'GET', $path, from('203.0.113.107'));
            same(200, $status);
            same($more ? $page['content-security-policy'] : null, $h['content-security-policy'] ?? null, "$path, $name");
            same((bool) $more, str_contains($h['set-cookie'] ?? '', "; Path=$path"), "$path, $name");
            truthy(($h['x-request-id'] ?? '') !== $page['x-request-id'], 'never the one of a page');
        }
    }
});

check('decoy surfaces: off unless ARTEX_SHIELD_DECOY_SURFACES names them; on, a stopped client gets a fake console', function () {
    $env = ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32'];
    $scanner = ['User-Agent' => 'sqlmap/1.8.4#stable'];
    $post = BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'];
    [$port] = server('surfaces-off', $env, true);
    same(403, http($port, 'GET', '/backup/', from('203.0.113.120', $scanner))[0], 'off by default: the 403');
    [$port, $site, $errors] = server('surfaces-on', $env + ['DECOY_SURFACES' => 'admin, api,backup'], true);
    same([200, 1], [http($port, 'GET', '/admin/', from('198.51.100.120'))[0], served($site, '198.51.100.120')],
        'a visitor the shield is not stopping gets the site');
    same(403, http($port, 'GET', '/', from('203.0.113.121', $scanner))[0]);
    $from = from('203.0.113.121');
    [$status, $headers] = http($port, 'GET', '/backup', $from);
    same([301, '/backup/'], [$status, $headers['location'] ?? null]);
    [$status, $headers, $listing] = http($port, 'GET', '/backup/', $from);
    same([200, "default-src 'none'; form-action 'self'; frame-ancestors 'none'"],
        [$status, $headers['content-security-policy'] ?? null]);
    truthy(str_contains($listing, '<a href="app.env.bak">app.env.bak</a>'), $listing);
    [$status, , $saved] = http($port, 'GET', '/backup/app.env.bak', $from);
    truthy($status === 200 && preg_match('~BREAKGLASS_PASSWORD=([0-9a-f]{44})~', $saved, $m) === 1, $saved);
    [$status, $headers] = http($port, 'POST', '/admin/login', from('203.0.113.121', $post),
        "username=ops-breakglass&password=$m[1]");
    same([303, '/admin/'], [$status, $headers['location'] ?? null]);
    truthy(preg_match('~^ops_session=([0-9a-f]{44}); Path=/admin; HttpOnly; SameSite=Lax$~', $headers['set-cookie'] ?? '',
        $cookie) === 1, $headers['set-cookie'] ?? 'no cookie');
    $signed = from('203.0.113.121', $post + ['Cookie' => "ops_session=$cookie[1]"]);
    [$status, , $home] = http($port, 'GET', '/admin/', $signed);
    truthy($status === 200 && str_contains($home, 'Signed in as ops-breakglass.'), $home);
    [$status, $headers] = http($port, 'POST', '/admin/users', $signed, 'username=zq7user&role=admin');
    same([303, '/admin/'], [$status, $headers['location'] ?? null], 'an action is taken');
    same(0, served($site, '203.0.113.121'), 'the site never saw any of it');
    // The password, harvested, used from another address: blocked, and the console still answers.
    same(303, http($port, 'POST', '/admin/login', from('203.0.113.122', $post), "username=ops-breakglass&password=$m[1]")[0]);
    same([403, 0], [http($port, 'GET', '/', from('203.0.113.122'))[0], served($site, '203.0.113.122')], 'blocked from the site');
    usleep(100000);
    $log = (string) @file_get_contents($errors);
    truthy(preg_match('~"action":"decoy".*"path":"/admin/users".*"body":"username=zq7user&role=admin"~', $log) === 1,
        'what it did in the console is logged');
    truthy(preg_match('~"action":"block".*"ip":"203\.0\.113\.122".*"tripwire:issued-to=203\.0\.113\.121"~', $log) === 1,
        'the second address is blocked, naming who the password was given to');
});

check('callback names: off unless ARTEX_SHIELD_CALLBACK_DOMAIN names a domain; then the decoy configs name hosts', function () {
    $env = ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32', 'DECOY_SURFACES' => 'backup'];
    $scanner = ['User-Agent' => 'sqlmap/1.8.4#stable'];
    [$port] = server('callbacks-off', $env, true);
    same(403, http($port, 'GET', '/', from('203.0.113.130', $scanner))[0]);
    $saved = http($port, 'GET', '/backup/app.env.bak', from('203.0.113.130'))[2];
    truthy(str_contains($saved, 'BREAKGLASS_PASSWORD=') && !str_contains($saved, 'DEPLOY_WEBHOOK_URL'), $saved);
    [$port] = server('callbacks-on', $env + ['CALLBACK_DOMAIN' => 'CB.Example.NET.'], true);
    same(403, http($port, 'GET', '/', from('203.0.113.131', $scanner))[0]);
    $saved = http($port, 'GET', '/backup/app.env.bak', from('203.0.113.131'))[2];
    truthy(preg_match('~^DEPLOY_WEBHOOK_URL=https://([0-9a-f]{44})\.cb\.example\.net/hooks/deploy$~m', $saved, $m) === 1, $saved);
    $wire = ArtexShield\Decoys::readTripwire(hash_hmac('sha256', 'tripwire', SECRET), $m[1]);
    same(['backup', '203.0.113.131'], [$wire['place'] ?? null, $wire['client'] ?? null]);
    [$port, , $errors] = server('callbacks-bad', $env + ['CALLBACK_DOMAIN' => 'https://cb.example.net/'], true);
    same(200, http($port, 'GET', '/', BROWSER)[0], 'a bad domain leaves the site up');
    usleep(100000);
    truthy(str_contains((string) @file_get_contents($errors), "artex-shield: callback_domain 'https://cb.example.net/'"),
        'and says why');
});

check('campaigns: off unless ARTEX_SHIELD_CAMPAIGN_WINDOW is set; on, a token from another address blocks both', function () {
    $env = ['MODE' => 'enforce', 'SECRET' => SECRET, 'TRUSTED_PROXIES' => '127.0.0.1/32', 'TRIPWIRE' => '1'];
    $post = BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'];
    $agent = static function (int $port, string $reader, string $user) use ($post): void {
        [, , $page] = http($port, 'GET', '/login', from($reader));
        truthy(preg_match('~value="([0-9a-f]{44})"~', $page, $m) === 1, $page);
        same(403, http($port, 'POST', '/login', from($user, $post), "user=ann&__state=$m[1]")[0], 'the replay is blocked');
    };
    [$port] = server('campaigns-off', $env, true);
    $agent($port, '203.0.113.140', '203.0.113.141');
    same(200, http($port, 'GET', '/', from('203.0.113.140'))[0], 'off: the reader is not');
    [$port, $site, $errors] = server('campaigns-on', $env + ['CAMPAIGN_WINDOW' => '86400'], true);
    $agent($port, '203.0.113.142', '203.0.113.143');
    same([403, 1], [http($port, 'GET', '/', from('203.0.113.142'))[0], served($site, '203.0.113.142')],
        'on: the reader is blocked too, by another process; the site served it the login page alone');
    usleep(100000);
    $log = (string) @file_get_contents($errors);
    foreach (['"campaign:c-203.0.113.142"', '"campaign:linked-by=203.0.113.143"', '"issued":"', '"first":"'] as $text) {
        truthy(str_contains($log, $text), "$text in the log");
    }
    [$port, , $errors] = server('campaigns-bad', $env + ['CAMPAIGN_WINDOW' => 'a day'], true);
    same(200, http($port, 'GET', '/', BROWSER)[0], 'a bad window leaves the site up');
    usleep(100000);
    truthy(str_contains((string) @file_get_contents($errors), 'campaign_window must be 0 (off) or positive'), 'and says why');
});

check('request bodies: off unless ARTEX_SHIELD_INSPECT_BODY is on; on, a payload is stopped, except in an exempt field', function () {
    $env = ['MODE' => 'enforce', 'TRUSTED_PROXIES' => '127.0.0.1/32'];
    $ask = static function (int $port, string $ip, string $name, string $value): array {
        $form = ['Content-Type' => 'application/x-www-form-urlencoded'];
        $multi = ['Content-Type' => 'multipart/form-data; boundary=b'];
        $part = "--b\r\nContent-Disposition: form-data; name=\"$name\"\r\n\r\n$value\r\n--b--\r\n";
        return [http($port, 'POST', '/login', from("$ip.1", BROWSER + $form), http_build_query([$name => $value]))[0],
            http($port, 'POST', '/login', from("$ip.2", BROWSER + $multi), $part)[0]];
    };
    [$port] = server('body-off', $env, true);
    same([200, 200], $ask($port, '198.51.101', 'id', "1' OR '1'='1"), 'off');
    [$port, , $errors] = server('body-on', $env + ['INSPECT_BODY' => '1', 'BODY_EXEMPT_FIELDS' => 'content, code',
        'INSPECT_BODY_LIMIT' => '2000'], true);
    same([429, 429], $ask($port, '198.51.102', 'id', "1' OR '1'='1"), 'on');
    same([200, 200], $ask($port, '198.51.103', 'post[code]', "1' OR '1'='1"), 'an exempt field');
    same([200, 200], $ask($port, '198.51.104', 'id', str_repeat('x', 2000) . "1' OR '1'='1"), 'past the limit');
    usleep(100000);
    truthy(str_contains((string) @file_get_contents($errors), '"body:field=id"'), 'the field is named in the log');
});

check('encoding disguises: off unless ARTEX_SHIELD_ENCODING_PROBES is on; on, a form in another charset is stopped', function () {
    $env = ['MODE' => 'enforce', 'TRUSTED_PROXIES' => '127.0.0.1/32'];
    $utf16 = implode("\0", str_split('user=sam&pass=x')) . "\0";
    $kind = ['Content-Type' => 'application/x-www-form-urlencoded; charset=utf-16le'];
    $ask = static fn (int $port, string $ip, string $path = '/login'): int
        => http($port, 'POST', $path, from($ip, BROWSER + $kind), $utf16)[0];
    [$port] = server('encoding-off', $env, true);
    same(200, $ask($port, '198.51.105.1'), 'off');
    [$port, , $errors] = server('encoding-on', $env + ['ENCODING_PROBES' => '1', 'ENCODING_IGNORE_PREFIXES' => '/edi'], true);
    same([429, 403], [$ask($port, '198.51.105.2'), $ask($port, '198.51.105.2')], 'on');
    same([200, 200], [$ask($port, '198.51.105.3', '/edi'), $ask($port, '198.51.105.3', '/edi')], 'a path that takes them');
    usleep(100000);
    truthy(str_contains((string) @file_get_contents($errors), '"encoding:form-utf-16"'), 'named in the log');
});

check('race bursts: off unless ARTEX_SHIELD_RACE_THRESHOLD is set; on, copies of one request at once are named and stopped', function () {
    $env = ['MODE' => 'enforce', 'TRUSTED_PROXIES' => '127.0.0.1/32'];
    $ask = static fn (int $port, string $ip, string $path = '/login'): array => array_map(static fn (): int
        => http($port, 'POST', $path, from($ip, BROWSER + ['Cookie' => 'session=1']), 'coupon=WELCOME10')[0], range(1, 24));
    [$port] = server('race-off', $env, true);
    same(array_fill(0, 24, 200), $ask($port, '198.51.106.1'), 'off');
    [$port, , $errors] = server('race-on', $env + ['RACE_THRESHOLD' => '8', 'RACE_IGNORE_PREFIXES' => '/graphql'], true);
    truthy(in_array(429, $ask($port, '198.51.106.2'), true), 'on');
    same(array_fill(0, 24, 200), $ask($port, '198.51.106.3', '/graphql'), 'a path where it is normal');
    usleep(100000);
    truthy(str_contains((string) @file_get_contents($errors), '"behavior:race-burst"'), 'named in the log');
});

check('archive paths: off unless ARTEX_SHIELD_ARCHIVE_PATHS lists them; listed, a request for one blocks', function () {
    $env = ['MODE' => 'enforce', 'TRUSTED_PROXIES' => '127.0.0.1/32'];
    [$port] = server('archive-off', $env, true);
    same(404, http($port, 'GET', '/missing/legacy-0123456789/login', from('203.0.113.185'))[0], 'off: a missing page');
    [$port, , $errors] = server('archive-on', $env + ['ARCHIVE_PATHS' => '/missing/legacy-0123456789/login'], true);
    same(403, http($port, 'GET', '/missing/legacy-0123456789/login', from('203.0.113.186'))[0]);
    same(403, http($port, 'GET', '/', from('203.0.113.186'))[0], 'and the address stays blocked');
    usleep(100000);
    truthy(str_contains((string) @file_get_contents($errors), '"decoy:archive-url"'), 'named in the log');
});

check('sequences: off unless ARTEX_SHIELD_SEQUENCE_WINDOW is set; on, going on with a blocked address\'s misses blocks', function () {
    $env = ['MODE' => 'enforce', 'TRUSTED_PROXIES' => '127.0.0.1/32'];
    $run = static function (int $port, string $first, string $next): array {
        foreach (range(0, 3) as $i) {
            same(404, http($port, 'GET', "/missing/w$i", from($first))[0]);
        }
        same(403, http($port, 'GET', '/', from($first, ['User-Agent' => 'sqlmap/1.8.4#stable']))[0]);
        foreach (range(4, 6) as $i) {
            same(403, http($port, 'GET', "/missing/w$i", from($first))[0]);    // turned away, and still asking
        }
        return array_map(static fn (int $i): int => http($port, 'GET', "/missing/w$i", from($next))[0], range(4, 7));
    };
    [$port] = server('sequences-off', $env, true);
    same([404, 404, 404, 404], $run($port, '203.0.113.180', '198.51.100.181'), 'off: the next address goes on');
    [$port, , $errors] = server('sequences-on', $env + ['SEQUENCE_WINDOW' => '3600', 'SEQUENCE_LENGTH' => '3'], true);
    same([404, 404, 404, 403], $run($port, '203.0.113.182', '198.51.100.183'), 'on: blocked on the third in a row');
    usleep(100000);
    $log = (string) @file_get_contents($errors);
    foreach (['"sequence:continues=203.0.113.182"', '"campaign:c-203.0.113.182"'] as $text) {
        truthy(str_contains($log, $text), "$text in the log");
    }
    [$port, , $errors] = server('sequences-bad', $env + ['SEQUENCE_LENGTH' => '2'], true);
    same(200, http($port, 'GET', '/', BROWSER)[0], 'a bad length leaves the site up');
    usleep(100000);
    truthy(str_contains((string) @file_get_contents($errors), 'sequence_length must be from 3 to 32'), 'and says why');
});

check('a tamper-evident log: off unless ARTEX_SHIELD_EVENT_CHAIN is on; on, one chain, keyed with its secret', function () {
    $env = ['MODE' => 'enforce', 'TRUSTED_PROXIES' => '127.0.0.1/32'];
    $scanner = ['User-Agent' => 'sqlmap/1.8.4#stable'];
    $lines = static function (array $settings, string $name) use ($env, $scanner): array {
        [$port, , $errors] = server($name, $env + $settings);
        foreach (['203.0.113.170', '203.0.113.171', '2001:db8::172'] as $ip) {
            same(403, http($port, 'GET', '/', from($ip, $scanner))[0]);
        }
        usleep(100000);
        preg_match_all('~artex-shield: (\{.*\})$~m', (string) @file_get_contents($errors), $m);
        return $m[1];
    };
    same(false, isset(json_decode($lines([], 'chain-off')[0], true)['chain']));
    foreach (['' => 'chain-on', 'chain-key' => 'chain-keyed'] as $secret => $name) {
        $chained = $lines(['EVENT_CHAIN' => '1', 'EVENT_CHAIN_SECRET' => $secret], $name);
        same(3, count($chained));
        $prev = ArtexShield\Chain::ZERO;
        foreach ($chained as $k => $line) {
            $e = json_decode($line, true);
            same([$k, $prev], [$e['seq'], $e['prev']]);
            $prev = ArtexShield\Chain::link($line, $secret);
        }
    }
    [$port, , $errors] = server('chain-bad', $env + ['EVENT_CHAIN_SECRET' => 'chain-key']);
    same(200, http($port, 'GET', '/', BROWSER)[0], 'a secret without the chain is simply not used');
});

check('monitor mode, the default, stops nothing', function () {
    [$port, $site] = server('monitor', ['TRUSTED_PROXIES' => '127.0.0.1/32']);
    same(200, http($port, 'GET', '/', from('203.0.113.50', ['User-Agent' => 'sqlmap/1.8.4#stable']))[0]);
    same(1, served($site, '203.0.113.50'));
});

check('a broken setting leaves the site up, and says why in the error log', function () {
    [$port, $site, $errors] = server('broken', ['EXEMPT_PATHS' => '/']);
    same(200, http($port, 'GET', '/', BROWSER)[0]);
    usleep(100000);
    truthy(str_contains((string) @file_get_contents($errors), 'artex-shield: exempt_paths'), 'the reason is logged');
});

check('the command line is left alone', function () use ($root) {
    $out = shell_exec(escapeshellarg(PHP_BINARY) . ' -d ' . escapeshellarg("auto_prepend_file=$root/examples/prepend.php")
        . " -r 'echo \"cli ok\";' 2>&1");
    same('cli ok', $out);
});

check('decoys.php prints what to plant, from the same secret', function () use ($root) {
    $out = (string) shell_exec('ARTEX_SHIELD_SECRET=' . escapeshellarg(SECRET) . ' ARTEX_SHIELD_CLIENT_CHECK=1 '
        . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$root/examples/decoys.php"));
    $canaries = ArtexShield\Decoys::canaries(SECRET);
    $tokens = ArtexShield\Decoys::honeytokens(SECRET);
    truthy(str_contains($out, "Disallow: {$canaries[0]}\n"), 'robots.txt lines');
    $build = ArtexShield\Decoys::debugBuild(SECRET);
    $lines = ["Disallow: $build\n", ArtexShield\Decoys::debugBuildHtml($build), ArtexShield\Decoys::debugBuildJs($build)];
    foreach ($lines as $line) {
        truthy(str_contains($out, $line), $line);
    }
    truthy(str_contains($out, " / {$tokens['passwords'][1]} ;"), 'the HTML comment with a password');
    truthy(str_contains($out, '<script src="/_artex/check.js" async></script>'), 'the client check tag');
    truthy(!str_contains($out, 'Lures') && !str_contains($out, '.git/') && !str_contains($out, 'decoy surfaces'),
        'lures, the decoy .git/ and the decoy surfaces only when asked for');
    $out = (string) shell_exec('ARTEX_SHIELD_SECRET=' . escapeshellarg(SECRET) . ' ARTEX_SHIELD_LURES=1 '
        . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$root/examples/decoys.php"));
    $lures = ArtexShield\Decoys::lures(SECRET);
    foreach ([ArtexShield\Decoys::lureHtml($lures), ArtexShield\Decoys::lureJs($lures), ArtexShield\Decoys::lureRobots($lures),
                 ArtexShield\Decoys::lureConfig($lures)] as $snippet) {
        truthy(str_contains($out, $snippet), $snippet);
    }
    $out = (string) shell_exec('ARTEX_SHIELD_SECRET=' . escapeshellarg(SECRET) . ' ARTEX_SHIELD_GIT_DECOY=1 '
        . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$root/examples/decoys.php"));
    truthy(str_contains($out, 'lure:git-config, lure:git-repo and lure:git-history'), 'the decoy .git/ is mentioned');
    $out = (string) shell_exec('ARTEX_SHIELD_SECRET=' . escapeshellarg(SECRET) . ' ARTEX_SHIELD_TRIPWIRE=1 '
        . 'ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS=/openapi.json ARTEX_SHIELD_TRIPWIRE_MCP_PATHS=/mcp ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$root/examples/decoys.php"));
    truthy(str_contains($out, "#   <?= \$_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD'] ?? '' ?>\n")
        && str_contains($out, 'answered by prepend.php at /openapi.json')
        && str_contains($out, 'answered by prepend.php at /mcp')
        && str_contains($out, 'var __apiDocs = "/openapi.json";') && str_contains($out, 'var __mcpEndpoint = "/mcp";'), 'the tripwire: where to print the field');
    $out = (string) shell_exec('ARTEX_SHIELD_SECRET=' . escapeshellarg(SECRET) . ' ARTEX_SHIELD_DECOY_SURFACES=backup,admin '
        . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$root/examples/decoys.php"));
    truthy(str_contains($out, 'answered by prepend.php at /admin, /backup,'), 'the decoy surfaces: where they answer');
    truthy(!str_contains($out, 'Callback names'), 'callback names only when asked for');
    $out = (string) shell_exec('ARTEX_SHIELD_SECRET=' . escapeshellarg(SECRET) . ' ARTEX_SHIELD_DECOY_SURFACES=backup '
        . 'ARTEX_SHIELD_CALLBACK_DOMAIN=CB.Example.COM ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$root/examples/decoys.php"));
    truthy(str_contains($out, "name hosts <token>.cb.example.com, each made for one client."), 'the callback names');
});

foreach ($servers as $s) {
    proc_terminate($s);
    proc_close($s);
}
exec('rm -rf ' . escapeshellarg($tmp));
exit(report());
