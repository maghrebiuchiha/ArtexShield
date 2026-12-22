<?php
/**
 * The shield reads attacker-controlled text on every request, so no input may
 * make that slow: the same budgets and hostile inputs as the Python
 * reference's Cost tests, for PCRE's own way of backtracking.
 */
declare(strict_types=1);

use ArtexShield\Shield;
use ArtexShield\Signatures;

require __DIR__ . '/../artex-shield/autoload.php';
require __DIR__ . '/check.php';

const BUDGET = 0.25;
// Starts of SQL, markup and paths a pattern can almost match, and runs to
// follow them: the same lists as the reference's (tests/test_shield.py).
const LEADS = ["'", '"', "' or", "' or 1", "' or true", "' or '", "' )", "' ) or", "' or (", 'union select a', 'union select 1',
    'or', '1', '<script', 'javascript:', '../', '${', '{{'];
const RUNS = [' ', "\t", "\n", ')', ') ', ' )', '(', '1', "'"];
const BROWSER = ['User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36',
    'Accept' => 'text/html', 'Accept-Language' => 'en-US'];

function timed(callable $fn): float
{
    $best = INF;
    for ($i = 0; $i < 2 && $best >= BUDGET; $i++) {          // best of two: ignore a scheduling hiccup
        $t0 = hrtime(true);
        $fn();
        $best = min($best, (hrtime(true) - $t0) / 1e9);
    }
    return $best;
}

check('every pattern scans in linear time, and none fails', function () {
    $sig = Signatures::get();
    $patterns = [];
    foreach ($sig['hard_ua'] as [$rx, , $label]) {
        $patterns["HARD_UA $label"] = $rx;
    }
    foreach ($sig['soft_ua'] as [$rx, , $label]) {
        $patterns["SOFT_UA $label"] = $rx;
    }
    foreach (array_merge($sig['payloads'], $sig['oob']) as [$rx, $label]) {
        $patterns[$label] = $rx;
    }
    foreach (['assessment_ua', 'browser_ua', 'crawler_ua', 'sensitive_paths', 'missing_sensitive', 'recon_paths',
                 'cache_buster_name', 'search_path', 'serialized_artifact', 'artifact_listing', 'tripwire_token',
                 'aws_signature', 's3_host'] as $name) {
        $patterns[$name] = $sig[$name];
    }
    truthy(count($patterns) >= 26, 'patterns');
    $atoms = ['a', 'db', 'a-', 'a.', '/', ' ', "\n", "\r\n ", '; ', ";\n", '/*', '/* a ', '*/', "' or ", '{{ ', ' on',
        ' onmouse', '#{1', '${T', '../', '..\\', 'javascript:', 'javascript: ', '<script>', '<script ',
        "' and '1", "' or 1 ", 'union select ', '1 union select ', 'sleep(', '<iframe ', '<x onclick=',
        '1', 'mozilla/5.0 ', 'ARTEX-Assessment/1 ', 'union ', 'union all ',
        "' ", "' or ", 'sleep ( ', '; ', '| cat ', '{{1 ', '${ ', '<%= 1', 'on', 'onload ', '<svg',
        'backup.', '/wp-config.php.a', '/swagger/', '/admin/', 'x.oast', '-.', 'curl/',
        '.pkl', '/__pycache__/a.pyc', 'backup/', '/static/models/', '0123456789abcdef', str_repeat('a', 43) . '-',
        'AWS ', 'AWS a', 'AWS4-HMAC-SHA256', '.s3', 's3.', 's3', 'é', 'ı', "\u{2028}"];
    $slow = [];
    foreach ($patterns as $name => $rx) {
        foreach ($atoms as $atom) {
            $text = str_repeat($atom, intdiv(30000, strlen($atom)));
            foreach ([$text, '/' . $text . '!'] as $subject) {
                $took = timed(static fn () => Signatures::search($rx, $subject));
                $python = preg_match($rx, $subject);
                if ($python === false && preg_last_error() !== PREG_JIT_STACKLIMIT_ERROR) {
                    $slow[] = "$name on " . json_encode($atom) . ': ' . preg_last_error_msg();
                } elseif ($took >= BUDGET) {
                    $slow[] = sprintf('%s on %s: %.2f s', $name, json_encode($atom), $took);
                }
            }
        }
        // Something a pattern almost matches, then one long run: a run that two
        // quantifiers can share (\s*\)?\s*) is retried split every way, and PCRE
        // gives up on it at its backtrack limit.
        foreach (LEADS as $lead) {
            foreach (RUNS as $run) {
                $subject = $lead . str_repeat($run, intdiv(30000, strlen($run))) . '!';
                $took = timed(static fn () => Signatures::search($rx, $subject));
                $python = preg_match($rx, $subject);
                if ($python === false && preg_last_error() !== PREG_JIT_STACKLIMIT_ERROR) {
                    $slow[] = "$name on " . json_encode($lead) . ' + ' . json_encode($run) . ': ' . preg_last_error_msg();
                } elseif ($took >= BUDGET) {
                    $slow[] = sprintf('%s on %s + %s: %.2f s', $name, json_encode($lead), json_encode($run), $took);
                }
            }
        }
    }
    same([], $slow);
});

check('oversized requests are checked quickly', function () {
    $s = new Shield(['mode' => 'enforce']);
    $padded = BROWSER;
    for ($i = 0; $i < 60; $i++) {
        $padded["X-Pad-$i"] = str_repeat('a', 8000);
    }
    $cloud = ['Authorization' => 'AWS ' . str_repeat('a', 60000), 'Host' => str_repeat('a.', 30000) . 's3'] + BROWSER;
    for ($i = 0; $i < 200; $i++) {
        $cloud["X-Amz-Cf-Pad-$i"] = 'x';
    }
    $cases = [
        '60 padded headers' => fn () => $s->check('192.0.2.90', 'GET', '/', '', $padded),
        '8000-character path' => fn () => $s->check('192.0.2.91', 'GET', '/' . str_repeat('db', 4000) . '!', '', BROWSER),
        '60000-character query' => fn () => $s->check('192.0.2.92', 'GET', '/', str_repeat('a', 60000), BROWSER),
        '20000 query parameters' => fn () => $s->check('192.0.2.93', 'GET', '/', str_repeat('a=b&', 20000), BROWSER),
        'a quote, then 60000 spaces' => fn () => $s->check('192.0.2.97', 'GET', '/', "q='+or" . str_repeat('+', 60000), BROWSER),
        '8000-character user agent' => fn () => $s->check('192.0.2.94', 'GET', '/', '', ['User-Agent' => str_repeat('Mozilla/5.0 ', 660)]),
        '8000-character referer' => fn () => $s->check('192.0.2.95', 'GET', '/', '', BROWSER + ['Host' => 'shop.example',
            'Referer' => 'https://' . str_repeat('a.', 4000)]),
        'a 64 KB body with honeytokens set' => fn () => (new Shield(['honeytokens' => ['api_live_0123456789abcdef']]))
            ->check('192.0.2.96', 'POST', '/', '', BROWSER, str_repeat('%', 65536)),
        'huge cloud headers' => function () use ($cloud) {
            $d = (new Shield(['mode' => 'enforce', 'cloud_probes' => true, 'cloud_ignore_hosts' => ['s3.example.org'],
                'cloud_ignore_prefixes' => ['/storage']]))
                ->check('192.0.2.98', 'GET', '/' . str_repeat('storage-x/', 1000) . '!', '', $cloud);
            same([], $d->hits);
        },
    ];
    foreach ($cases as $name => $fn) {
        $took = timed($fn);
        truthy($took < BUDGET, sprintf('%s: %.2f s', $name, $took));
    }
});

check('hostile bodies are read in linear time', function () {
    $s = new Shield(['inspect_body' => true, 'inspect_body_limit' => 65536, 'encoding_probes' => true, 'on_event' => static function (): void {
    }]);
    [$form, $js, $multi] = ['application/x-www-form-urlencoded', 'application/json', 'multipart/form-data; boundary=B'];
    $every = "x=1'+or+'1'%3d'1&y=<script>a()</script>&z=../../../etc&w=;cat+/x&v={{7*7}}&u=\${jndi:a}";
    $cases = [[$form, '', 'a&', ''], [$form, '', '%27&', ''], [$form, '', 'a=1&', $every], [$form, 'm=', "' or ", ''],
        [$js, '', '{"a":', ''], [$js, '', '[', ''], [$js, '', '"a",', ''], [$js, '"', '\\u0027', ''], [$js, '"', '\\', ''],
        [$multi, "--B\nA: b", "\n c", "\n\n1"], [$multi, '', "\n--B\n\n", ''],
        [$multi, '', "\n--B\nContent-Disposition: form-data; name=a\n\n1", ''],
        [$js . str_repeat(';', 60000) . 'a=b', '', '{}', ''], [$js . ';a="' . str_repeat('\\', 60000), '', '{}', ''],
        [$js, '"', '\\\\', ''], [$js, '', '"b","a",', ''], [$multi, '', "\ncontent-disposition ", ''],
        [$multi, '', "\nContent-Disposition:" . str_repeat(' ', 99), ''], [$js . str_repeat('; charset =', 5000), '', '{}', ''],
        [$js . str_repeat(' ', 60000) . 'x', '', '{}', ''], ["$form; charset=utf-16", '', 'a&', '']];
    foreach (['{"a":', '[', '"a",', '"id":', ' ', '"\\', '"method":'] as $atom) {
        $text = '{' . str_repeat($atom, intdiv(65535, strlen($atom)));
        truthy(timed(fn () => ArtexShield\Body::rpcCall($text)) < BUDGET, "rpcCall $atom");
    }
    foreach ($cases as [$kind, $lead, $atom, $tail]) {
        $body = $lead . str_repeat($atom, intdiv(65536 - strlen($lead . $tail), strlen($atom))) . $tail;
        $took = timed(fn () => $s->check('192.0.2.99', 'POST', '/', '', BROWSER + ['Content-Type' => $kind], $body));
        truthy($took < 2 * BUDGET, sprintf('%s %s: %.2f s', substr($kind, 0, 60), json_encode($lead . $atom), $took));
    }
});

exit(report());
