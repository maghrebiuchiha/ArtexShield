<?php
/**
 * The PHP shield against spec/vectors.json, every case the Python reference
 * passes, replayed as spec/SPEC.md says a runner must.
 *
 *   php tests/vectors.php            # state in memory (stored as JSON, as on disk)
 *   php tests/vectors.php --files    # state in files, read back on every call
 *   php tests/vectors.php --cache    # state in the object cache (a stand-in that serialises, as Redis does)
 */
declare(strict_types=1);

use ArtexShield\ClientCheck;
use ArtexShield\Config;
use ArtexShield\Decoys;
use ArtexShield\Ip;
use ArtexShield\Shield;
use ArtexShield\Signatures;
use ArtexShield\Store\FileStore;
use ArtexShield\Store\MemoryStore;
use ArtexShield\Store\ObjectCacheStore;

require __DIR__ . '/../artex-shield/autoload.php';
require __DIR__ . '/check.php';

$spec = getenv('ARTEX_SPEC') ?: dirname(__DIR__, 3) . '/spec';
$data = json_decode((string) file_get_contents("$spec/vectors.json"), true, 512, JSON_THROW_ON_ERROR);
$files = in_array('--files', $argv, true);
$cache = in_array('--cache', $argv, true);
if ($cache) {
    $GLOBALS['__cache'] = [];
    function wp_cache_get(string $key, string $group = '', bool $force = false, ?bool &$found = null): mixed
    {
        $found = isset($GLOBALS['__cache']["$group:$key"]);
        return $found ? unserialize($GLOBALS['__cache']["$group:$key"]) : false;
    }
    function wp_cache_set(string $key, mixed $value, string $group = '', int $ttl = 0): bool
    {
        $GLOBALS['__cache']["$group:$key"] = serialize($value);
        return true;
    }
    function wp_cache_add(string $key, mixed $value, string $group = '', int $ttl = 0): bool
    {
        return isset($GLOBALS['__cache']["$group:$key"]) ? false : wp_cache_set($key, $value, $group, $ttl);
    }
    function wp_cache_delete(string $key, string $group = ''): bool
    {
        unset($GLOBALS['__cache']["$group:$key"]);
        return true;
    }
}
const TOLERANCE = 1e-6;

function options(?array $config, float $t0): array
{
    $out = [];
    foreach ($config ?? [] as $k => $v) {
        $out[$k] = $k === 'engagements'
            ? array_map(static fn (array $e): array => ['reference' => $e['reference'], 'cidrs' => $e['cidrs'],
                'start' => $t0 + $e['start'], 'end' => $t0 + $e['end']], $v)
            : $v;
    }
    return $out;
}

function body(array $r): ?string
{
    if (isset($r['body_base64'])) {
        return base64_decode($r['body_base64'], true);
    }
    return $r['body'] ?? null;
}

function fill(mixed $template, int $i): mixed
{
    if (is_string($template)) {
        return str_replace('{i}', (string) $i, $template);
    }
    if (is_array($template)) {
        return array_map(static fn ($v) => fill($v, $i), $template);
    }
    return $template;
}

final class Runner
{
    public array $failures = [];
    public float $now;
    private Shield $shield;

    public function __construct(private array $case, private float $t0, ?string $dir)
    {
        $this->now = $t0;
        if (function_exists('wp_cache_get')) {
            $GLOBALS['__cache'] = [];
        }
        $store = $dir !== null ? new FileStore($dir) : (function_exists('wp_cache_get') ? new ObjectCacheStore() : new MemoryStore());
        $this->shield = new Shield(options($case['config'] ?? null, $t0), $store, fn (): float => $this->now);
        $this->shield->seed = static fn (): string => str_repeat("\0", 16);         // what decoy_headers draws from
    }

    private function fail(string $where, string $message): void
    {
        $this->failures[] = "{$this->case['id']} step $where: $message";
    }

    private function compare(string $where, \ArtexShield\Decision $got, array $want, bool $full,
                             string $method = 'GET'): void
    {
        $hits = $got->hits;
        sort($hits, SORT_STRING);
        if ($got->action !== $want['action']) {
            $this->fail($where, "action {$got->action}, expected {$want['action']} (hits " . implode(',', $hits) . ')');
        }
        if ($hits !== $want['hits']) {
            $this->fail($where, 'hits ' . json_encode($hits) . ', expected ' . json_encode($want['hits']));
        }
        if ($full && abs($got->score - $want['score']) > TOLERANCE) {
            $this->fail($where, "score {$got->score}, expected {$want['score']}");
        }
        if ($full && isset($want['retry_after']) && $got->retryAfter !== $want['retry_after']) {
            $this->fail($where, "retry_after {$got->retryAfter}, expected {$want['retry_after']}");
        }
        // The method observe() is to get: the request's own unless the file says otherwise.
        $wantMethod = array_key_exists('method', $want) ? $want['method'] : strtoupper($method);
        if ($full && $got->method !== $wantMethod) {
            $this->fail($where, "method {$got->method}, expected $wantMethod");
        }
        // Who answers: the decoy .git/, or the site.
        if ($got->decoy !== ($want['decoy'] ?? '')) {
            $this->fail($where, 'decoy ' . json_encode($got->decoy) . ', expected ' . json_encode($want['decoy'] ?? ''));
        }
    }

    private function step(string $where, array $step, mixed $expect, bool $full = true): void
    {
        $s = $this->shield;
        if (isset($step['request'])) {
            $r = $step['request'];
            $d = $s->check($r['ip'], $r['method'] ?? 'GET', $r['path'], $r['query'] ?? '', $r['headers'] ?? [], body($r));
            if ($expect !== null) {
                $this->compare($where, $d, $expect, $full, $r['method'] ?? 'GET');
            }
            if (isset($expect['reply'])) {          // a decoy surface's answer, byte for byte
                $a = $s->decoyReply($r['method'] ?? 'GET', $r['path'], $d->ip, $r['query'] ?? '', $r['headers'] ?? [],
                    body($r));
                $got = ['status' => $a['status'], 'headers' => $a['headers'], 'body' => $a['body']];
                if ($got !== $expect['reply']) {
                    $this->fail($where, 'the decoy surface answered ' . substr(json_encode($got), 0, 300) . ', expected '
                        . substr(json_encode($expect['reply']), 0, 300));
                }
            }
        } elseif (isset($step['observe'])) {
            $o = $step['observe'];
            $s->observe($o['ip'], $o['path'], $o['status'], (bool) ($o['induced'] ?? false), $o['content_type'] ?? '',
                $o['method'] ?? '');
        } elseif (isset($step['client_check'])) {
            $c = $step['client_check'];
            $r = $s->clientCheckReply($c['ip'], $c['query'], $c['headers'] ?? [], (bool) ($c['secure'] ?? false));
            $got = ['status' => $r['status'], 'headers' => $r['headers']];
            if ($got !== $step['expect']) {
                $this->fail($where, 'client check answered ' . json_encode($got) . ', expected ' . json_encode($step['expect']));
            }
        } elseif (isset($step['answered'])) {
            $a = $step['answered'];
            $s->observeHeaders($a['ip'], $a['path'], $a['status'], $a['headers']);
        } elseif (isset($step['malformed'])) {
            $m = $step['malformed'];
            $s->malformed($m['ip'], $m['kind'], $m['method'] ?? '', $m['path'] ?? '', $m['user_agent'] ?? '');
        } elseif (array_key_exists('unblock', $step)) {
            $got = $s->unblock($step['unblock']);
            if ($got !== $step['expect']) {
                $this->fail($where, 'unblock returned ' . json_encode($got) . ', expected ' . json_encode($step['expect']));
            }
        } elseif (array_key_exists('expect_blocklist', $step)) {
            $got = array_keys($s->blocklist());
            sort($got, SORT_STRING);
            if ($got !== $step['expect_blocklist']) {
                $this->fail($where, 'blocklist ' . json_encode($got) . ', expected ' . json_encode($step['expect_blocklist']));
            }
        } else {
            $this->fail($where, 'unknown step ' . implode(',', array_keys($step)));
        }
    }

    public function run(): array
    {
        foreach ($this->case['steps'] as $n => $step) {
            if (isset($step['repeat'])) {
                $t = $this->t0 + $step['at'];
                $started = false;
                $iteration = 0;
                foreach ($step['expect'] as $run) {
                    for ($k = 0; $k < $run['times']; $k++) {
                        $final = $k === $run['times'] - 1;
                        foreach ($step['steps'] as $j => $template) {
                            if ($started) {
                                $t += $step['dt'][$j];
                            }
                            $started = true;
                            $this->now = $t;
                            $this->step("$n (repeat $iteration, part $j)", fill($template, $step['i_from'] + $iteration),
                                ($final ? $run['last'] : $run['each'])[$j], $final);
                        }
                        $iteration++;
                    }
                }
                if ($iteration !== $step['repeat']) {
                    $this->fail((string) $n, "repeat block runs $iteration times, declares {$step['repeat']}");
                }
            } else {
                $this->now = $this->t0 + $step['at'];
                $this->step((string) $n, $step, $step['expect'] ?? null);
            }
        }
        return $this->failures;
    }
}

check('the file is the version this runner reads', fn () => same([2, 1800000000.0], [$data['version'], (float) $data['t0']]));

check('every case' . ($files ? ' (state in files)' : ($cache ? ' (state in the object cache)' : '')), function () use ($data, $files) {
    $failures = [];
    $root = $files ? sys_get_temp_dir() . '/artex-shield-vectors-' . getmypid() : null;
    foreach ($data['cases'] as $n => $case) {
        $dir = $root === null ? null : "$root/$n";
        array_push($failures, ...(new Runner($case, (float) $data['t0'], $dir))->run());
    }
    if ($root !== null) {
        exec('rm -rf ' . escapeshellarg($root));
    }
    same([], array_slice($failures, 0, 25), count($failures) . ' failures');
});

check('client addresses', function () use ($data) {
    foreach ($data['client_ip'] as $item) {
        $s = new Shield(['trusted_proxies' => $item['trusted_proxies']]);
        same($item['expect'], $s->clientIp($item['remote'], $item['forwarded_for']), json_encode($item));
    }
});

check('client check routes', function () use ($data) {
    foreach ($data['client_check_routes'] as $item) {
        $s = new Shield(options($item['config'], (float) $data['t0']));
        same($item['expect'], $s->clientCheckRoute($item['path']), json_encode($item));
    }
});

check('configs the reference refuses are refused', function () use ($data) {
    foreach ($data['config_errors'] as $item) {
        throws(fn () => Config::make(options($item['config'], (float) $data['t0'])), json_encode($item));
    }
});

check('callback domains: the name kept, or refused', function () use ($data) {
    foreach ($data['callback_domains'] as $item) {
        if (!empty($item['error'])) {
            throws(fn () => Decoys::callbackDomain($item['given']), json_encode($item));
        } else {
            same($item['domain'], Decoys::callbackDomain($item['given']));
        }
    }
});

check('canary and honeytoken derivations', function () use ($data) {
    foreach ($data['canaries'] as $item) {
        same($item['paths'], Decoys::canaries($item['secret'], $item['count']));
    }
    foreach ($data['honeytokens'] as $item) {
        $t = Decoys::honeytokens($item['secret'], $item['count']);
        same([$item['api_keys'], $item['users'], $item['passwords']], [$t['api_keys'], $t['users'], $t['passwords']]);
    }
    foreach ($data['debug_builds'] as $item) {
        $p = Decoys::debugBuild($item['secret']);
        same([$item['path'], $item['robots'], $item['html'], $item['js']],
            [$p, Decoys::robotsTxtBlock([$p]), Decoys::debugBuildHtml($p), Decoys::debugBuildJs($p)]);
    }
    foreach ($data['lures'] as $item) {
        $lures = Decoys::lures($item['secret'], $item['places']);
        $got = array_map(static fn (array $l): array => ['api_key' => $l['api_key'], 'user' => $l['user'],
            'password' => $l['password']], $lures);
        same([$item['lures'], $item['tokens']], [$got, Decoys::lureTokens($lures)]);
        if (isset($item['html'])) {
            same([$item['html'], $item['js'], $item['robots'], $item['config']],
                [Decoys::lureHtml($lures), Decoys::lureJs($lures), Decoys::lureRobots($lures), Decoys::lureConfig($lures)]);
        }
    }
});

check('the decoy .git/, byte for byte, and its answers', function () use ($data) {
    foreach ($data['git_decoys'] as $item) {
        $decoy = Decoys::gitDecoy($item['secret']);
        $files = array_map('base64_encode', $decoy['files']);
        $want = $item['files'];
        ksort($files, SORT_STRING);
        ksort($want, SORT_STRING);
        same($want, $files, $item['secret']);
        $lures = array_map(static fn (array $l): array => ['api_key' => $l['api_key'], 'user' => $l['user'],
            'password' => $l['password']], $decoy['lures']);
        same([$item['lures'], $item['tokens']], [$lures, Decoys::lureTokens($decoy['lures'])]);
    }
    $replies = $data['git_decoy_replies'];
    foreach ([[$replies['secret'], 'replies'], [null, 'replies_off']] as [$secret, $key]) {
        $s = new Shield(['git_decoy_secret' => $secret]);
        foreach ($replies[$key] as $item) {
            $r = $s->decoyReply($item['method'], $item['path']);
            same([$item['status'], $item['headers'], $item['body_base64']],
                [$r['status'], $r['headers'], base64_encode($r['body'])], "{$item['method']} {$item['path']}");
        }
    }
});

check('what the decoy MCP server answers', function () use ($data) {
    truthy(count($data['mcp_replies']) > 40);
    foreach ($data['mcp_replies'] as $item) {
        $got = Decoys::mcpReply($item['method'], base64_decode($item['body_base64']), $item['token'], $item['callback_domain']);
        same([$item['status'], $item['headers'], $item['body']], [$got['status'], $got['headers'], $got['body']], $item['body_base64']);
    }
});

check('the headers decoys wear: shapes, samples, and what they become', function () use ($data) {
    foreach ($data['decoy_headers']['masks'] as $item) {
        same($item['mask'], Decoys::headerMask($item['value']), $item['value']);
    }
    foreach ($data['decoy_headers']['samples'] as $item) {
        same($item['sample'], Decoys::headerSample($item['headers']));
    }
    foreach ($data['decoy_headers']['worn'] as $item) {
        same($item['common'], Decoys::siteHeaders($item['samples']));
        same($item['expect'], Decoys::dress($item['headers'], $item['common'], hex2bin($item['seed']), $item['path']));
    }
});

check('tripwire tokens, the hidden field and the fake openapi.json', function () use ($data) {
    $w = $data['tripwires'];
    foreach ($w['tokens'] as $item) {
        same($item['token'], Decoys::tripwireToken($item['secret'], $item['place'], $item['ip'], $item['when']), json_encode($item));
    }
    foreach ($w['reads'] as $item) {
        same($item['expect'], Decoys::readTripwire($item['secret'], $item['token']), $item['token']);
    }
    foreach ($w['fields'] as $item) {
        if (!empty($item['error'])) {
            throws(fn () => Decoys::tripwireField($w['token'], $item['name']), json_encode($item['name']));
        } else {
            same($item['field'], Decoys::tripwireField($w['token'], $item['name']));
        }
    }
    same($w['openapi'], Decoys::tripwireOpenapi($w['token']));
    same($w['openapi_callback']['openapi'], Decoys::tripwireOpenapi($w['token'], $w['openapi_callback']['domain']));
    $sh = $w['shield'];
    $at = (float) $data['t0'] + $sh['at'];
    $s = new Shield(options($sh['config'], (float) $data['t0']), null, fn (): float => $at);
    foreach ($sh['fields'] as $item) {
        same($item['field'], $s->tripwireField($item['ip']), $item['ip']);
    }
    foreach ($sh['replies'] as $item) {
        $r = $s->decoyReply($item['method'], $item['path'], $item['ip']);
        same([$item['status'], $item['headers'], $item['body']], [$r['status'], $r['headers'], $r['body']], json_encode($item));
    }
});

check('strikes outlive a track that lapsed, until strike_memory after the block ends', function () {
    $now = 1800000000.0;
    $store = new MemoryStore();
    // Each request a fresh PHP process: a new shield on the same store.
    $request = function (string $action = 'check') use (&$now, $store) {
        $s = new Shield(['mode' => 'enforce'], $store, function () use (&$now): float {
            return $now;
        });
        if ($action === 'unblock') {
            return $s->unblock('192.0.2.9');
        }
        $d = $s->check('192.0.2.9', 'GET', '/', '', ['User-Agent' => 'sqlmap/1.8.4#stable']);
        return [$d->action, $s->blocklist()];
    };
    same('block', $request()[0]);
    $now += 2 * 86400;
    $store->delete('t:192.0.2.9');                            // the track lapsed
    [$action, $blocks] = $request();
    same(['block', $now + 7200], [$action, $blocks['192.0.2.9'] ?? null], 'the doubled block');
    $now += 7200 + 7 * 86400 + 1;                             // a second past the memory
    $store->delete('t:192.0.2.9');
    [$action, $blocks] = $request();
    same(['block', $now + 3600], [$action, $blocks['192.0.2.9'] ?? null], 'a first block again');
    $now += 600;
    same(true, $request('unblock'));
    same(null, $store->get('k:192.0.2.9'), 'unblock forgets them');
});

check("a decoy surface's event keeps what a signed-in client sent: printable ASCII, 1024 characters or bytes", function () {
    // The same request as the reference's tests/test_decoy_surfaces.py.
    [$secret, $addr, $now, $events] = ['tripwire-secret-0123', '203.0.113.90', 1800000000.0, []];
    $s = new Shield(['mode' => 'enforce', 'tripwire_secret' => $secret, 'decoy_surfaces' => ['admin', 'api', 'backup'],
        'on_event' => function (array $e) use (&$events): void {
            $events[] = $e;
        }], new MemoryStore(), function () use (&$now): float {
            return $now;
        });
    $s->check($addr, 'GET', '/', '', ['User-Agent' => 'sqlmap/1.8.4#stable']);
    $now += 1;
    $d = $s->check($addr, 'POST', '/admin/users', "a=%00\u{e9}", ['Content-Type' => 'application/x-www-form-urlencoded',
        'Cookie' => 'ops_session=' . Decoys::tripwireToken($secret, 'admin', $addr, 1800000000)],
        "name=\x00\x1b[31m\xff" . str_repeat('x', 2000));
    $e = end($events);
    same(['admin', 'decoy', 'a=%00.', 'name=..[31m.' . str_repeat('x', 1012)], [$d->decoy, $e['action'], $e['query'], $e['body']]);
});

/** Whether $lines follow one another in one chain, as spec/SPEC.md "Event chain" says. */
function linked(array $lines, string $secret, string $zero, ?string $id = null): bool
{
    $prev = $zero;
    foreach ($lines as $k => $line) {
        $e = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
        if ($e['seq'] !== $k || $e['prev'] !== $prev || array_slice(array_keys($e), -3) !== ['chain', 'seq', 'prev']
            || !preg_match('/\A[0-9a-f]{16}\z/', $e['chain']) || $e['chain'] !== ($id ?? json_decode($lines[0], true)['chain'])) {
            return false;
        }
        $prev = ArtexShield\Chain::link($line, $secret);
    }
    return true;
}

check('event chain: links, the reference\'s chain read back, and one chain for every worker on a store', function () use ($data, $files) {
    $zero = $data['event_chain']['zero'];
    same(ArtexShield\Chain::ZERO, $zero);
    foreach ($data['event_chain']['links'] as $item) {
        same($item['link'], ArtexShield\Chain::link($item['text'], $item['secret']), json_encode($item));
    }
    $ref = $data['event_chain']['chain'];
    same([true, false, false], [linked($ref['lines'], $ref['secret'], $zero, $ref['id']),
        linked(array_slice($ref['lines'], 1), $ref['secret'], $zero), linked($ref['lines'], '', $zero)]);
    throws(fn () => Config::make(['event_chain_secret' => 'chain-key']), 'event_chain_secret without event_chain');
    foreach (['', 'chain-key'] as $secret) {
        $dir = $files ? sys_get_temp_dir() . '/artex-chain-' . bin2hex(random_bytes(4)) : null;
        if ($dir !== null) {
            mkdir($dir);
        }
        if (function_exists('wp_cache_get')) {
            $GLOBALS['__cache'] = [];                                   // nothing left from the cases before
        }
        $store = $dir !== null ? new FileStore($dir) : (function_exists('wp_cache_get') ? new ObjectCacheStore() : new MemoryStore());
        [$lines, $seen] = [[], []];
        foreach (['203.0.113.60', '198.51.100.61', '2001:db8::61', '192.0.2.61'] as $addr) {     // a worker each
            $shield = new Shield(['mode' => 'enforce', 'event_chain' => true, 'event_chain_secret' => $secret,
                'on_event' => function (array $e, ?string $line = null) use (&$lines, &$seen): void {
                    $lines[] = $line;
                    $seen[] = $e;
                }], $store, fn (): float => 1800000000.0);
            $shield->check($addr, 'GET', '/', '', ['User-Agent' => "sqlmap/1.8.4#stable \u{e9}\u{1f511}"]);
        }
        same(4, count($lines));
        same(true, linked($lines, $secret, $zero));
        same($lines, array_map([Shield::class, 'line'], $seen));          // on_event gets the event as written
        if ($dir !== null) {
            array_map('unlink', glob("$dir/*") ?: []);
            rmdir($dir);
        }
    }
    $plain = [];
    (new Shield(['on_event' => function (array $e) use (&$plain): void {
        $plain[] = func_num_args();
        $plain[] = $e;
    }]))->check('203.0.113.60', 'GET', '/', '', ['User-Agent' => 'sqlmap']);
    same([1, false], [$plain[0], isset($plain[1]['chain'])]);           // off: the hook gets the event alone
});

check('campaign events: who linked whom, when each client was first seen and its token given', function () {
    // The same requests as the reference's tests/test_campaigns.py (Events), each from a process of its own.
    [$secret, $x, $y, $now, $events] = ['tripwire-secret-0123', '203.0.113.80', '198.51.100.81', 1800000000.0, []];
    $store = new MemoryStore();
    $shield = function () use ($secret, $store, &$events, &$now): Shield {
        return new Shield(['mode' => 'enforce', 'tripwire_secret' => $secret, 'campaign_window' => 86400,
            'on_event' => function (array $e) use (&$events): void {
                $events[] = $e;
            }], $store, function () use (&$now): float {
                return $now;
            });
    };
    $browser = ['User-Agent' => 'Mozilla/5.0 Chrome/131.0.0.0', 'Accept' => '*/*', 'Accept-Language' => 'en-US'];
    $shield()->check($x, 'GET', '/login', '', $browser);
    $now += 40;
    $shield()->check($y, 'GET', '/', '', $browser);
    $now += 20;
    $shield()->check($y, 'GET', '/login', '', $browser + ['X-State' => Decoys::tripwireToken($secret, 'form', $x, 1800000005)]);
    same([['block', $y, '2027-01-15T08:00:40+00:00', '2027-01-15T08:00:05+00:00'],
        ['block', $x, '2027-01-15T08:00:00+00:00', null]],
        array_map(fn (array $e): array => [$e['action'], $e['ip'], $e['first'] ?? null, $e['issued'] ?? null], $events));
    same("campaign:c-$x", end($events[0]['hits']));
    same([["campaign:c-$x", "campaign:linked-by=$y"], '-', '-', '', '-', 100.0], [$events[1]['hits'], $events[1]['method'],
        $events[1]['path'], $events[1]['ua'], $events[1]['ref'], $events[1]['score']]);
    same([$y, $x], array_keys($shield()->blocklist()));
    same(['id' => "c-$x", 'c' => 1800000060.0, 'l' => 1800000060.0, 'm' => [$x, $y]], $store->get("cg:c-$x"));
    same(true, $shield()->unblock($x));
    same([null, [$y]], [$store->get("cm:$x"), $store->get("cg:c-$x")['m']]);
});

check('the client check script', fn () => same(str_replace('PATH', '"/_artex/check"', $data['client_check_script']),
    ClientCheck::script('/_artex/check')));

check('every pattern reads the probe texts as Python does', function () use ($data) {
    $sig = Signatures::get();
    $table = [];
    foreach ($sig['hard_ua'] as [$rx, , $label]) {
        $table["hard_ua:$label"] = $rx;
    }
    foreach ($sig['soft_ua'] as [$rx, , $label]) {
        $table["soft_ua:$label"] = $rx;
    }
    foreach ($sig['payloads'] as [$rx, $label]) {
        $table["payloads:$label"] = $rx;
    }
    foreach ($sig['oob'] as [$rx, $label]) {
        $table["oob:$label"] = $rx;
    }
    foreach (['assessment_ua', 'browser_ua', 'crawler_ua', 'sensitive_paths', 'missing_sensitive', 'recon_paths',
                 'cache_buster_name', 'search_path', 'serialized_artifact', 'artifact_listing', 'tripwire_token',
                 'aws_signature', 's3_host'] as $name) {
        $table[$name] = $sig[$name];
    }
    $wrong = [];
    $texts = $data['pattern_probes']['texts'];
    foreach ($data['pattern_probes']['matches'] as $name => $want) {
        foreach ($texts as $i => $text) {
            $got = Signatures::search($table[$name], $text) ? '1' : '0';
            if ($got !== $want[$i]) {
                $wrong[] = "$name on " . json_encode($text) . ": $got, Python {$want[$i]}";
            }
        }
    }
    same([], $wrong);
});

check('the signature patterns are spec/patterns.json', fn () => same(
    file_get_contents("$spec/patterns.json"), file_get_contents(dirname(__DIR__) . '/artex-shield/patterns.json'),
    'copy spec/patterns.json to ports/php/artex-shield/patterns.json'));

check('patterns.php is patterns.json, translated (php build.php)', fn () => same(Signatures::fromJson(),
    require dirname(__DIR__) . '/artex-shield/patterns.php'));

check("addresses are read and written as Python's ipaddress does", function () {
    $cases = [['2001:db8:6:002::1', '2001:db8:6:2::/64'], ['::ffff:1.2.3.4', '1.2.3.4'], ['1.2.3.4', '1.2.3.4'],
        ['fe80::1%eth0', 'fe80::/64'], ['2001:0:0:1::1', '2001:0:0:1::/64'], ['::1', '::/64'], ['01.2.3.4', 'invalid'],
        ['1:2:3:4:5:6:7:8', '1:2:3:4::/64'], ['1::2:3:4:5:6:7', '1:0:2:3::/64'], ['::', '::/64'], ['1.2.3', 'invalid'],
        ['1:2:3:4:5:6:1.2.3.4', '1:2:3:4::/64'], [':1:2::', 'invalid'], ['1:::2', 'invalid']];
    foreach ($cases as [$addr, $key]) {
        same($key, Ip::trackKey($addr), $addr);
    }
    same('2001:db8:5::/56', Ip::wider('2001:db8:5:ff::/64'));
    same('2001:db8:5::/48', Ip::wider('2001:db8:5::/56'));
    same(null, Ip::wider('2001:db8::/48'));
    same('10.0.0.0/8', Ip::formatNetwork(Ip::network('10.1.2.3/255.0.0.0')));
});

exit(report());
