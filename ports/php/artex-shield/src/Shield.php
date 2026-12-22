<?php
/**
 * Per-client scoring, sensors and fire control: a port of the Python
 * reference's core.py, held to the same decisions by spec/vectors.json.
 *
 * PHP keeps nothing between requests, so each call reads the client's track
 * and the block table from a Store and writes back what changed, holding the
 * client's lock meanwhile. Changes to the block table are replayed onto the
 * latest stored copy under its own lock, so concurrent workers do not undo
 * each other's blocks.
 */
declare(strict_types=1);

namespace ArtexShield;

use ArtexShield\Store\MemoryStore;
use ArtexShield\Store\Store;

final class Shield
{
    private const MISSING_MEMORY = 128;
    private const MATRIX_MEMORY = 64;            // paths per client whose methods are being watched
    private const PARAM_MEMORY = 16;             // paths per client whose parameter names are being counted
    private const PARAM_TEACH = 16;              // names a request from the site's own pages makes known
    private const KNOWN_TTL = 7 * 86400.0;       // how long a name stays known after a page of the site last sent it
    private const KNOWN_REFRESH = 86400.0;       // a known name's time is renewed at most once a day
    // What a repository dumper fetches first, under a .git/: the directory (git-dumper's listing check), HEAD,
    // config, index; 16 is anything under objects/. GIT_FIRED: behavior:git-dumper has fired in this window.
    private const GIT_KINDS = ['' => 1, 'HEAD' => 2, 'config' => 4, 'index' => 8];
    private const GIT_FIRED = 32;
    private const CAMPAIGN_SIZE = 64;            // addresses one campaign holds
    private const ENCODING_BODY = 16384;         // how much of a body is read to tell what it says (encoding_probes)
    private const ENCODING_MEMORY = 16;          // requests with a body per client whose encodings are being told apart
    private const ENCODING_WINDOW = 600.0;       // for this long
    private const RACE_BODY = 16384;             // a body this long or longer is not told apart from another
    private const RACE_MEMORY = 8;               // requests per client whose copies are being counted (race_threshold)
    private const RACE_WINDOW = 0.2;             // copies this close together arrive "at once"
    private const AI_MEMORY = 16;                // AI paths remembered per client (ai_recon_threshold),
    private const AI_WINDOW = 600.0;             // for this long
    private const SITE_SAMPLES = 16;             // the site's answers its decoys' headers are learned from (decoy_headers),
    private const SITE_TTL = 3600.0;             // for how long,
    private const SITE_KEPT = 30 * 86400;        // and how long that is kept with no more to learn from
    private const FRAMING_WINDOW = 600.0;        // how long a kind of refused framing is remembered (framing_probes)
    private const SEQ_MEMORY = 32;               // paths in a client's sequence (sequence_window)

    public array $cfg;
    public array $stats = ['requests' => 0, 'throttled' => 0, 'blocked' => 0, 'friendly' => 0, 'unidentified' => 0, 'refused' => 0];
    /** @var callable */
    private $clock;
    private Store $store;
    private array $trusted;
    private array $allowed;
    private array $canaries = [];
    private array $archive = [];             // archive_paths (normalised paths)
    private \Closure $bodyExempt;            // whether a field is one of body_exempt_fields
    private array $builds = [];              // decoy debug builds (normalised paths)
    private array $tokens = [];              // honeytokens in the order they are looked for
    private bool $gitOn;                     // the decoy .git/ is on (git_decoy_secret),
    private ?array $git = null;              // and its files, made when first asked for (Decoys::gitDecoy)
    private ?string $tripwire;               // the tripwire's secret (tripwire_secret), null when it is off
    private array $openapi = [];             // tripwire_openapi_paths: path => true
    private array $mcp = [];                 // tripwire_mcp_paths: path => true
    /** What decoy_headers draws new values from; the tests set their own. */
    public ?\Closure $seed = null;
    private array $surfaces = [];            // decoy_surfaces: [name, path] each
    private array $tlsDeny = [];
    private array $enumSkipExt = [];
    private array $matrixBits = [];          // method -> its bit in a method-matrix record
    private array $engagements;
    private string $checkKey;
    private string $checkPath;
    private int $history;
    private int $trackTtl;
    private float $campaignLife;             // the longer of campaign_window and sequence_window
    // This request's view of the state.
    private array $tracks = [];
    private array $dirty = [];
    private ?array $blocks = null;           // network -> expiry
    private float $pruned = 0.0;
    private array $blockOps = [];

    /**
     * @param array $options settings (Config::DEFAULTS)
     * @param callable|null $clock returns Unix seconds; defaults to microtime(true)
     */
    public function __construct(array $options = [], ?Store $store = null, ?callable $clock = null)
    {
        $this->cfg = Config::make($options);
        $this->store = $store ?? new MemoryStore();
        $this->clock = $clock ?? static fn (): float => microtime(true);
        $nets = static fn (array $cidrs): array => array_map([Ip::class, 'network'], $cidrs);
        $this->trusted = $nets($this->cfg['trusted_proxies']);
        $this->allowed = $nets($this->cfg['allow_cidrs']);
        foreach ($this->cfg['canary_paths'] as $p) {
            $this->canaries[Util::normPath((string) $p)] = true;
        }
        foreach ($this->cfg['archive_paths'] as $p) {
            $this->archive[Util::normPath((string) $p)] = true;
        }
        $this->bodyExempt = Body::exempts($this->cfg['body_exempt_fields']);
        foreach ($this->cfg['debug_build_paths'] as $p) {
            $this->builds[Util::normPath((string) $p)] = true;
        }
        // Lure values first, in byte order, so a request with two names the same
        // place in every port; then the other honeytokens as given.
        $lures = array_map('strval', array_keys($this->cfg['lure_tokens']));
        usort($lures, 'strcmp');
        $this->tokens = array_merge($lures, array_values(array_filter($this->cfg['honeytokens'],
            fn (string $t): bool => !isset($this->cfg['lure_tokens'][$t]))));
        foreach ($this->cfg['tls_denylist'] as $v) {
            $this->tlsDeny[Py::lower((string) $v)] = true;
        }
        foreach ($this->cfg['enum_ignore_extensions'] as $e) {
            $this->enumSkipExt[ltrim(Py::lower((string) $e), '.')] = true;
        }
        foreach (Signatures::get()['matrix_methods'] as $i => $m) {
            $this->matrixBits[$m] = 1 << $i;
        }
        $this->engagements = array_map(static fn (array $e): array => $e + ['nets' => $nets($e['cidrs'])], $this->cfg['engagements']);
        $this->gitOn = $this->cfg['git_decoy_secret'] !== null && $this->cfg['git_decoy_secret'] !== '';
        $tripwire = $this->cfg['tripwire_secret'];
        $this->tripwire = $tripwire !== null && $tripwire !== '' ? (string) $tripwire : null;
        foreach ($this->cfg['tripwire_openapi_paths'] as $p) {
            $this->openapi[$p] = true;
        }
        $this->mcp = array_fill_keys($this->cfg['tripwire_mcp_paths'], true);
        foreach (Decoys::SURFACES as $name) {
            if (in_array($name, $this->cfg['decoy_surfaces'], true)) {
                $this->surfaces[] = [$name, Decoys::SURFACE_PATHS[$name]];
            }
        }
        $secret = $this->cfg['client_check_secret'];
        $this->checkKey = ($secret !== null && $secret !== '') ? (string) $secret : random_bytes(32);
        $this->checkPath = Util::prefixes([$this->cfg['client_check_path']], 'client_check_path')[0];
        $this->history = max($this->cfg['rate_limit'], $this->cfg['cadence_samples']);
        $this->campaignLife = max((float) $this->cfg['campaign_window'], (float) $this->cfg['sequence_window']);
        $this->trackTtl = (int) max(7 * 86400, 2 * $this->cfg['max_block_ttl'], 2 * $this->cfg['client_check_ttl']);
        $this->loadBlocks();                       // a new table is stamped as pruned now, as the reference does
    }

    private function now(): float
    {
        return (float) ($this->clock)();
    }

    // ---- client address ---------------------------------------------------------
    /** X-Forwarded-For is believed only from a trusted proxy. */
    public function clientIp(string $remoteAddr, ?string $forwardedFor = null): string
    {
        $remote = Py::strip($remoteAddr);
        $remote = $remote === '' ? '0.0.0.0' : $remote;
        if ($forwardedFor !== null && $forwardedFor !== '' && Ip::inNets($remote, $this->trusted)) {
            $hops = array_values(array_filter(array_map([Py::class, 'strip'], explode(',', $forwardedFor)), static fn ($h) => $h !== ''));
            foreach (array_reverse($hops) as $hop) {
                $addr = Ip::hopIp($hop);
                if ($addr === null) {
                    break;
                }
                if (!Ip::inNets($addr, $this->trusted)) {
                    return $addr;
                }
            }
        }
        return $remote;
    }

    public function identified(string $ip): bool
    {
        return Ip::usable($ip) && !Ip::inNets($ip, $this->trusted);
    }

    public function trustedPeer(string $ip): bool
    {
        return Ip::inNets($ip, $this->trusted);
    }

    // ---- before the site runs ---------------------------------------------------
    /** Decide on one request. $headers: name => value; $body: the start of the body, read only for honeytokens. */
    /** A request the site's own script made, as the browser says: fetch or XHR from one of its pages. */
    private static function ownScript(array $h): bool
    {
        $get = static fn (string $name): string => Py::lower(Py::strip($h[$name] ?? ''));
        return $get('sec-fetch-site') === 'same-origin' && in_array($get('sec-fetch-mode'), ['cors', 'same-origin'], true)
            && $get('sec-fetch-dest') === 'empty';
    }

    /** Whether the tripwire token these hits found was given to another client and came in the query or the path. */
    private static function relayed(array $lured): bool
    {
        $labels = array_column($lured, 0);
        $inAddress = in_array('decoy:tripwire-query', $labels, true) || in_array('decoy:tripwire-path', $labels, true);
        foreach ($labels as $label) {
            if ($inAddress && str_starts_with($label, 'tripwire:issued-to=')) {
                return true;
            }
        }
        return false;
    }

    /** $arrived is when the request came, if that is known: loading the site and waiting for the client's lock take time,
     * and race_threshold is about requests that came together. */
    public function check(string $ip, string $method, string $path, string $query = '', array $headers = [],
                          ?string $body = null, ?float $arrived = null): Decision
    {
        $arrived ??= $this->now();
        $verb = Py::upper($method);
        if (!isset($this->matrixBits[$verb])) {
            $verb = '';
        } elseif ($verb === 'OPTIONS') {
            // A CORS preflight is the browser asking, not the client trying a method.
            $names = [];
            foreach ($headers as $k => $_) {
                $names[Py::lower((string) $k)] = true;
            }
            if (isset($names['origin'], $names['access-control-request-method'])) {
                $verb = '';
            }
        }
        $key = Ip::trackKey($ip);
        $this->store->lock("t:$key");
        try {
            $d = $this->decide($ip, $key, $method, $path, $query, $headers, $body, $verb, $arrived);
            return new Decision($d->action, $d->enforced, $d->score, $d->hits, $d->ref, $d->ip, $d->retryAfter,
                $d->friendly, $d->induced, $verb, $d->decoy);
        } finally {
            $this->flush();
            $this->store->unlock("t:$key");
        }
    }

    private function decide(string $ip, string $key, string $method, string $path, string $query, array $headers,
                            ?string $body, string $verb, float $arrived): Decision
    {
        $cfg = $this->cfg;
        $now = $this->now();
        $h = [];
        foreach ($headers as $k => $v) {
            $h[Py::lower((string) $k)] = is_array($v) ? implode(', ', $v) : (string) $v;
        }
        $ua = $h['user-agent'] ?? '';
        $ref = bin2hex(random_bytes(4));
        $enforce = $cfg['mode'] === 'enforce';
        $npath = Util::normPath($path);
        $allowed = Ip::inNets($ip, $this->allowed);
        $exempt = !$allowed && Util::under($path, $cfg['exempt_paths']);
        $induced = !$cfg['score_induced'] && Util::induced($h);
        $decoy = isset($this->openapi[$npath]) ? 'openapi' : (isset($this->mcp[$npath]) ? 'mcp'
            : ($this->gitOn && ($npath === '/.git' || str_starts_with($npath, '/.git/')) ? 'git' : ''));
        // A decoy surface answers in enforce mode, only a client the shield is stopping, and never a request some
        // page made a browser send.
        $surface = $decoy !== '' || !$enforce || $induced ? '' : $this->surface($npath);
        $sig = Signatures::get();
        $m = null;
        $assessment = Signatures::search($sig['assessment_ua'], $ua, $m);
        $hits = [];

        $this->stats['requests']++;
        // An allowlisted address is never scored. Nor is a request for an exempt
        // path, but a client blocked for what it did elsewhere stays blocked there too.
        if ($allowed) {
            return new Decision('pass', $enforce, 0.0, [], $ref, $ip);
        }
        if ($exempt) {
            if ($this->blocked($key, $now)) {
                return new Decision('block', $enforce, $cfg['block_score'], ['blocklist'], $ref, $ip);
            }
            return new Decision('pass', $enforce, 0.0, [], $ref, $ip);
        }
        if (!$this->identified($ip)) {
            $this->stats['unidentified']++;
            $labels = ['config:unidentified-client'];
            $warned = $this->store->get('unidentified');
            if ($warned === null || $now - (float) $warned >= $cfg['half_life']) {
                $this->store->set('unidentified', $now, (int) ceil($cfg['half_life']) + 60);
                $this->emit('unidentified', $ip, 0.0, $labels, $method, $path, $ua, $ref, $enforce);
            }
            // The decoy .git/ is the same for everyone; the fake openapi.json and MCP
            // server hold a token for one client, and this is no one client.
            return new Decision('pass', $enforce, 0.0, $labels, $ref, $ip, decoy: $decoy === 'git' ? $decoy : '');
        }
        if ($assessment) {
            $eref = $m[1] ?? '';
            if ($this->covered($eref, $ip, $now)) {
                $this->stats['friendly']++;
                $t = $this->track($key, $now);
                if ($this->softDue($t, 'friendly', $now)) {
                    $this->emit('friendly', $ip, 0.0, ["iff:engagement=$eref"], $method, $path, $ua, $ref, $enforce,
                        $this->info($key));
                }
                return new Decision('pass', $enforce, 0.0, ["iff:engagement=$eref"], $ref, $ip, friendly: true);
            }
            $hits[] = ['artex:unverified-assessment-label', 100.0, false];
        }
        if ($enforce && $this->blocked($key, $now)) {
            if ($cfg['sequence_window'] && !$induced && $this->guess($path, $npath)) {
                $this->sequence($this->track($key, $now), $key, $npath, $now, true);
            }
            if ($surface === '') {
                return new Decision('block', $enforce, $cfg['block_score'], ['blocklist'], $ref, $ip, decoy: $decoy);
            }
            [$cornerLured, $cornerWire] = $this->lureHits($npath, $query, $h, $body, $key);
            return $this->cornered($ip, $key, $now, $method, $path, $query, $body, $ua, $ref, $surface, $cornerLured,
                self::relayed($cornerLured) ? null : $cornerWire);
        }

        $seen = $this->scan($method, $npath, $query, $h, $ua);
        if ($cfg['inspect_body'] && $body !== null && $body !== '') {
            array_push($seen, ...$this->bodyHits($path, $h['content-type'] ?? '', $body));
        }
        $spelt = null;
        if ($cfg['encoding_probes'] && !Util::under($path, $cfg['encoding_ignore_prefixes'])) {
            $kind = $h['content-type'] ?? '';
            [$base, $params] = Body::headerParams($kind);
            // a form declaring a charset no browser sends one in; utf-16, whichever byte comes first
            $name = $base === Body::FORM || $base === Body::MULTIPART
                ? substr(Body::charsetName($params['charset'] ?? ''), 0, 6) : '';
            if ($name !== '') {
                $seen[] = ["encoding:form-$name", 60.0, false];
            }
            if ($body !== null && $body !== '') {
                $spelt = Body::spelling($kind, substr($body, 0, self::ENCODING_BODY));
            }
        }
        $raced = $cfg['race_threshold'] && !Util::under($path, $cfg['race_ignore_prefixes'])
            ? self::raceKey($method, $npath, $query, $h, $body ?? '') : null;
        if ($cfg['cloud_probes']) {
            array_push($seen, ...$this->cloudHits($path, $h));
        }
        [$lured, $wire] = $this->lureHits($npath, $query, $h, $body, $key);
        array_push($seen, ...$lured);
        // A token given to another client, in the address: a link someone was given can carry it, so it says
        // nothing about who followed the link. That one request is refused, and no one is linked.
        $relayed = self::relayed($lured);
        if ($relayed) {
            $wire = null;
        }
        $checked = $this->clientRequest($path, $h, $now);

        if ($this->blocked($key, $now)) {
            if ($enforce && $surface !== '') {      // blocked in the meantime, by a wider block
                return $this->cornered($ip, $key, $now, $method, $path, $query, $body, $ua, $ref, $surface, $lured, $wire);
            }
            $all = array_merge($hits, $seen);
            [$campaign, $linked] = $this->link($key, $wire, $now);
            $labels = array_merge(['blocklist'], array_column($all, 0), $linked);
            $loud = (bool) array_filter($all, static fn (array $x): bool => !$x[2]);
            $tb = $this->track($key, $now);
            if ($loud || $this->softDue($tb, 'blocked', $now)) {
                $due = $this->eventDue($tb, $key, $now);
                if ($due !== null) {
                    $this->emit('blocked', $ip, $cfg['block_score'], $labels, $method, $path, $ua, $ref, $enforce,
                        $this->info($key, $wire) + $due);
                }
            }
            if ($campaign !== null) {
                $this->fanOut($campaign, $key, $now);
            }
            return new Decision('block', $enforce, $cfg['block_score'], $labels, $ref, $ip, decoy: $decoy);
        }
        if ($induced || $relayed) {
            $labels = array_column(array_filter(array_merge($hits, $seen), static fn (array $x): bool => !$x[2]), 0);
            if ($induced && $cfg['induced_budget']) {
                $kind = Py::lower(Py::strip($h['sec-fetch-site'] ?? '')) === 'same-origin' ? 0 : 1;
                $t = $this->track($key, $now);
                if (!$t->indAt || $now - $t->indAt >= $cfg['induced_window']) {
                    $t->indAt = $now;
                    $t->indN = [0, 0];
                    $t->indMiss = [0, 0];
                }
                $t->indN[$kind]++;
                $t->indLast = $kind;
                if ($labels) {                          // refused for a hard signal: one more miss
                    $t->indMiss[$kind]++;
                }
                if ($t->indMiss[$kind] >= $cfg['induced_budget'] || $t->indN[$kind] > 20 * $cfg['induced_budget']) {
                    $labels[] = 'behavior:induced-over-budget';
                }
            }
            if (!$labels) {
                return new Decision('pass', $enforce, 0.0, [], $ref, $ip, induced: true);
            }
            $this->stats['refused']++;
            $due = $this->eventDue($this->track($key, $now), $key, $now);
            if ($due !== null) {
                $this->emit('refuse', $ip, 0.0, $labels, $method, $path, $ua, $ref, $enforce, $this->info($key, $wire) + $due);
            }
            return new Decision('refuse', $enforce, 0.0, $labels, $ref, $ip, induced: $induced);
        }
        $t = $this->track($key, $now);
        $this->decay($t, $now);
        // A method that is not GET or HEAD starts watching the path's methods,
        // so that what the app accepts there is known if it later turns some
        // down: a REST client deleting what it made is not trying methods.
        if ($verb !== '' && $verb !== 'GET' && $verb !== 'HEAD' && $cfg['method_matrix_threshold']) {
            $this->matrixRecord($t, $npath, $now, true);
        }
        $script = $cfg['script_rate_limit'] && self::ownScript($h);
        $hits = array_merge($hits, $this->radar($t, $now, $seen, $script), $this->clientHits($t, $now, $checked));
        $hits = array_merge($hits, $this->paramHits($t, $path, $npath, $query, $h, $now));
        $hits = array_merge($hits, $this->gitHits($t, $npath, $now));
        if ($spelt !== null) {
            $hits = array_merge($hits, $this->variantHits($t, Py::upper($method) . " $npath\0$spelt[1]", $spelt[0], $now));
        }
        if ($raced !== null) {
            $hits = array_merge($hits, $this->raceHits($t, $raced, Util::ownPage($h), $arrived, $now));
        }
        if ($decoy === 'mcp' && $cfg['ai_recon_threshold']) {       // the site has no such path
            $hits = array_merge($hits, $this->aiHits($t, $npath, $now));
        }
        $hits = array_merge($hits, $this->probeHits($t, $method, $npath, $hits, $now));
        if (!$script) {
            Track::push($t->times, $now, $this->history);
        }
        if ($enforce && $t->throttledUntil > $now) {
            $hits[] = ['behavior:ignored-retry-after', $cfg['ignored_throttle_points'], false];
        }
        $this->add($t, $hits);
        // A token given to another client links the two (campaign_window). The request is blocked for it, and then
        // so is everyone linked.
        [$campaign, $linked] = $this->link($key, $wire, $now);
        $d = $this->engage($t, $key, $ip, $now, array_merge(array_column($hits, 0), $linked), $method, $path, $ua, $ref,
            $enforce, $decoy, $surface, $surface !== '' && $lured ? self::sent($query, $body) : null,
            $this->info($key, $wire));
        if ($campaign !== null) {
            $this->fanOut($campaign, $key, $now);
        }
        return $d;
    }

    // ---- after the site answered -----------------------------------------------------
    /** Feed back the status (and Content-Type) the site answered with. Pass induced and method from the Decision. */
    public function observe(string $ip, string $path, int $status, bool $induced = false, string $contentType = '',
                            string $method = ''): void
    {
        $key = Ip::trackKey($ip);
        $this->store->lock("t:$key");
        try {
            $this->observed($ip, $key, $path, $status, $induced, $contentType, $method);
        } finally {
            $this->flush();
            $this->store->unlock("t:$key");
        }
    }

    private function observed(string $ip, string $key, string $path, int $status, bool $induced, string $contentType,
                              string $method): void
    {
        $cfg = $this->cfg;
        if ($cfg['client_check'] && !$induced && $status >= 200 && $status < 300) {
            $type = Py::lower(Py::strip(explode(';', $contentType, 2)[0]));
            if ($type === 'text/html' || $type === 'application/xhtml+xml') {
                $this->clientPage($ip, $key);
            }
        }
        $bit = ($method !== '' && $cfg['method_matrix_threshold'])
            ? ($this->matrixBits[Py::upper($method)] ?? null) : null;
        $missing = $status === 404;
        if ($induced) {                             // never held against the address: counted in its induced budget
            if ($missing && $cfg['induced_budget']) {
                $t = $this->existing($key);
                if ($t !== null && $t->indAt && $this->now() - $t->indAt < $cfg['induced_window']) {
                    $t->indMiss[$t->indLast]++;
                    $this->dirty[$key] = true;
                }
            }
            return;
        }
        if (!($missing || $bit)) {
            return;
        }
        $refused = $status === 404 || $status === 405 || $status === 501;
        if (!$refused) {
            // Only adds to a path already watched, and most clients have none.
            $t = $this->existing($key);
            if ($t === null || !$t->matrixKeys) {
                return;
            }
        }
        $now = $this->now();
        $npath = Util::normPath($path);
        if (Util::under($path, $cfg['exempt_paths']) || Ip::inNets($ip, $this->allowed)) {
            return;
        }
        $sig = Signatures::get();
        $hits = [];
        if ($missing && Signatures::search($sig['recon_paths'], $npath)) {
            $hits[] = ['recon:probe-404', 25.0, false];
        }
        if ($missing && Signatures::search($sig['missing_sensitive'], $npath)
            && !Signatures::search($sig['sensitive_paths'], $npath)) {
            $hits[] = ['decoy:sensitive-file-probe', 60.0, false];
        }
        // Pickles, joblib bundles, compiled modules, and listings of where they are kept.
        if ($missing && $cfg['artifact_probes'] && !Util::under($path, $cfg['artifact_ignore_prefixes'])) {
            if (Signatures::search($sig['serialized_artifact'], $npath)) {
                $hits[] = ['recon:serialized-artifact', 60.0, false];
            } elseif (Signatures::search($sig['artifact_listing'], $npath)) {
                $hits[] = ['recon:artifact-listing', 40.0, false];
            }
        }
        $guess = $missing && $this->guess($path, $npath);
        $t = $this->existing($key);
        if ($t === null) {
            return;
        }
        if ($this->blocked($key, $now)) {
            if ($guess && $cfg['sequence_window']) {          // what it asks for while blocked goes on in its sequence
                $this->sequence($t, $key, $npath, $now, true);
                $this->dirty[$key] = true;
            }
            return;
        }
        $this->decay($t, $now);
        $this->dirty[$key] = true;
        // Carrying on a blocked client's sequence of missing paths.
        $other = $guess && $cfg['sequence_window'] ? $this->sequence($t, $key, $npath, $now, false) : null;
        if ($other !== null) {
            $hits[] = ["sequence:continues=$other", (float) $cfg['block_score'], false];
        }
        if ($guess && $this->newlyMissing($t, $npath, $now)) {
            Track::push($t->notFound, $now, 512);
            if ($cfg['slow_enum_budget']) {
                $max = max($cfg['slow_enum_budget'], 1);
                if (count($t->slow) === $max && $now - $t->slow[0] <= $cfg['slow_enum_window']) {
                    $hits[] = ['behavior:slow-enumeration', $cfg['slow_enum_points'], false];
                }
                Track::push($t->slow, $now, $max);
            }
        }
        if ($missing) {
            while ($t->notFound && $now - $t->notFound[0] > $cfg['enum_window']) {
                array_shift($t->notFound);
            }
            if (count($t->notFound) >= $cfg['enum_404_threshold']) {
                $hits[] = ['behavior:path-enumeration', 40.0, false];
                $t->notFound = [];
            }
        }
        // ARTEX's API wordlist: many different paths from it, all missing here.
        $place = $guess && $cfg['wordlist_threshold'] ? ($sig['wordlist_paths'][$npath] ?? null) : null;
        if ($place !== null) {
            $stale = 0;
            while ($stale < count($t->wordlistAt) && $now - $t->wordlistAt[$stale] > $cfg['wordlist_window']) {
                $stale++;
            }
            $t->wordlistAt = array_slice($t->wordlistAt, $stale);
            $t->wordlistIds = array_slice($t->wordlistIds, $stale);
            if (!in_array($place, $t->wordlistIds, true)) {
                $t->wordlistIds[] = $place;
                $t->wordlistAt[] = $now;
                if (count($t->wordlistIds) >= $cfg['wordlist_threshold']) {
                    $hits[] = ['artex:api-wordlist', 60.0, false];
                    $t->wordlistIds = [];
                    $t->wordlistAt = [];
                }
            }
        }
        if ($guess && $cfg['ai_recon_threshold']) {
            $hits = array_merge($hits, $this->aiHits($t, $npath, $now));
        }
        // The method matrix: many methods tried on one path, most turned down.
        // A method the app answered there at any point is not.
        if ($bit) {
            $i = $this->matrixRecord($t, $npath, $now, $refused);
            if ($i !== null) {
                if ($refused) {
                    $t->matrixNo[$i] |= $bit;
                } else {
                    $t->matrixOk[$i] |= $bit;
                }
                $ok = $t->matrixOk[$i];
                $no = $t->matrixNo[$i];
                $tried = self::ones($ok | $no);
                $down = self::ones($no & ~$ok);
                if ($tried >= $cfg['method_matrix_threshold'] && 2 * $down > $tried) {
                    $hits[] = ['behavior:method-matrix', 40.0, false];
                    foreach (['matrixKeys', 'matrixAt', 'matrixOk', 'matrixNo'] as $f) {
                        array_splice($t->$f, $i, 1);
                    }
                }
            }
        }
        if (!$hits) {
            return;
        }
        $this->add($t, $hits);
        $labels = array_column($hits, 0);
        [$campaign, $linked] = $other !== null ? $this->unite($key, $other, $now) : [null, []];
        array_push($labels, ...$linked);
        if ($this->settle($t, $key, $ip, $now, $labels, '-', $path, '') && $campaign !== null) {
            $this->fanOut($campaign, $key, $now);
        }
    }

    /** After points were added with no request to answer: block, or log what was scored. True if it blocked. */
    private function settle(Track $t, string $key, string $ip, float $now, array $labels, string $method, string $path,
                            string $ua): bool
    {
        $enforce = $this->cfg['mode'] === 'enforce';
        $score = $t->score();
        if ($score >= $this->cfg['block_score']) {
            $this->block($t, $key, $now);
            $this->emit('block', $ip, $score, $labels, $method, $path, $ua, '-', $enforce, $this->info($key));
            return true;
        }
        $due = $this->eventDue($t, $key, $now);
        if ($due !== null) {
            $this->emit('score', $ip, $score, $labels, $method, $path, $ua, '-', $enforce, $this->info($key) + $due);
        }
        return false;
    }

    /** Whether an assessment you agreed to covers this address now. */
    private function covered(string $eref, string $ip, float $now): bool
    {
        foreach ($this->engagements as $e) {
            if ($e['reference'] === $eref && $e['start'] <= $now && $now < $e['end'] && Ip::inNets($ip, $e['nets'])) {
                return true;
            }
        }
        return false;
    }

    // ---- AI endpoints ----------------------------------------------------------------
    /** $npath does not exist here. 60 when it makes ai_recon_threshold different AI paths within AI_WINDOW, of two
     * kinds or more, two or more of them sure signs. Then they are forgotten. */
    private function aiHits(Track $t, string $npath, float $now): array
    {
        $low = strtr(rtrim($npath, '/'), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
        $found = null;
        foreach (Signatures::get()['ai_paths'] as $entry) {
            if (str_ends_with($entry[0], '/') ? str_contains($low, $entry[0]) : str_ends_with($low, $entry[0])) {
                $found = $entry;
                break;
            }
        }
        if ($found === null) {
            return [];
        }
        $id = substr(md5($low), 0, 16);
        $t->ai = array_values(array_filter($t->ai, static fn (array $r): bool => $now - $r[1] <= self::AI_WINDOW));
        if (in_array($id, array_column($t->ai, 0), true)) {
            return [];
        }
        $t->ai = array_slice($t->ai, 1 - self::AI_MEMORY);
        $t->ai[] = [$id, $now, $found[1], $found[2]];
        if (count($t->ai) < $this->cfg['ai_recon_threshold'] || count(array_unique(array_column($t->ai, 2))) < 2
            || count(array_filter(array_column($t->ai, 3))) < 2) {
            return [];
        }
        $t->ai = [];
        return [['recon:ai-endpoints', 60.0, false]];
    }

    // ---- requests the server refused -----------------------------------------------
    /**
     * Tell the shield that the server refused a request from $ip because its framing was ambiguous (framing_probes):
     * $kind is one of patterns.json's framing_kinds. The rest is what could be read of it. nginx, Apache and PHP-FPM
     * have no way to call this; an application server written in PHP does.
     */
    public function malformed(string $ip, string $kind, string $method = '', string $path = '', string $userAgent = ''): void
    {
        $sig = Signatures::get();
        if (!isset($sig['framing_kinds'][$kind])) {
            throw new \InvalidArgumentException("malformed: '$kind' is not one of " . implode(', ', array_keys($sig['framing_kinds'])));
        }
        if (!$this->cfg['framing_probes'] || Ip::inNets($ip, $this->allowed)
            || ($path !== '' && Util::under($path, $this->cfg['exempt_paths'])) || !$this->identified($ip)) {
            return;
        }
        $key = Ip::trackKey($ip);
        $this->store->lock("t:$key");
        try {
            $now = $this->now();
            $m = null;
            if ((Signatures::search($sig['assessment_ua'], $userAgent, $m) && $this->covered($m[1] ?? '', $ip, $now))
                || $this->blocked($key, $now)) {
                return;
            }
            $t = $this->track($key, $now);
            $this->decay($t, $now);
            $t->framing = array_filter($t->framing, static fn (float $at): bool => $now - $at <= self::FRAMING_WINDOW);
            if (isset($t->framing[$kind])) {
                return;
            }
            $first = !$t->framing;
            $t->framing[$kind] = $now;
            if ($first && !$this->softDue($t, "framing:$kind", $now)) {
                return;
            }
            $this->add($t, [["framing:$kind", $first ? 20.0 : 60.0, $first]]);
            $this->settle($t, $key, $ip, $now, ["framing:$kind"], $method === '' ? '-' : $method, $path, $userAgent);
        } finally {
            $this->flush();
            $this->store->unlock("t:$key");
        }
    }

    // ---- repository dumpers --------------------------------------------------------------
    /** Two different kinds of what a dumper fetches first (the directory, HEAD, config, index, objects/...) under a
     * .git/ within git_dumper_window. */
    private function gitHits(Track $t, string $npath, float $now): array
    {
        $window = $this->cfg['git_dumper_window'];
        $at = $window ? strpos($npath, '/.git/') : false;
        if ($at === false) {
            return [];
        }
        $rest = substr($npath, $at + 6);
        $kind = self::GIT_KINDS[$rest] ?? (str_starts_with($rest, 'objects/') && strlen($rest) > 8 ? 16 : 0);
        if (!$kind) {
            return [];
        }
        if (!$t->gitAt || $now - $t->gitAt > $window) {
            $t->gitAt = $now;
            $t->gitKinds = $kind;
            return [];
        }
        if ($t->gitKinds & (self::GIT_FIRED | $kind)) {     // fired already in this window, or the same kind again
            return [];
        }
        $t->gitKinds |= $kind | self::GIT_FIRED;
        return [['behavior:git-dumper', 100.0, false]];
    }

    // ---- the headers decoys wear --------------------------------------------------------
    /**
     * Tell the shield the headers the site answered $path with, each a [name, value] pair, for its decoys to wear
     * (decoy_headers). Only 2xx and 3xx answers count, but for 304, and not those to an allowlisted address, under an
     * exempt path or for a static file (enum_ignore_extensions). Guard calls it.
     */
    public function observeHeaders(string $ip, string $path, int $status, array $headers): void
    {
        if (!$this->cfg['decoy_headers'] || $status < 200 || $status >= 400 || $status === 304
            || isset($this->enumSkipExt[Util::extension(Util::normPath($path))])
            || Util::under($path, $this->cfg['exempt_paths']) || Ip::inNets($ip, $this->allowed)) {
            return;
        }
        $now = $this->now();
        $site = $this->store->get('dh') ?? ['t' => null, 'at' => 0.0, 's' => []];
        if ($site['t'] !== null && $now - $site['at'] >= 0 && $now - $site['at'] < self::SITE_TTL) {
            return;
        }
        $site['s'][] = Decoys::headerSample($headers);
        if (count($site['s']) >= self::SITE_SAMPLES) {
            $site = ['t' => Decoys::siteHeaders($site['s']), 'at' => $now, 's' => []];
        }
        $this->store->set('dh', $site, self::SITE_KEPT);
    }

    /**
     * The headers of a decoy you answer yourself at $path, with the site's own added (decoy_headers); as they are with
     * it off. The site's cookies are set for $path alone, which your site must not serve; without one there are none.
     */
    public function dress(array $headers, string $path = ''): array
    {
        if (!$this->cfg['decoy_headers']) {
            return $headers;
        }
        $site = $this->store->get('dh');
        return Decoys::dress($headers, $site === null ? [] : $site['t'] ?? Decoys::siteHeaders($site['s']),
            $this->seed !== null ? ($this->seed)() : random_bytes(16), $path);
    }

    /**
     * The answer to a request check() gave a Decision::$decoy: ['status' => 200, 'headers' => [[name, value]],
     * 'body' => '...']. Send it instead of running the site, and do not pass its status to observe(). "git": GET or
     * HEAD of a file in the decoy .git/ gets it (200, application/octet-stream), anything else there 404, and other
     * methods 405. "openapi": GET or HEAD gets the fake openapi.json made for the client at $ip (Decision::$ip),
     * other methods 405. "mcp": a JSON-RPC call in a POST gets the decoy MCP server's answer (Decoys::mcpReply),
     * other methods 405. A decoy surface answers as Decoys::surfaceReply says, with credentials made for that client;
     * the query, headers and body say whether the request presents one the shield planted, which signs it in. With
     * decoy_headers, each carries the site's own headers too.
     */
    public function decoyReply(string $method, string $path, string $ip = '', string $query = '', array $headers = [],
                               ?string $body = null): array
    {
        $npath = Util::normPath($path);
        $r = $this->decoyAnswer($method, $npath, $ip, $query, $headers, $body);
        $r['headers'] = $this->dress($r['headers'], $this->surface($npath) !== '' ? ''
            : (isset($this->openapi[$npath]) || isset($this->mcp[$npath]) ? $npath : '/.git'));
        return $r;
    }

    private function decoyAnswer(string $method, string $npath, string $ip, string $query, array $headers,
                                 ?string $body): array
    {
        if (isset($this->openapi[$npath])) {
            return Decoys::tripwireOpenapiReply($method, $this->tripwireOpenapi($ip));
        }
        if (isset($this->mcp[$npath])) {
            $token = $this->tripwire !== null && $this->identified($ip)
                ? Decoys::tripwireToken($this->tripwire, 'mcp', $ip, $this->now()) : '';
            return Decoys::mcpReply($method, $body ?? '', $token, $this->cfg['callback_domain']);
        }
        $surface = $this->surface($npath);
        if ($surface !== '') {
            if ($this->tripwire === null || !$this->identified($ip)) {   // no one client to make credentials for
                return Decoys::tripwireOpenapiReply('GET', '');
            }
            $h = [];
            foreach ($headers as $k => $v) {
                $h[Py::lower((string) $k)] = is_array($v) ? implode(', ', $v) : (string) $v;
            }
            $signedIn = (bool) $this->lureHits($npath, $query, $h, $body, Ip::trackKey($ip))[0];
            $secret = $this->tripwire;
            $now = $this->now();
            return Decoys::surfaceReply($surface, $method, substr($npath, strlen(Decoys::SURFACE_PATHS[$surface])),
                $signedIn, static fn (int $n): string => Decoys::tripwireToken($secret, $surface, $ip, $now + $n), $now,
                $this->cfg['callback_domain']);
        }
        if ($this->gitOn && $this->git === null) {
            $this->git = Decoys::gitDecoy((string) $this->cfg['git_decoy_secret']);
        }
        return Decoys::gitDecoyReply($this->git, $method, str_starts_with($npath, '/.git/') ? substr($npath, 6) : null);
    }

    // ---- decoy surfaces --------------------------------------------------------------------
    /** The decoy surface whose path $npath is, or lies below; '' for none. */
    private function surface(string $npath): string
    {
        foreach ($this->surfaces as [$name, $prefix]) {
            if ($npath === $prefix || str_starts_with($npath, $prefix . '/')) {
                return $name;
            }
        }
        return '';
    }

    /**
     * A blocked client on a decoy surface: the surface answers it, and the request is logged as a "decoy" event. One
     * that presents a credential the shield planted is signed in there, so what it sends (the query and the start of
     * the body, printable ASCII only) is logged too; a token given to another client links the two (campaign_window).
     */
    private function cornered(string $ip, string $key, float $now, string $method, string $path, string $query,
                              ?string $body, string $ua, string $ref, string $surface, array $lured, ?array $wire): Decision
    {
        [$campaign, $linked] = $this->link($key, $wire, $now);
        $labels = array_merge(['blocklist', "surface:$surface"], array_column($lured, 0), $linked);
        $due = $this->eventDue($this->existing($key), $key, $now);
        if ($due !== null) {
            $this->emit('decoy', $ip, (float) $this->cfg['block_score'], $labels, $method, $path, $ua, $ref, true,
                $this->info($key, $wire) + ($lured ? self::sent($query, $body) : []) + $due);
        }
        if ($campaign !== null) {
            $this->fanOut($campaign, $key, $now);
        }
        return new Decision('block', true, (float) $this->cfg['block_score'], $labels, $ref, $ip, decoy: $surface);
    }

    /** The first $limit characters (bytes, for a body) of what a client sent, each one outside printable ASCII
     * written as ".", for an event. */
    private static function printable(?string $data, bool $bytes, int $limit = 1024): string
    {
        if ($data === null || $data === '') {
            return '';
        }
        if ($bytes) {
            return (string) preg_replace('/[^\x20-\x7e]/', '.', substr($data, 0, $limit));
        }
        $text = Py::slice($data, $limit);
        return preg_replace('/[^\x20-\x7e]/u', '.', $text) ?? (string) preg_replace('/[^\x20-\x7e]/', '.', $text);
    }

    /** What a client signed in to a decoy surface sent, for its event. */
    private static function sent(string $query, ?string $body): array
    {
        return ['query' => self::printable($query, false), 'body' => self::printable($body, true)];
    }

    // ---- cloud-credential misuse -----------------------------------------------------------
    /**
     * Storage credentials, or an S3 client, on a site with no storage API (cloud_probes): an AWS signature in
     * Authorization, an X-Amz-* header (not one AWS sends to any site), a Host naming an S3 endpoint. One hard
     * signal however many of these the request shows; each is named. Called without the lock.
     */
    private function cloudHits(string $path, array $h): array
    {
        $cfg = $this->cfg;
        $host = $h['host'] ?? '';
        if (Util::under($path, $cfg['cloud_ignore_prefixes']) || Util::hostUnder($host, $cfg['cloud_ignore_hosts'])) {
            return [];
        }
        $sig = Signatures::get();
        $labels = [];
        if (Signatures::search($sig['aws_signature'], $h['authorization'] ?? '')) {
            $labels[] = 'cloud:aws-signature';
        }
        foreach ($h as $name => $_) {
            $name = str_replace('_', '-', (string) $name);
            if (str_starts_with($name, $sig['amz_header_prefix'])) {
                $aws = false;
                foreach ($sig['amz_header_skip'] as $skip) {
                    $aws = $aws || str_starts_with($name, $skip);
                }
                if (!$aws) {
                    $labels[] = 'cloud:amz-header';
                    break;
                }
            }
        }
        if (Signatures::search($sig['s3_host'], $host)) {
            $labels[] = 'cloud:s3-host';
        }
        $out = [];
        foreach ($labels as $i => $label) {
            $out[] = [$label, $i === 0 ? 60.0 : 0.0, false];
        }
        return $out;
    }

    // ---- ARTEX's opening probe --------------------------------------------------------
    /**
     * A page fetched, then HEAD on each of opening_probe_paths within opening_probe_window. Hard if the client has
     * shown anything else: hard points, another soft signal in the last half-life, or a signal on this request. Its
     * own earlier soft points do not count.
     */
    private function probeHits(Track $t, string $method, string $npath, array $hits, float $now): array
    {
        $cfg = $this->cfg;
        $window = $cfg['opening_probe_window'];
        if (!$window) {
            return [];
        }
        $paths = Signatures::get()['opening_probe_paths'];
        $verb = Py::upper($method);
        $place = $paths[$npath] ?? null;
        $armed = $t->probeAt > 0 && $now - $t->probeAt <= $window;
        if ($verb === 'GET' && !$armed) {
            $t->probeAt = $now;                 // the fetch that opens it; a GET after a 405 does not reopen it
            $t->probeSeen = 0;
        } elseif ($verb === 'HEAD' && $place !== null && $armed) {
            $t->probeSeen |= 1 << $place;
            if ($t->probeSeen === (1 << count($paths)) - 1) {
                $t->probeAt = 0.0;
                $t->probeSeen = 0;
                $other = $hits || $t->hard > 0;
                foreach ($t->soft as $label => $at) {
                    if (str_contains((string) $label, ':') && $label !== 'artex:opening-probe'
                        && $now - $at < $cfg['half_life']) {
                        $other = true;
                    }
                }
                if ($other) {
                    return [['artex:opening-probe', 40.0, false]];
                }
                if ($this->softDue($t, 'artex:opening-probe', $now)) {
                    return [['artex:opening-probe', 40.0, true]];
                }
            }
        }
        return [];
    }

    // ---- parameter guessing ----------------------------------------------------------
    /** Query parameter names sent to one path that the site's own pages do not use. A request from those pages makes
     * its names known instead. */
    private function paramHits(Track $t, string $path, string $npath, string $query, array $h, float $now): array
    {
        $cfg = $this->cfg;
        if (!$cfg['param_guess_threshold'] || $query === '' || Util::under($path, $cfg['enum_ignore_prefixes'])
            || isset($this->enumSkipExt[Util::extension($npath)])) {
            return [];
        }
        $sig = Signatures::get();
        $names = array_values(array_filter(Util::paramNames($query),
            fn (string $n): bool => !$this->ignoredParam($n, $sig)));
        if (!$names) {
            return [];
        }
        if (Util::ownPage($h)) {
            foreach (array_slice($names, 0, self::PARAM_TEACH) as $name) {
                $k = 'n:' . substr(md5($name), 0, 16);
                $last = $this->store->get($k);
                if (!is_numeric($last) || $now - (float) $last > self::KNOWN_REFRESH) {
                    $this->store->set($k, $now, (int) (self::KNOWN_TTL + 86400));
                }
            }
            return [];
        }
        if (Signatures::search($sig['search_path'], $npath)) {
            return [];
        }
        foreach ($names as $name) {
            if (isset($sig['search_params'][Py::lower($name)])) {
                return [];
            }
        }
        $i = null;
        foreach ($names as $name) {
            $last = $this->store->get('n:' . substr(md5($name), 0, 16));
            if (is_numeric($last) && $now - (float) $last <= self::KNOWN_TTL) {
                continue;
            }
            $i ??= $this->paramRecord($t, $npath, $now);
            $k = substr(md5($name), 0, 16);
            if (in_array($k, $t->paramNames[$i], true)) {
                continue;
            }
            $t->paramNames[$i][] = $k;
            if (count($t->paramNames[$i]) >= $cfg['param_guess_threshold']) {
                foreach (['paramKeys', 'paramAt', 'paramNames'] as $f) {
                    array_splice($t->$f, $i, 1);
                }
                return [['behavior:parameter-guessing', 40.0, false]];
            }
        }
        return [];
    }

    /** A tracking tag or a cache-buster: never a guess. */
    private function ignoredParam(string $name, array $sig): bool
    {
        $low = Py::lower($name);
        foreach ($sig['tracking_param_prefixes'] as $prefix) {
            if (str_starts_with($low, $prefix)) {
                return true;
            }
        }
        return isset($sig['tracking_params'][$low]) || isset($sig['cache_buster_params'][$low])
            || Signatures::search($sig['cache_buster_name'], $name);
    }

    /**
     * Where the names sent to $npath are counted in the track, after dropping records older than param_guess_window;
     * one is begun if there is none, pushing out the oldest past PARAM_MEMORY.
     */
    private function paramRecord(Track $t, string $npath, float $now): int
    {
        $stale = 0;
        while ($stale < count($t->paramAt) && $now - $t->paramAt[$stale] > $this->cfg['param_guess_window']) {
            $stale++;
        }
        if ($stale) {
            foreach (['paramKeys', 'paramAt', 'paramNames'] as $f) {
                $t->$f = array_slice($t->$f, $stale);
            }
        }
        $k = 'p' . substr(md5($npath), 0, 16);
        $i = array_search($k, $t->paramKeys, true);
        if ($i !== false) {
            return $i;
        }
        if (count($t->paramKeys) >= self::PARAM_MEMORY) {
            foreach (['paramKeys', 'paramAt', 'paramNames'] as $f) {
                array_shift($t->$f);
            }
        }
        $t->paramKeys[] = $k;
        $t->paramAt[] = $now;
        $t->paramNames[] = [];
        return count($t->paramKeys) - 1;
    }

    /**
     * Where the record of methods tried on $npath is in the track, after
     * dropping records older than method_matrix_window; null if there is none.
     * If $start, one is begun, pushing out the oldest past MATRIX_MEMORY.
     */
    private function matrixRecord(Track $t, string $npath, float $now, bool $start): ?int
    {
        $stale = 0;
        while ($stale < count($t->matrixAt) && $now - $t->matrixAt[$stale] > $this->cfg['method_matrix_window']) {
            $stale++;
        }
        if ($stale) {
            foreach (['matrixKeys', 'matrixAt', 'matrixOk', 'matrixNo'] as $f) {
                $t->$f = array_slice($t->$f, $stale);
            }
        }
        $k = 'p' . substr(md5($npath), 0, 16);
        $i = array_search($k, $t->matrixKeys, true);
        if ($i !== false) {
            return $i;
        }
        if (!$start) {
            return null;
        }
        if (count($t->matrixKeys) >= self::MATRIX_MEMORY) {
            foreach (['matrixKeys', 'matrixAt', 'matrixOk', 'matrixNo'] as $f) {
                array_shift($t->$f);
            }
        }
        $t->matrixKeys[] = $k;
        $t->matrixAt[] = $now;
        $t->matrixOk[] = 0;
        $t->matrixNo[] = 0;
        return count($t->matrixKeys) - 1;
    }

    /** How many bits are set. */
    private static function ones(int $n): int
    {
        $count = 0;
        for (; $n; $n &= $n - 1) {
            $count++;
        }
        return $count;
    }

    private function newlyMissing(Track $t, string $npath, float $now): bool
    {
        $k = 'p' . substr(md5($npath), 0, 16);
        $last = $t->missing[$k] ?? null;
        unset($t->missing[$k]);
        $t->missing[$k] = $now;
        while (count($t->missing) > self::MISSING_MEMORY) {
            unset($t->missing[array_key_first($t->missing)]);
        }
        return $last === null || $now - $last > $this->cfg['half_life'];
    }

    // ---- honeytokens and tripwire tokens ------------------------------------------------
    /**
     * Where a planted value is looked for, in order, as [where, text]: each header but the Referer (it is the browser
     * repeating an address), the credentials in Basic auth, the query, the path and the body.
     */
    private function places(string $npath, string $query, array $h, ?string $body): \Generator
    {
        foreach ($h as $name => $raw) {
            $name = (string) $name;
            if ($name === 'referer') {
                continue;
            }
            $value = Py::slice($raw, 16384);
            yield [$name === 'cookie' ? 'cookie' : 'header', $value];
            if (($name === 'authorization' || $name === 'proxy-authorization')
                && preg_match('~^[' . Py::SPACE . ']*basic[' . Py::SPACE . ']+([A-Za-z0-9+/_=-]{4,8192})~iu', $value, $m)) {
                $b64 = strpbrk($m[1], '-_') !== false ? strtr($m[1], '-_', '+/') : $m[1];
                try {
                    $decoded = Py::latin1(Py::b64decode($b64 . '==='));
                } catch (\InvalidArgumentException $e) {
                    $decoded = '';
                }
                yield ['header', $decoded];
            }
        }
        yield ['query', Py::slice($query, 65536)];
        yield ['path', $npath];
        $limit = $this->cfg['honeytoken_body_limit'];
        if ($body !== null && $body !== '' && $limit) {
            yield ['body', Py::latin1(substr($body, 0, $limit))];
        }
    }

    /**
     * Where a planted credential turns up in this request, and which one:
     * [where, token], or null. Lure values are looked for first (SPEC.md).
     * Each place is searched as sent and URL-decoded.
     */
    private function honeytoken(string $npath, string $query, array $h, ?string $body): ?array
    {
        $tokens = $this->tokens;
        $find = static function (string $text) use ($tokens): ?string {
            foreach ($tokens as $t) {
                if (str_contains($text, $t)) {
                    return $t;
                }
            }
            return null;
        };
        $has = static function (string $text) use ($find): ?string {
            if ($text === '') {
                return null;
            }
            $found = $find($text);
            if ($found !== null) {
                return $found;
            }
            $decoded = Util::decode($text);
            return $decoded === $text ? null : $find($decoded);
        };
        foreach ($this->places($npath, $query, $h, $body) as [$where, $text]) {
            $token = $has($text);
            if ($token !== null) {
                return [$where, $token];
            }
        }
        return null;
    }

    /**
     * The hits for a credential the shield planted, if this request presents one: a honeytoken (and the place of a
     * lure), then a tripwire token (its place, and the client it was made for when that is not $key). Each is worth
     * a block on its own, whatever block_score is. Returns [hits, the tripwire token's contents or null].
     */
    private function lureHits(string $npath, string $query, array $h, ?string $body, string $key): array
    {
        $cfg = $this->cfg;
        $hits = [];
        $wire = null;
        if ($cfg['honeytokens']) {
            $found = $this->honeytoken($npath, $query, $h, $body);
            if ($found !== null) {
                [$where, $token] = $found;
                $hits[] = ["decoy:honeytoken-$where", max(100.0, $cfg['block_score']), false];
                $place = $cfg['lure_tokens'][$token] ?? null;
                if ($place !== null) {              // where it was harvested: the event's record
                    $hits[] = ["lure:$place", 0.0, false];
                }
            }
        }
        if ($this->tripwire !== null) {
            $tripped = $this->tripwireFind($npath, $query, $h, $body);
            if ($tripped !== null) {
                [$where, $wire] = $tripped;
                $hits[] = ["decoy:tripwire-$where", max(100.0, $cfg['block_score']), false];
                $hits[] = ["tripwire:{$wire['place']}", 0.0, false];
                if ($wire['client'] !== $key) {     // given to another client: the event names it
                    $hits[] = ["tripwire:issued-to={$wire['client']}", 0.0, false];
                }
            }
        }
        return [$hits, $wire];
    }

    /**
     * The first tripwire token this request carries, and where: [where, ['place', 'client', 'issued']], or null. The
     * places are those honeytokens are looked for, each as sent and then URL-decoded; at most
     * Decoys::TRIPWIRE_CANDIDATES token-shaped strings are read per request.
     */
    private function tripwireFind(string $npath, string $query, array $h, ?string $body): ?array
    {
        $rx = Signatures::get()['tripwire_token'];
        $left = Decoys::TRIPWIRE_CANDIDATES;
        foreach ($this->places($npath, $query, $h, $body) as [$where, $text]) {
            if ($text === '') {
                continue;
            }
            $decoded = Util::decode($text);
            foreach ($decoded === $text ? [$text] : [$text, $decoded] as $t) {
                foreach (Signatures::all($rx, $t) as $candidate) {
                    if ($left <= 0) {
                        return null;
                    }
                    $left--;
                    $wire = Decoys::readTripwire((string) $this->tripwire, $candidate);
                    if ($wire !== null) {
                        return [$where, $wire];
                    }
                }
            }
        }
        return null;
    }

    /**
     * The hidden form field for the client at $ip, holding a token of its own: put it inside a form whose posts an
     * agent would copy, such as a login form. A browser never sends it (it is disabled and belongs to no form); a
     * client that sends it back is blocked. '' when the tripwire is off or $ip cannot stand for one client. Guard
     * puts it in $_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD'] for each request.
     */
    public function tripwireField(string $ip, string $name = '__state'): string
    {
        if ($this->tripwire === null || !$this->identified($ip)) {
            return '';
        }
        return Decoys::tripwireField(Decoys::tripwireToken($this->tripwire, 'form', $ip, $this->now()), $name);
    }

    /**
     * The fake openapi.json for the client at $ip, its service key a token of the client's own; '' when the tripwire
     * is off or $ip cannot stand for one client. The shield serves it itself at tripwire_openapi_paths.
     */
    public function tripwireOpenapi(string $ip): string
    {
        if ($this->tripwire === null || !$this->identified($ip)) {
            return '';
        }
        return Decoys::tripwireOpenapi(Decoys::tripwireToken($this->tripwire, 'openapi', $ip, $this->now()),
            $this->cfg['callback_domain']);
    }

    /** Whether check() looks at the body: for honeytokens, tripwire tokens, payloads, encodings or
     * copies. Guard reads its first bodyLimit() bytes then. */
    public function readsBody(): bool
    {
        return $this->bodyLimit() > 0;
    }

    /** How much of the start of a body check() looks at. */
    public function bodyLimit(): int
    {
        return max($this->cfg['honeytokens'] || $this->tripwire !== null ? $this->cfg['honeytoken_body_limit'] : 0,
            $this->cfg['inspect_body'] ? $this->cfg['inspect_body_limit'] : 0,
            $this->cfg['encoding_probes'] ? self::ENCODING_BODY : 0, $this->cfg['race_threshold'] ? self::RACE_BODY : 0);
    }

    // ---- client check (optional) ---------------------------------------------------------
    /** Answer the check script's call: ['status' => 204, 'headers' => [[name, value]], 'body' => '']. */
    public function clientCheckReply(string $ip, string $query, array $headers = [], bool $secure = false): array
    {
        $key = Ip::trackKey($ip);
        $this->store->lock("t:$key");
        try {
            $now = $this->now();
            $params = [];
            foreach (explode('&', $query) as $p) {
                if ($p === '') {
                    continue;
                }
                $eq = strpos($p, '=');
                $params[$eq === false ? $p : substr($p, 0, $eq)] = $eq === false ? '' : substr($p, $eq + 1);
            }
            $f = (string) ($params['f'] ?? '');
            $flags = Py::isDigits($f) && strlen($f) < 6 ? ((int) $f) & ClientCheck::FLAGS : 0;
            if ($this->identified($ip)) {
                $t = $this->track($key, $now);
                $t->checkedAt = $now;
                if ($flags) {
                    $t->automationAt = $now;
                }
            }
            $value = ClientCheck::sign($this->checkKey, (int) floor($now), $flags);
            $attrs = 'Path=/; Max-Age=' . (int) $this->cfg['client_check_ttl'] . '; HttpOnly; SameSite=Lax';
            return ['status' => 204, 'headers' => [
                ['Set-Cookie', $this->cfg['client_check_cookie'] . "=$value; $attrs" . ($secure ? '; Secure' : '')],
                ['Cache-Control', 'no-store'], ['Content-Length', '0']], 'body' => ''];
        } finally {
            $this->flush();
            $this->store->unlock("t:$key");
        }
    }

    /** The check script itself, served at client_check_path . ".js". */
    public function clientCheckAsset(): array
    {
        $body = ClientCheck::script($this->checkPath);
        return ['status' => 200, 'headers' => [['Content-Type', 'text/javascript; charset=utf-8'],
            ['Content-Length', (string) strlen($body)], ['Cache-Control', 'public, max-age=3600'],
            ['X-Content-Type-Options', 'nosniff']], 'body' => $body];
    }

    /** "check" or "script" for the client check's own endpoints, when it is on; else null. */
    public function clientCheckRoute(string $path): ?string
    {
        if (!$this->cfg['client_check']) {
            return null;
        }
        $npath = Util::normPath($path);
        return $npath === $this->checkPath ? 'check' : ($npath === $this->checkPath . '.js' ? 'script' : null);
    }

    public function clientCheckTag(): string
    {
        return ClientCheck::tag(rtrim($this->cfg['client_check_path'], '/'));
    }

    private function clientPage(string $ip, string $key): void
    {
        if (!$this->identified($ip)) {
            return;
        }
        $t = $this->existing($key);
        if ($t !== null && $t->pageAt === null) {
            $t->pageAt = $this->now();
            $this->dirty[$key] = true;
        }
    }

    private function clientRequest(string $path, array $h, float $now): ?array
    {
        if (!$this->cfg['client_check'] || !Util::under($path, $this->cfg['client_check_api_prefixes']) || !ClientCheck::scriptMade($h)) {
            return null;
        }
        $flags = ClientCheck::verify($this->checkKey, ClientCheck::cookie($h['cookie'] ?? '', $this->cfg['client_check_cookie']),
            $now, $this->cfg['client_check_ttl']);
        return [$flags !== null, $flags ?? 0];
    }

    private function clientHits(Track $t, float $now, ?array $checked): array
    {
        if ($checked === null) {
            return [];
        }
        $cfg = $this->cfg;
        [$valid, $flags] = $checked;
        $hits = [];
        $reported = $flags || ($t->automationAt !== null && $now - $t->automationAt < $cfg['client_check_ttl']);
        if ($reported && $this->softDue($t, 'client:automation-reported', $now)) {
            $hits[] = ['client:automation-reported', $cfg['client_check_points'], true];
        }
        if (!$valid && $t->checkedAt === null && $t->pageAt !== null && $now - $t->pageAt >= $cfg['client_check_grace']
            && $this->softDue($t, 'client:no-check', $now)) {
            $hits[] = ['client:no-check', $cfg['client_check_points'], true];
        }
        return $hits;
    }

    // ---- sensors -----------------------------------------------------------------------
    private function scan(string $method, string $npath, string $query, array $h, string $ua): array
    {
        $cfg = $this->cfg;
        $sig = Signatures::get();
        $hits = [];
        if (isset($this->canaries[$npath])) {
            $hits[] = ['decoy:canary-path', 100.0, false];
        } elseif (Signatures::search($sig['sensitive_paths'], $npath)) {
            $hits[] = ['decoy:sensitive-file-probe', 60.0, false];
        }
        // Known only from a web archive's list of the site's URLs.
        if (isset($this->archive[$npath])) {
            $hits[] = ['decoy:archive-url', 100.0, false];
        }
        if (isset($this->builds[$npath])) {                  // worth a block on its own, whatever block_score is
            $hits[] = ['decoy:debug-build', max(100.0, (float) $this->cfg['block_score']), false];
        }
        $hard = null;
        foreach ($sig['hard_ua'] as [$rx, $points, $label]) {
            if (Signatures::search($rx, $ua)) {
                $hard = [$label, $points];
                break;
            }
        }
        if ($hard !== null) {
            $hits[] = [$hard[0], $hard[1], false];
        } else {
            foreach ($sig['soft_ua'] as [$rx, $points, $label]) {
                if (Signatures::search($rx, $ua)) {
                    $hits[] = [$label, $points, true];
                }
            }
            if (Py::strip($ua) === '') {
                $hits[] = ['ua:empty', 20.0, true];
            }
            if (Signatures::search($sig['browser_ua'], $ua) && !Signatures::search($sig['crawler_ua'], $ua) && ($h['accept-language'] ?? '') === '') {
                $hits[] = ['shape:browser-ua-without-browser-headers', 20.0, true];
            }
        }
        $verb = Py::upper($method);
        if (isset($sig['odd_methods'][$verb]) || isset($sig['soft_methods'][$verb])) {
            $hits[] = ["method:$verb", 30.0, isset($sig['soft_methods'][$verb])];
        }
        $texts = Util::urlTexts($npath, $query);
        $found = [];
        foreach (array_merge($sig['payloads'], $sig['oob']) as [$rx, $label]) {
            foreach ($texts as $text) {
                if (Signatures::search($rx, $text)) {
                    $found[] = $label;
                    break;
                }
            }
        }
        $headBlob = Util::decode(implode(' ', array_values($h)));
        foreach ($sig['oob'] as [$rx, $label]) {
            if (!in_array($label, $found, true) && Signatures::search($rx, $headBlob)) {
                $found[] = $label;
            }
        }
        foreach ($found as $label) {
            $hits[] = [$label, 50.0, false];
        }
        if ($cfg['tls_header'] && $this->tlsDeny) {
            $fp = Py::lower($h[Py::lower($cfg['tls_header'])] ?? '');
            if ($fp !== '' && isset($this->tlsDeny[$fp])) {
                $hits[] = ['tls:denylisted-fingerprint', 40.0, true];
            }
        }
        return $hits;
    }

    /** Payloads in the body (inspect_body): 50 for the first kind, 0 for the rest, then the field the first was in. */
    private function bodyHits(string $path, string $contentType, string $body): array
    {
        if (Util::under($path, $this->cfg['body_exempt_paths'])) {
            return [];
        }
        $found = [];
        foreach (Body::entries($contentType, substr($body, 0, $this->cfg['inspect_body_limit']), $this->bodyExempt) as [$name, $text]) {
            $found[] = [$name, $text];
            $plainText = Util::halfwidth($text);
            if ($plainText !== $text) {
                $found[] = [$name, $plainText];
            }
        }
        // Each text as it is and with SQL comments as spaces, and both again with fullwidth characters as the ASCII they
        // stand for, one at a time: a "/*" in one field must not hide the next. All of them joined say quickly that there is nothing; what they say there is has to be in one text.
        $texts = array_column($found, 1);
        $plain = array_map([Util::class, 'stripSqlComments'], $texts);
        $whole = [implode("\0", $texts)];
        if (array_filter($plain, 'is_string')) {
            $whole[] = implode("\0", array_map(static fn (?string $p, string $t): string => $p ?? $t, $plain, $texts));
        }
        $sig = Signatures::get();
        $hits = [];
        $where = '';
        foreach (array_merge($sig['payloads'], $sig['oob']) as [$rx, $label]) {
            if (!Signatures::search($rx, $whole[0]) && !(isset($whole[1]) && Signatures::search($rx, $whole[1]))) {
                continue;
            }
            foreach ($texts as $i => $text) {
                if (Signatures::search($rx, $text) || ($plain[$i] !== null && Signatures::search($rx, $plain[$i]))) {
                    $where = $hits ? $where : $found[$i][0];
                    $hits[] = [str_replace('payload:', 'body:', $label), $hits ? 0.0 : 50.0, false];
                    break;
                }
            }
        }
        if ($where !== '') {
            $hits[] = ['body:field=' . Body::fieldLabel($where), 0.0, false];
        }
        return $hits;
    }

    /**
     * The request $said, in the encoding $how: 60 when it is the third encoding this client sends it in within
     * ENCODING_WINDOW.
     */
    private function variantHits(Track $t, string $said, int $how, float $now): array
    {
        $t->enc = array_values(array_filter($t->enc, static fn (array $r): bool => $now - $r[1] <= self::ENCODING_WINDOW));
        $k = 'e' . substr(md5($said), 0, 16);
        $i = array_search($k, array_column($t->enc, 0), true);
        if ($i === false) {
            if (count($t->enc) >= self::ENCODING_MEMORY) {
                array_shift($t->enc);
            }
            $t->enc[] = [$k, $now, $how, $how];
            return [];
        }
        [, , $first, $second] = $t->enc[$i];
        if ($how === $first || $how === $second) {
            return [];
        }
        if ($first === $second) {
            $t->enc[$i][3] = $how;
            return [];
        }
        array_splice($t->enc, $i, 1);
        return [['encoding:variants', 60.0, false]];
    }

    /** One request, as a digest its exact copies share; null for one that changes nothing, or whose whole body is not at
     * hand. */
    private static function raceKey(string $method, string $npath, string $query, array $h, string $body): ?string
    {
        $sig = Signatures::get();
        $verb = Py::upper($method);
        $length = (string) strlen($body);
        if (!isset($sig['race_methods'][$verb]) || strlen($body) >= self::RACE_BODY
            || Py::strip($h['content-length'] ?? $length) !== $length) {
            return null;
        }
        $headers = [];
        foreach (array_diff_key($h, $sig['relay_headers']) as $k => $v) {
            $headers[] = "$k: $v";
        }
        sort($headers, SORT_STRING);
        return 'r' . substr(md5(implode("\0", [$verb, $npath, $query, ...$headers, $body])), 0, 16);
    }

    /**
     * 40 when this is the race_threshold-th copy within RACE_WINDOW; soft when a page of the site sent it ($own). Then
     * counting starts again.
     */
    private function raceHits(Track $t, string $k, bool $own, float $arrived, float $now): array
    {
        $times = [$arrived];
        $others = [];
        foreach ($t->race as [$key, $at]) {
            if ($key === $k) {
                $times = [...$at, $arrived];
            } elseif ($arrived - end($at) <= self::RACE_WINDOW) {
                $others[] = [$key, $at];
            }
        }
        sort($times);
        while (end($times) - $times[0] > self::RACE_WINDOW) {        // so all of them lie within one window
            array_shift($times);
        }
        $t->race = array_slice($others, 1 - self::RACE_MEMORY);
        if (count($times) < $this->cfg['race_threshold']) {
            $t->race[] = [$k, $times];               // last: the one copied longest ago is forgotten first
            return [];
        }
        return $own && !$this->softDue($t, 'behavior:race-burst', $now) ? [] : [['behavior:race-burst', 40.0, $own]];
    }

    private function radar(Track $t, float $now, array $seen, bool $script = false): array
    {
        $cfg = $this->cfg;
        $hits = array_values(array_filter($seen, fn (array $x): bool => !$x[2] || $this->softDue($t, $x[0], $now)));
        if ($script) {                              // the site's own script: counted apart, against script_rate_limit
            if (!$t->scriptAt || $now - $t->scriptAt > $cfg['rate_window']) {
                $t->scriptAt = $now;
                $t->scriptN = 0;
            }
            $t->scriptN++;
            if ($t->scriptN > $cfg['script_rate_limit']) {
                $hits[] = ['behavior:request-flood', 30.0, false];
                $t->scriptAt = $now;
                $t->scriptN = 0;
            }
            return $hits;
        }
        $recent = 0;
        foreach ($t->times as $x) {
            if ($now - $x <= $cfg['rate_window']) {
                $recent++;
            }
        }
        if ($recent + 1 > $cfg['rate_limit']) {
            $hits[] = ['behavior:request-flood', 30.0, false];
            $t->times = [];
        } elseif (count($t->times) >= $cfg['cadence_samples']) {
            $seq = array_merge(array_slice($t->times, -$cfg['cadence_samples']), [$now]);
            $gaps = [];
            for ($i = 1, $n = count($seq); $i < $n; $i++) {
                $gaps[] = $seq[$i] - $seq[$i - 1];
            }
            $count = count($gaps);
            $mean = Py::fsum($gaps) / $count;
            if ($cfg['cadence_min_mean'] <= $mean && $mean <= $cfg['cadence_max_mean']) {
                $devs = array_map(static fn (float $g): float => $g - $mean, $gaps);
                $ss = Py::fsum(array_map(static fn (float $d): float => $d * $d, $devs)) - Py::fsum($devs) ** 2 / $count;
                $cv = sqrt(max($ss, 0.0) / $count) / $mean;
                if ($cv <= $cfg['cadence_max_cv'] && $this->softDue($t, 'behavior:metronomic-cadence', $now)) {
                    $hits[] = ['behavior:metronomic-cadence', 20.0, true];
                }
            }
        }
        return $hits;
    }

    private function add(Track $t, array $hits): void
    {
        foreach ($hits as [, $points, $soft]) {
            if ($soft) {
                $t->softPoints = min($this->cfg['soft_cap'], $t->softPoints + $points);
            } else {
                $t->hard += $points;
            }
        }
    }

    // ---- fire control ----------------------------------------------------------------------
    private function engage(Track $t, string $key, string $ip, float $now, array $labels, string $method, string $path,
                            string $ua, string $ref, bool $enforce, string $decoy = '', string $surface = '',
                            ?array $sent = null, array $info = []): Decision
    {
        $cfg = $this->cfg;
        $score = $t->score();
        if ($surface !== '' && $score >= $cfg['throttle_score']) {   // stopped, on a decoy surface: the surface answers
            $decoy = $surface;
            $labels[] = "surface:$surface";
        } else {
            $sent = null;
        }
        if ($sent !== null) {
            $info = array_merge($info, $sent);
        }
        if ($score >= $cfg['block_score']) {
            $this->block($t, $key, $now);
            $this->emit('block', $ip, $score, $labels, $method, $path, $ua, $ref, $enforce, $info);
            return new Decision('block', $enforce, $score, $labels, $ref, $ip, decoy: $decoy);
        }
        if ($score >= $cfg['throttle_score']) {
            $decay = $cfg['half_life'] * log($score / $cfg['throttle_score'], 2);
            $wait = (int) max($cfg['retry_after'], ceil($decay) + 1);
            if ($decoy === '') {                    // the decoy answers with no Retry-After: nothing to ignore
                $t->throttledUntil = $now + $wait;
            }
            $this->stats['throttled']++;
            $due = $this->eventDue($t, $key, $now);
            if ($due !== null) {
                $this->emit('throttle', $ip, $score, $labels, $method, $path, $ua, $ref, $enforce, ($info ?? []) + $due);
            }
            return new Decision('throttle', $enforce, $score, $labels, $ref, $ip, retryAfter: $wait, decoy: $decoy);
        }
        $t->throttledUntil = 0.0;
        if ($labels) {
            $due = $this->eventDue($t, $key, $now);
            if ($due !== null) {
                $this->emit('score', $ip, $t->score(), $labels, $method, $path, $ua, $ref, $enforce, ($info ?? []) + $due);
            }
        }
        return new Decision('pass', $enforce, $t->score(), $labels, $ref, $ip, decoy: $decoy);
    }

    private function block(Track $t, string $key, float $now): void
    {
        if ($t->strikesUntil <= $now) {                         // its last block ended more than strike_memory ago
            $t->strikes = 0;
        }
        $t->strikes++;
        $this->stats['blocked']++;
        $ttl = min($this->cfg['block_ttl'] * (2 ** ($t->strikes - 1)), $this->cfg['max_block_ttl']);
        $t->strikesUntil = $now + $ttl + $this->cfg['strike_memory'];
        // Outlives the track; each entry lapses on its own, which is what bounds them in the store.
        $this->store->set("k:$key", [$t->strikes, $t->strikesUntil], (int) ceil($t->strikesUntil - $now) + 60);
        if ($now - $this->pruned >= 60 || count($this->blocks) >= $this->cfg['max_blocks']) {
            $this->pruneBlocks($now);
        }
        $this->setBlock($key, $now + $ttl);
        $t->hard = 0.0;
        $t->softPoints = 0.0;
        $t->throttledUntil = 0.0;
        $t->notFound = [];
        if ($t->seq && $now - $t->seqAt <= $this->cfg['sequence_window']) {
            $n = (int) $this->cfg['sequence_length'];
            for ($i = 0; $i + $n <= count($t->seq); $i++) {
                $this->keepRun(array_slice($t->seq, $i, $n), $key, $now);
            }
        }
        $this->escalate($key, $now);
    }

    private function members(string $parent): int
    {
        $n = 0;
        foreach ($this->blocks as $k => $_) {
            if (Ip::wider((string) $k) === $parent) {
                $n++;
            }
        }
        return $n;
    }

    private function escalate(string $key, float $now): void
    {
        $need = $this->cfg['v6_escalate_after'];
        $parent = Ip::wider($key);
        while ($need && $parent !== null && $this->members($parent) >= $need) {
            foreach (array_keys($this->blocks) as $inside) {
                if (Ip::wider((string) $inside) === $parent) {
                    $this->dropBlock((string) $inside);
                }
            }
            $this->setBlock($parent, $now + $this->cfg['block_ttl']);
            $this->emit('block', $parent, $this->cfg['block_score'], ['behavior:network-rotation'], '-', '-', '', '-',
                $this->cfg['mode'] === 'enforce');
            $parent = Ip::wider($parent);
        }
    }

    private function setBlock(string $key, float $until): void
    {
        $this->blocks[$key] = $until;
        $this->blockOps[] = ['set', $key, $until];
    }

    private function dropBlock(string $key): bool
    {
        if (!array_key_exists($key, $this->blocks)) {
            return false;
        }
        unset($this->blocks[$key]);
        $this->blockOps[] = ['drop', $key];
        return true;
    }

    private function pruneBlocks(float $now): void
    {
        $this->pruned = $now;
        $this->blockOps[] = ['pruned', $now];
        foreach ($this->blocks as $k => $until) {
            if ($until <= $now) {
                $this->dropBlock((string) $k);
            }
        }
        $over = count($this->blocks) - $this->cfg['max_blocks'] + 1;
        if ($over > 0) {
            $nearest = $this->blocks;
            asort($nearest);                           // stable: ties keep their order
            foreach (array_slice(array_keys($nearest), 0, max($over, intdiv($this->cfg['max_blocks'], 10))) as $k) {
                $this->dropBlock((string) $k);
            }
        }
    }

    // ---- campaigns ----------------------------------------------------------------------------
    /**
     * Put $key in one campaign with the client the tripwire token it presented was given to: when that is another
     * client, the token was given no more than campaign_window ago, and that client is not allowlisted. Returns
     * [campaign, labels]: campaign:<id> and, when two campaigns merged, campaign:merged=<the one taken in>; [null, []]
     * when nothing is linked. A campaign is kept in the store as cg:<id> (['id', 'c' created, 'l' last linked, 'm'
     * members]) and each address in it as cm:<key> => id, all lapsing a window after the last link.
     */
    private function link(string $key, ?array $wire, float $now): array
    {
        $window = (float) $this->cfg['campaign_window'];
        if (!$window || $wire === null || $wire['client'] === $key || $now - $wire['issued'] > $window
            || Ip::keyInNets($wire['client'], $this->allowed)) {
            return [null, []];
        }
        return $this->unite($key, $wire['client'], $now);
    }

    /** Put $key in one campaign with $other, whose token it presented or whose sequence it carried on; as link(). */
    private function unite(string $key, string $other, float $now): array
    {
        $this->store->lock('campaigns');
        try {
            $theirs = $this->campaignFor($other, $now);
            $mine = $this->campaignFor($key, $now);
            $labels = [];
            if ($theirs === null && $mine === null) {
                $c = ['id' => "c-$other", 'c' => $now, 'l' => $now, 'm' => []];
            } elseif ($theirs === null || $mine === null || $theirs['id'] === $mine['id']) {
                $c = $theirs ?? $mine;
            } else {                                // two campaigns: the older one takes the other in
                $older = $theirs['c'] < $mine['c'] || ($theirs['c'] == $mine['c'] && strcmp($theirs['id'], $mine['id']) < 0);
                [$c, $gone] = $older ? [$theirs, $mine] : [$mine, $theirs];
                $this->store->delete("cg:{$gone['id']}");
                foreach ($gone['m'] as $member) {
                    $this->store->delete("cm:$member");
                    self::join($c, $member);
                }
                $labels[] = "campaign:merged={$gone['id']}";
            }
            self::join($c, $other);
            self::join($c, $key);
            $c['l'] = $now;
            $ttl = (int) ceil($this->campaignLife) + 60;
            $this->store->set("cg:{$c['id']}", $c, $ttl);
            foreach ($c['m'] as $member) {
                $this->store->set("cm:$member", $c['id'], $ttl);
            }
            return [$c, array_merge(["campaign:{$c['id']}"], $labels)];
        } finally {
            $this->store->unlock('campaigns');
        }
    }

    /** The campaign $key is in or, failing that, the one named after it (which it left when it was unblocked). */
    private function campaignFor(string $key, float $now): ?array
    {
        $live = fn (mixed $c): bool => is_array($c) && $c['l'] + $this->campaignLife > $now;
        $id = $this->store->get("cm:$key");
        if (is_string($id)) {
            $c = $this->store->get("cg:$id");
            if ($live($c) && in_array($key, $c['m'], true)) {
                return $c;
            }
        }
        $c = $this->store->get("cg:c-$key");
        return $live($c) ? $c : null;
    }

    /** Add $key to $c, unless it is there already or $c is full. */
    private static function join(array &$c, string $key): void
    {
        if (!in_array($key, $c['m'], true) && count($c['m']) < self::CAMPAIGN_SIZE) {
            $c['m'][] = $key;
        }
    }

    // ---- sequences ----------------------------------------------------------------------------
    /** Whether a missing $path is one the enumeration sensor counts. */
    private function guess(string $path, string $npath): bool
    {
        return !Util::under($path, $this->cfg['enum_ignore_prefixes'])
            && !isset($this->enumSkipExt[Util::extension($npath)]);
    }

    /**
     * Add $npath to the client's sequence (sequence_window), unless it is one of the last sequence_length - 1 there,
     * so that no run holds a path twice. A blocked client's run its sequence now ends with is kept; for any other,
     * returns the blocked client one kept that run, if any (null otherwise): it is carrying on where that one left
     * off. A run is kept in the store as sq:<digest> => [key, until], lapsing then; sx:<key> is when the client was
     * last unblocked, which forgets the runs kept for it before.
     */
    private function sequence(Track $t, string $key, string $npath, float $now, bool $blocked): ?string
    {
        $n = (int) $this->cfg['sequence_length'];
        if (!$t->seqAt || $now - $t->seqAt > $this->cfg['sequence_window']) {   // none yet, or too long ago
            $t->seq = [];
        }
        $d = substr(md5($npath), 0, 16);
        if (in_array($d, array_slice($t->seq, max(count($t->seq) - $n + 1, 0)), true)) {
            return null;
        }
        if (count($t->seq) >= self::SEQ_MEMORY) {
            array_shift($t->seq);
        }
        $t->seq[] = $d;
        $t->seqAt = $now;
        if (count($t->seq) < $n) {
            return null;
        }
        $run = array_slice($t->seq, -$n);
        if ($blocked) {
            $this->keepRun($run, $key, $now);
            return null;
        }
        $kept = $this->store->get('sq:' . md5(implode(',', $run)));
        if (!is_array($kept) || (float) $kept[1] <= $now || $kept[0] === $key
            || Ip::keyInNets((string) $kept[0], $this->allowed)) {
            return null;
        }
        $cleared = $this->store->get("sx:{$kept[0]}");
        if ($cleared !== null && (float) $cleared >= (float) $kept[1] - $this->cfg['sequence_window']) {
            return null;                            // kept before it was unblocked
        }
        return (string) $kept[0];
    }

    /** Keep $run, from the sequence of the blocked client $key, for sequence_window. */
    private function keepRun(array $run, string $key, float $now): void
    {
        $window = (float) $this->cfg['sequence_window'];
        $this->store->set('sq:' . md5(implode(',', $run)), [$key, $now + $window], (int) ceil($window) + 60);
    }

    /** Block every address in $c not blocked already, until the block on $key, whose request linked it, ends. */
    private function fanOut(array $c, string $key, float $now): void
    {
        $until = 0.0;
        foreach ($this->covering($key, true) as $k) {
            $until = max($until, $this->blocks[$k] ?? 0.0);
        }
        if ($until <= $now) {
            return;
        }
        if (count($this->blocks) + count($c['m']) >= $this->cfg['max_blocks']) {
            $this->pruneBlocks($now);
        }
        $enforce = $this->cfg['mode'] === 'enforce';
        foreach ($c['m'] as $member) {
            if ($member === $key || Ip::keyInNets($member, $this->allowed) || $this->blocked($member, $now)) {
                continue;
            }
            $this->setBlock($member, $until);
            $this->stats['blocked']++;
            $this->emit('block', $member, (float) $this->cfg['block_score'], ["campaign:{$c['id']}",
                "campaign:linked-by=$key"], '-', '-', '', '-', $enforce, $this->info($member));
        }
    }

    /**
     * What an event about a client carries besides its request: when the client was first seen, if its track is
     * still held, and when the tripwire token it presented, if any, was given.
     */
    private function info(string $key, ?array $wire = null): array
    {
        $out = [];
        $t = $this->existing($key);
        if ($t !== null && $t->first !== null) {
            $out['first'] = self::iso($t->first);
        }
        if ($wire !== null) {
            $out['issued'] = self::iso((float) $wire['issued']);
        }
        return $out;
    }

    private static function iso(float $t): string
    {
        return gmdate('Y-m-d\TH:i:s', (int) floor($t)) . '+00:00';
    }

    // ---- command post ----------------------------------------------------------------------
    /** Active blocks: network => expiry (Unix seconds). */
    public function blocklist(): array
    {
        $this->loadBlocks();
        $now = $this->now();
        foreach ($this->blocks as $k => $until) {
            if ($until <= $now) {
                $this->dropBlock((string) $k);
            }
        }
        $out = $this->blocks;
        $this->flush();
        return array_combine(array_map('strval', array_keys($out)), array_values($out)) ?: [];
    }

    /**
     * Lift the block on $ip, including a wider IPv6 prefix that covers it, forget its score and its past blocks, and
     * take it out of its campaign.
     */
    public function unblock(string $ip): bool
    {
        $key = Ip::trackKey($ip);
        $this->store->lock("t:$key");
        try {
            $this->loadBlocks();
            unset($this->tracks[$key], $this->dirty[$key]);
            $this->store->delete("t:$key");
            $this->store->delete("k:$key");                        // its next block, if any, is a first one again
            if ($this->cfg['sequence_window']) {                   // the runs kept for it before now link no one
                $this->store->set("sx:$key", $this->now(), (int) ceil($this->cfg['sequence_window']) + 60);
            }
            $this->store->lock('campaigns');
            try {
                $id = $this->store->get("cm:$key");
                $this->store->delete("cm:$key");
                $c = is_string($id) ? $this->store->get("cg:$id") : null;
                if (is_array($c)) {
                    $c['m'] = array_values(array_filter($c['m'], static fn (string $m): bool => $m !== $key));
                    if ($c['m']) {
                        $left = $c['l'] + $this->campaignLife - $this->now();
                        $this->store->set("cg:$id", $c, max(60, (int) ceil($left) + 60));
                    } else {
                        $this->store->delete("cg:$id");
                    }
                }
            } finally {
                $this->store->unlock('campaigns');
            }
            $dropped = false;
            foreach ($this->covering($key, true) as $k) {
                $dropped = $this->dropBlock($k) || $dropped;
            }
            return $dropped;
        } finally {
            $this->flush();
            $this->store->unlock("t:$key");
        }
    }

    /** Recent events kept by the WordPress plugin go through here. */
    /**
     * Whether an event that can come with every request may be logged for this
     * track (event_budget): null to hold it back, else what it carries besides:
     * ['held' => n] on the first after a window in which n were held back.
     */
    private function eventDue(?Track $t, string $key, float $now): ?array
    {
        $budget = $this->cfg['event_budget'];
        if (!$budget || $t === null) {
            return [];
        }
        $this->dirty[$key] = true;
        $out = [];
        if (!$t->evAt || $now - $t->evAt >= $this->cfg['half_life']) {
            if ($t->evHeld) {
                $out['held'] = $t->evHeld;
            }
            $t->evAt = $now;
            $t->evN = 0;
            $t->evHeld = 0;
        }
        if ($t->evN >= $budget) {
            $t->evHeld++;
            return null;
        }
        $t->evN++;
        return $out;
    }

    private function emit(string $action, string $ip, float $score, array $labels, string $method, string $path, string $ua,
                          string $ref, bool $enforced, ?array $extra = null): void
    {
        $hook = $this->cfg['on_event'];
        if (!is_callable($hook)) {
            return;
        }
        $event = ['ts' => self::iso($this->now()), 'action' => $action, 'enforced' => $enforced,
            'ip' => $ip, 'score' => round($score, 1), 'hits' => $labels, 'method' => $method, 'path' => Py::slice($path, 512),
            'ua' => Py::slice($ua, 256), 'ref' => $ref] + ($extra ?? []);
        if (!$this->cfg['event_chain']) {
            try {
                $hook($event);
            } catch (\Throwable $e) {
                error_log('artex-shield: on_event failed: ' . $e->getMessage());
            }
            return;
        }
        // The tamper-evident log: one chain in the store for every worker. The
        // line is sealed and handed over to be written under its lock, so
        // lines are written in the order of their seq.
        $this->store->lock('chain');
        try {
            $state = $this->store->get('ec');
            [$id, $seq, $prev] = is_array($state) && count($state) === 3 ? $state
                : [bin2hex(random_bytes(8)), 0, Chain::ZERO];
            $event['chain'] = (string) $id;
            $event['seq'] = (int) $seq;
            $event['prev'] = (string) $prev;
            $line = self::line($event);
            $this->store->set('ec', [$event['chain'], $event['seq'] + 1, Chain::link($line, $this->cfg['event_chain_secret'])], 0);
            try {
                $hook($event, $line);
            } catch (\Throwable $e) {
                error_log('artex-shield: on_event failed: ' . $e->getMessage());
            }
        } finally {
            $this->store->unlock('chain');
        }
    }

    /** An event as one line of JSON, as the plugin and prepend.php write it. */
    public static function line(array $event): string
    {
        return json_encode($event, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION);
    }

    // ---- state ------------------------------------------------------------------------------
    private function track(string $key, float $now): Track
    {
        $t = $this->existing($key);
        if ($t === null) {
            $t = new Track($now);
            $this->tracks[$key] = $t;
            $remembered = $this->store->get("k:$key");             // back after its track lapsed
            if (is_array($remembered) && (float) ($remembered[1] ?? 0) > $now) {
                $t->strikes = (int) $remembered[0];
                $t->strikesUntil = (float) $remembered[1];
            }
        }
        $this->dirty[$key] = true;
        return $t;
    }

    private function existing(string $key): ?Track
    {
        if (!array_key_exists($key, $this->tracks)) {
            $stored = $this->store->get("t:$key");
            $this->tracks[$key] = is_array($stored) ? Track::fromArray($stored) : null;
        }
        return $this->tracks[$key];
    }

    private function loadBlocks(): void
    {
        $stored = $this->store->get('blocks');
        if (is_array($stored)) {
            $this->blocks = array_map('floatval', $stored['b'] ?? []);
            $this->pruned = (float) ($stored['p'] ?? 0.0);
        } else {
            $this->blocks = [];
            $this->pruned = $this->now();
            $this->store->set('blocks', ['p' => $this->pruned, 'b' => []], 0);
        }
    }

    /** Write back this call's changes, and forget them: the next call reads fresh state. */
    private function flush(): void
    {
        $now = $this->now();
        foreach (array_keys($this->dirty) as $key) {
            $t = $this->tracks[$key] ?? null;
            if ($t !== null) {
                $this->store->set("t:$key", $t->toArray($now, $this->cfg['rate_window'], $this->cfg['cadence_samples']), $this->trackTtl);
            }
        }
        if ($this->blockOps) {
            $this->store->lock('blocks');
            try {
                $stored = $this->store->get('blocks');
                $blocks = is_array($stored) ? array_map('floatval', $stored['b'] ?? []) : [];
                $pruned = is_array($stored) ? (float) ($stored['p'] ?? 0.0) : 0.0;
                foreach ($this->blockOps as $op) {
                    if ($op[0] === 'set') {
                        $blocks[$op[1]] = $op[2];
                    } elseif ($op[0] === 'drop') {
                        unset($blocks[$op[1]]);
                    } else {
                        $pruned = $op[1];
                    }
                }
                $this->store->set('blocks', ['p' => $pruned, 'b' => $blocks], 0);
            } finally {
                $this->store->unlock('blocks');
            }
        }
        $this->tracks = [];
        $this->dirty = [];
        $this->blockOps = [];
        $this->loadBlocks();
    }

    private function covering(string $key, bool $wide = false): array
    {
        $keys = [$key];
        if (str_contains($key, ':')) {
            for ($k = Ip::wider($key); $k !== null; $k = Ip::wider($k)) {
                $keys[] = $k;
            }
        }
        return $keys;
    }

    private function blocked(string $key, float $now): bool
    {
        foreach ($this->covering($key) as $k) {
            if (!array_key_exists($k, $this->blocks)) {
                continue;
            }
            if ($this->blocks[$k] > $now) {
                return true;
            }
            $this->dropBlock($k);
        }
        return false;
    }

    private function decay(Track $t, float $now): void
    {
        $dt = $now - $t->updated;
        if ($dt > 0) {
            $factor = 0.5 ** ($dt / $this->cfg['half_life']);
            $t->hard *= $factor;
            $t->softPoints *= $factor;
            if ($t->score() < 0.5) {
                $t->hard = 0.0;
                $t->softPoints = 0.0;
            }
        }
        $t->updated = $now;
    }

    private function softDue(Track $t, string $label, float $now): bool
    {
        $last = $t->soft[$label] ?? null;
        if ($last !== null && $now - $last < $this->cfg['half_life']) {
            return false;
        }
        $t->soft[$label] = $now;
        return true;
    }
}
