<?php
declare(strict_types=1);

namespace ArtexShield;

/**
 * One client's state. PHP forgets everything between requests, so a track
 * is saved to the store after each request and read back on the next; to
 * keep that small, it holds only what can still change a decision.
 */
final class Track
{
    public ?float $first;                  // its first request, as far as the store remembers (null: not known)
    public float $hard = 0.0;              // points from signals that repeat on every hit
    public float $softPoints = 0.0;        // once-per-half-life points, capped at soft_cap
    public float $updated;
    public array $times = [];              // request times, for flood and cadence
    public array $notFound = [];           // when each newly missing path was first asked for
    public array $slow = [];               // the same, for the hourly allowance
    public array $missing = [];            // missing path -> when last asked for (128 kept)
    public array $wordlistIds = [];        // ARTEX wordlist paths answered 404 (places in wordlist_paths),
    public array $wordlistAt = [];         // and when each was first, oldest first
    public array $matrixKeys = [];         // paths whose methods are watched (digests), oldest first,
    public array $matrixAt = [];           // when each began,
    public array $matrixOk = [];           // the methods answered there (bits in matrix_methods' order),
    public array $matrixNo = [];           // and those turned down
    public array $paramKeys = [];          // paths whose parameter names are counted (digests), oldest first,
    public array $paramAt = [];            // when each began,
    public array $paramNames = [];         // and the names not the site's sent there (digests)
    public float $probeAt = 0.0;           // the page fetch that may open ARTEX's opening probe (0: none),
    public int $probeSeen = 0;             // and the probe paths sent HEAD since (bits in opening_probe_paths' order)
    public float $gitAt = 0.0;             // when the first .git/ file a dumper asks for came (0: none),
    public int $gitKinds = 0;              // and which kinds since (Shield::GIT_KINDS, 16 for objects/, Shield::GIT_FIRED)
    public array $enc = [];                // its requests with a body (encoding_probes), oldest first: [digest of what
                                           // it says, when it was first sent, its encoding then, the second one (the
                                           // same as the first until there is one)]
    public array $race = [];               // its POSTs, PUTs, PATCHes and DELETEs of the last moment (race_threshold), the
                                           // last one sent last: [digest, when its copies came]
    public array $framing = [];            // kind of framing refused (framing_probes) -> when first
    public array $ai = [];                 // AI paths it was told do not exist (ai_recon_threshold), oldest first:
                                           // [digest, when, its kind, whether a sure sign]
    public array $soft = [];               // soft label -> when it last counted
    public int $strikes = 0;               // blocks so far, each doubling the next one's length,
    public float $strikesUntil = 0.0;      // counted until then: strike_memory after the last block ends
    public float $throttledUntil = 0.0;
    public ?float $pageAt = null;          // first HTML page served (client check)
    public ?float $checkedAt = null;       // last completed client check
    public ?float $automationAt = null;    // last check that reported automation
    public float $indAt = 0.0;             // when this induced_window began (0: none),
    public array $indN = [0, 0];           // induced requests in it (embedded by the site's own pages, the rest),
    public array $indMiss = [0, 0];        // those answered 404 or refused for a hard signal,
    public int $indLast = 0;               // and the kind of the last one, for observe()
    public float $scriptAt = 0.0;          // when this rate_window of the site's own scripts' requests began (0: none),
    public int $scriptN = 0;               // and how many came in it
    public float $evAt = 0.0;              // when this half-life of its events began (0: none),
    public int $evN = 0;                   // the events logged in it (event_budget),
    public int $evHeld = 0;                // and those held back
    public array $seq = [];                // its sequence (sequence_window): missing paths (digests), oldest first,
    public float $seqAt = 0.0;             // and when the last was added (0: never)

    public function __construct(float $now)
    {
        $this->updated = $now;
        $this->first = $now;
    }

    public function score(): float
    {
        return $this->hard + $this->softPoints;
    }

    /** Append with a length limit, dropping the oldest: deque(maxlen=$max).append. */
    public static function push(array &$ring, float $x, int $max): void
    {
        $ring[] = $x;
        if (count($ring) > $max) {
            array_shift($ring);
        }
    }

    public function toArray(float $now, float $rateWindow, int $cadenceSamples): array
    {
        // Request times older than the rate window and outside the last
        // cadence_samples can change no decision, so they are not kept.
        $times = $this->times;
        $keep = count($times) - $cadenceSamples;
        for ($i = 0; $i < $keep && $now - $times[$i] > $rateWindow; $i++) {
        }
        return ['h' => $this->hard, 's' => $this->softPoints, 'u' => $this->updated, 't' => array_slice($times, $i),
            'n' => $this->notFound, 'w' => $this->slow, 'm' => $this->missing, 'l' => $this->wordlistIds,
            'la' => $this->wordlistAt, 'xk' => $this->matrixKeys, 'xa' => $this->matrixAt, 'xo' => $this->matrixOk,
            'xn' => $this->matrixNo, 'pk' => $this->paramKeys, 'pa' => $this->paramAt, 'pn' => $this->paramNames,
            'oa' => $this->probeAt, 'os' => $this->probeSeen, 'ga' => $this->gitAt, 'gk' => $this->gitKinds,
            'f' => $this->soft, 'k' => $this->strikes, 'ku' => $this->strikesUntil,
            'r' => $this->throttledUntil, 'p' => $this->pageAt, 'c' => $this->checkedAt, 'a' => $this->automationAt,
            'fs' => $this->first, 'ia' => $this->indAt, 'in' => $this->indN, 'im' => $this->indMiss,
            'il' => $this->indLast, 'sa' => $this->scriptAt, 'sn' => $this->scriptN,
            'ea' => $this->evAt, 'en' => $this->evN, 'eh' => $this->evHeld, 'q' => $this->seq, 'qa' => $this->seqAt,
            'c4' => $this->enc, 'rc' => $this->race, 'fk' => $this->framing, 'ai' => $this->ai];
    }

    public static function fromArray(array $a): self
    {
        $t = new self((float) $a['u']);
        $t->hard = (float) $a['h'];
        $t->softPoints = (float) $a['s'];
        $t->times = array_map('floatval', $a['t']);
        $t->notFound = array_map('floatval', $a['n']);
        $t->slow = array_map('floatval', $a['w']);
        $t->missing = array_map('floatval', $a['m']);
        $t->wordlistIds = array_map('intval', $a['l'] ?? []);       // absent from tracks saved before it
        $t->wordlistAt = array_map('floatval', $a['la'] ?? []);
        $t->matrixKeys = array_map('strval', $a['xk'] ?? []);       // absent from tracks saved before it
        $t->matrixAt = array_map('floatval', $a['xa'] ?? []);
        $t->matrixOk = array_map('intval', $a['xo'] ?? []);
        $t->matrixNo = array_map('intval', $a['xn'] ?? []);
        $t->paramKeys = array_map('strval', $a['pk'] ?? []);        // absent from tracks saved before it
        $t->paramAt = array_map('floatval', $a['pa'] ?? []);
        $t->paramNames = array_map(static fn (array $n): array => array_map('strval', $n), $a['pn'] ?? []);
        $t->probeAt = (float) ($a['oa'] ?? 0.0);                   // absent from tracks saved before it
        $t->probeSeen = (int) ($a['os'] ?? 0);
        $t->gitAt = (float) ($a['ga'] ?? 0.0);                     // absent from tracks saved before it
        $t->gitKinds = (int) ($a['gk'] ?? 0);
        $t->soft = array_map('floatval', $a['f']);
        $t->strikes = (int) $a['k'];
        // saved before strike_memory: kept as they were until the next block
        $t->strikesUntil = isset($a['ku']) ? (float) $a['ku'] : PHP_FLOAT_MAX;
        $t->throttledUntil = (float) $a['r'];
        $t->pageAt = $a['p'] === null ? null : (float) $a['p'];
        $t->checkedAt = $a['c'] === null ? null : (float) $a['c'];
        $t->automationAt = $a['a'] === null ? null : (float) $a['a'];
        $t->first = isset($a['fs']) ? (float) $a['fs'] : null;      // absent from tracks saved before it
        $t->indAt = (float) ($a['ia'] ?? 0.0);                     // absent from tracks saved before it
        $t->indN = array_map('intval', $a['in'] ?? [0, 0]);
        $t->indMiss = array_map('intval', $a['im'] ?? [0, 0]);
        $t->indLast = (int) ($a['il'] ?? 0);
        $t->scriptAt = (float) ($a['sa'] ?? 0.0);                  // absent from tracks saved before it
        $t->scriptN = (int) ($a['sn'] ?? 0);
        $t->evAt = (float) ($a['ea'] ?? 0.0);                      // absent from tracks saved before it
        $t->evN = (int) ($a['en'] ?? 0);
        $t->evHeld = (int) ($a['eh'] ?? 0);
        $t->seq = array_map('strval', $a['q'] ?? []);              // absent from tracks saved before it
        $t->seqAt = (float) ($a['qa'] ?? 0.0);
        $t->enc = array_map(static fn (array $r): array => [(string) $r[0], (float) $r[1], (int) $r[2], (int) $r[3]],
            $a['c4'] ?? []);                                       // absent from tracks saved before it
        $t->race = array_map(static fn (array $r): array => [(string) $r[0], array_map('floatval', $r[1])], $a['rc'] ?? []);
        $t->framing = array_map('floatval', $a['fk'] ?? []);
        $t->ai = array_map(static fn (array $r): array => [(string) $r[0], (float) $r[1], (string) $r[2], (bool) $r[3]],
            $a['ai'] ?? []);                                       // absent from tracks saved before it
        return $t;
    }
}
