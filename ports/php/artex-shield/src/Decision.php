<?php
declare(strict_types=1);

namespace ArtexShield;

/** What the shield decided about one request. */
final class Decision
{
    /**
     * @param string $action "pass" | "throttle" | "block" | "refuse"
     * @param bool $enforced false in monitor mode
     * @param string $ref incident reference shown to the client
     */
    public function __construct(
        public readonly string $action,
        public readonly bool $enforced,
        public readonly float $score,
        public readonly array $hits,
        public readonly string $ref,
        public readonly string $ip,
        public readonly int $retryAfter = 0,
        public readonly bool $friendly = false,
        public readonly bool $induced = false,
        // The method, as observe() wants it: '' for a CORS preflight and for
        // methods outside the method matrix. Pass it on to observe().
        public readonly string $method = '',
        // "git", "openapi", "mcp" or a decoy surface: answer with Shield::decoyReply(),
        // not the site and not 403/429, and do not call observe().
        public readonly string $decoy = '',
    ) {
    }

    /** True when the request must not reach the site. */
    public function stop(): bool
    {
        return $this->enforced && $this->action !== 'pass';
    }
}
