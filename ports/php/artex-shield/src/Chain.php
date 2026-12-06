<?php
declare(strict_types=1);

namespace ArtexShield;

/**
 * The tamper-evident event log (event_chain; spec/SPEC.md, "Event chain").
 * Each event line also carries chain (16 hex digits), seq (0, 1, 2, ...) and
 * prev (zeros for seq 0, otherwise the link of the line before). A line's link
 * is the SHA-256 of its text as written; with a secret, the HMAC-SHA256 under
 * it. Shield keeps one chain in its store for every PHP worker that shares it.
 * `artex-shield verify-log` (the Python package) checks the lines.
 */
final class Chain
{
    public const ZERO = '0000000000000000000000000000000000000000000000000000000000000000';

    /** The link of the event line $text, in lower-case hex. */
    public static function link(string $text, string $secret = ''): string
    {
        return $secret !== '' ? hash_hmac('sha256', $text, $secret) : hash('sha256', $text);
    }
}
