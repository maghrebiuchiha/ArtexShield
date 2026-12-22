<?php
/**
 * The shield in front of the request PHP is handling, for any PHP site: the
 * WordPress plugin runs it as it loads, and examples/prepend.php runs it as
 * an auto_prepend_file before every script.
 *
 * It decides on the request, answers it here when it is stopped (403, or 429
 * with Retry-After), is for a decoy (the decoy .git/, the fake openapi.json,
 * a decoy surface) or is the client check's own, and otherwise lets PHP go on, feeding the
 * status and Content-Type it answered with back to the shield when the script
 * ends. With the tripwire on, the client's hidden field is in
 * $_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD'] for the site's forms.
 */
declare(strict_types=1);

namespace ArtexShield;

final class Guard
{
    private static bool $decoy = false;          // serveText() answered: not the site's headers

    /** Decide on this request. Returns the decision when the request may go on; never returns otherwise. */
    public static function protect(Shield $shield, ?array $server = null, ?array $post = null): Decision
    {
        $server ??= $_SERVER;
        $request = Request::fromGlobals($server);
        $ip = $shield->clientIp($request->peer, $request->headers['x-forwarded-for'] ?? null);
        $body = $shield->readsBody() && $request->hasBody()
            ? $request->body($shield->bodyLimit(), $post ?? $_POST) : null;
        $d = $shield->check($ip, $request->method, $request->path, $request->query, $request->headers, $body,
            isset($server['REQUEST_TIME_FLOAT']) ? (float) $server['REQUEST_TIME_FLOAT'] : null);
        if ($d->decoy !== '') {                 // a decoy answers, whatever the decision; it is not observed
            self::answer($shield->decoyReply($request->method, $request->path, $ip, $request->query, $request->headers,
                $body), $request->method);
        }
        if ($d->stop()) {
            self::answer(self::reply($d), $request->method);
        }
        $route = $shield->clientCheckRoute($request->path);
        if ($route !== null) {
            $proto = strtolower(trim(explode(',', $request->headers['x-forwarded-proto'] ?? '')[0]));
            $secure = $request->https || ($proto === 'https' && $shield->trustedPeer($request->peer));
            self::answer($route === 'script' ? $shield->clientCheckAsset()
                : $shield->clientCheckReply($ip, $request->query, $request->headers, $secure), $request->method);
        }
        if ($shield->cfg['tripwire_secret'] !== null && $shield->cfg['tripwire_secret'] !== '') {
            // The hidden field, for the site to print inside its forms (a login form).
            $_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD'] = $shield->tripwireField($ip);
        }
        register_shutdown_function(static function () use ($shield, $ip, $request, $d): void {
            $status = http_response_code();
            if (!is_int($status)) {
                return;
            }
            $type = '';
            $headers = [];
            foreach (headers_list() as $line) {
                [$name, $value] = explode(':', $line, 2) + [1 => ''];
                $headers[] = [$name, trim($value)];
                if (strcasecmp($name, 'content-type') === 0) {
                    $type = trim($value);
                }
            }
            try {
                $shield->observe($ip, $request->path, $status, $d->induced, $type, $d->method);
                if (!self::$decoy) {
                    $shield->observeHeaders($ip, $request->path, $status, $headers);
                }
            } catch (\Throwable $e) {
                error_log('artex-shield: observe failed: ' . $e->getMessage());
            }
        });
        return $d;
    }

    /**
     * Answer this request with $text, as plain text, when it is a GET or HEAD of
     * $path: how a decoy file such as the fake config lure is served. Call it
     * after protect(), so a stopped request never gets it and the answer is
     * observed. With $shield, it carries the site's own headers (decoy_headers). Returns when the request is for
     * anything else.
     */
    public static function serveText(string $path, string $text, ?array $server = null, ?Shield $shield = null): void
    {
        $request = Request::fromGlobals($server ?? $_SERVER);
        if ($request->path === $path && ($request->method === 'GET' || $request->method === 'HEAD')) {
            self::$decoy = true;
            $headers = [['Content-Type', 'text/plain; charset=utf-8'], ['Content-Length', (string) strlen($text)],
                ['Cache-Control', 'no-store'], ['X-Robots-Tag', 'noindex']];
            self::answer(['status' => 200, 'headers' => $shield === null ? $headers : $shield->dress($headers, $path),
                'body' => $text], $request->method);
        }
    }

    /** What a stopped request gets: 403 or 429, plain text, a reference to quote. */
    public static function reply(Decision $d): array
    {
        if ($d->action === 'block' || $d->action === 'refuse') {
            $body = 'Request ' . ($d->action === 'block' ? 'blocked' : 'refused') . ". Reference: {$d->ref}\n";
            return ['status' => 403, 'headers' => [['Content-Type', 'text/plain; charset=utf-8'],
                ['Content-Length', (string) strlen($body)], ['Cache-Control', 'no-store']], 'body' => $body];
        }
        $body = "Too many requests. Reference: {$d->ref}\n";
        return ['status' => 429, 'headers' => [['Content-Type', 'text/plain; charset=utf-8'], ['Content-Length', (string) strlen($body)],
            ['Retry-After', (string) $d->retryAfter], ['Cache-Control', 'no-store']], 'body' => $body];
    }

    private static function answer(array $r, string $method): never
    {
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        http_response_code($r['status']);
        foreach ($r['headers'] as [$name, $value]) {
            header("$name: $value", $name !== 'Set-Cookie');        // which may come more than once
        }
        if ($method !== 'HEAD') {
            echo $r['body'];
        }
        exit;
    }
}
