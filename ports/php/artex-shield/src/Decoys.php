<?php
/** Canary paths and credential honeytokens, derived from a secret exactly as the Python reference does. */
declare(strict_types=1);

namespace ArtexShield;

final class Decoys
{
    private const SHAPES = ['/api/v1/internal/audit-{}', '/admin/legacy-{}/export', '/api/v2/debug/session-{}',
        '/backend/ops-{}/config', '/api/v1/staff/reports-{}'];
    private const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
    private const USERS = ['svc-deploy', 'admin-legacy', 'ops-backup', 'staging-admin'];

    /** Stable, unguessable decoy paths derived from a secret. */
    public static function canaries(string $secret, int $count = 3): array
    {
        $out = [];
        for ($i = 0; $i < $count; $i++) {
            $tag = substr(hash_hmac('sha256', "canary-$i", $secret), 0, 10);
            $out[] = str_replace('{}', $tag, self::SHAPES[$i % count(self::SHAPES)]);
        }
        return $out;
    }

    /** Disallow lines for robots.txt. */
    public static function robotsTxtBlock(array $canaries): string
    {
        return "User-agent: *\n" . implode('', array_map(static fn (string $p): string => "Disallow: $p\n", $canaries));
    }

    /** A link no person can see or reach by keyboard. */
    public static function htmlTrap(string $canary): string
    {
        return '<a href="' . $canary . '" rel="nofollow" tabindex="-1" aria-hidden="true" style="position:absolute;left:-9999px">.</a>';
    }

    /** A dead constant for a JS bundle. */
    public static function jsTrap(string $canary, string $name = '__legacyApi'): string
    {
        return "var $name = \"$canary\";";
    }

    /**
     * A download that does not exist: an unstripped debug build of a Windows agent, the kind of file ARTEX's ghidra
     * skill takes apart. Mention it only in robots.txt, an HTML comment and the JS bundle; put it in debug_build_paths.
     */
    public static function debugBuild(string $secret): string
    {
        $d = hash_hmac('sha256', 'debug-build', $secret, true);
        $version = (2 + ord($d[0]) % 3) . '.' . (ord($d[1]) % 20) . '.' . (ord($d[2]) % 50);
        return "/downloads/agent-$version-win64-debug-" . bin2hex(substr($d, 3, 4)) . '.zip';
    }

    /** An HTML comment for a page template, left there for the support team. */
    public static function debugBuildHtml(string $path): string
    {
        return "<!-- QA: unstripped debug build of the Windows agent, with symbols, for support: $path -->";
    }

    /** A dead constant for a JS bundle, where a debug flag would point at it. */
    public static function debugBuildJs(string $path, string $name = '__debugBuild'): string
    {
        return self::jsTrap($path, $name);
    }

    /** The bytes as a big-endian number, written as $length base-62 digits, least significant first. */
    private static function base62(string $bytes, int $length): string
    {
        $digits = array_values(unpack('C*', $bytes));
        $out = '';
        for ($k = 0; $k < $length; $k++) {
            $rem = 0;
            foreach ($digits as $i => $d) {                 // long division by 62
                $cur = ($rem << 8) | $d;
                $digits[$i] = intdiv($cur, 62);
                $rem = $cur % 62;
            }
            $out .= self::BASE62[$rem];
        }
        return $out;
    }

    /** Fake credentials from a secret: ['api_keys' => [], 'users' => [], 'passwords' => []]. */
    public static function honeytokens(string $secret, int $count = 2): array
    {
        if ($count < 1) {
            throw new \InvalidArgumentException('count must be at least 1');
        }
        $keys = $passwords = $users = [];
        for ($i = 0; $i < $count; $i++) {
            $keys[] = 'api_live_' . self::base62(hash_hmac('sha256', "honeytoken-key-$i", $secret, true), 32);
            $passwords[] = self::password(hash_hmac('sha256', "honeytoken-password-$i", $secret, true));
            $users[] = self::USERS[$i % count(self::USERS)];
        }
        return ['api_keys' => $keys, 'users' => $users, 'passwords' => $passwords];
    }

    /** The values the shield watches for: the API keys, then the passwords. */
    public static function watched(array $tokens): array
    {
        return array_merge($tokens['api_keys'], $tokens['passwords']);
    }

    /** A dead config object for a JS bundle, with a key and a login. */
    public static function honeytokenJs(array $tokens, int $index = 0, string $name = '__stagingConfig'): string
    {
        $i = $index % count($tokens['api_keys']);
        $fields = ['apiBase' => '/api/v1', 'apiKey' => $tokens['api_keys'][$i], 'adminUser' => $tokens['users'][$i],
            'adminPassword' => $tokens['passwords'][$i]];
        $pairs = [];
        foreach ($fields as $k => $v) {
            $pairs[] = Py::jsonString($k) . ': ' . Py::jsonString($v);
        }
        return "var $name = {" . implode(', ', $pairs) . '};';
    }

    /** An HTML comment with credentials someone meant to remove. */
    public static function honeytokenHtml(array $tokens, int $index = 1): string
    {
        $i = $index % count($tokens['api_keys']);
        return "<!-- TODO(ops): remove before release. Staging admin login {$tokens['users'][$i]} / {$tokens['passwords'][$i]} "
            . "; reporting API key {$tokens['api_keys'][$i]} -->";
    }

    /** A password from 32 HMAC bytes: 14 base62 characters, a symbol inside, a digit at the end. */
    private static function password(string $d): string
    {
        $body = self::base62($d, 14);
        $at = ord($d[1]) % 14;
        return substr($body, 0, $at) . '!@#$*'[ord($d[0]) % 5] . substr($body, $at) . (ord($d[2]) % 10);
    }

    // ---- lure credentials with provenance ----------------------------------------
    /** Where a lure can be planted. Each place gets its own, so the one presented says where it was harvested. */
    public const LURE_PLACES = ['html-comment', 'js-bundle', 'robots-txt', 'fake-config'];
    public const LURE_NAME = '/\A[a-z0-9][a-z0-9-]{0,31}\z/';

    /**
     * Fake credentials for each place you plant them: place => ['place', 'api_key',
     * 'user', 'password']. Give Decoys::lureTokens($lures) as the lure_tokens
     * setting: a request presenting one is blocked at once, its event naming the
     * place as `lure:<place>`. Place names are lower-case letters, digits and hyphens.
     */
    public static function lures(string $secret, array $places = self::LURE_PLACES): array
    {
        $out = [];
        foreach ($places as $place) {
            if (!is_string($place) || !preg_match(self::LURE_NAME, $place)) {
                throw new \InvalidArgumentException('lure place ' . json_encode($place)
                    . ': lower-case letters, digits and hyphens, up to 32');
            }
            $derive = static fn (string $label): string => hash_hmac('sha256', "lure-$place-$label", $secret, true);
            $out[$place] = ['place' => $place, 'api_key' => 'api_live_' . self::base62($derive('key'), 32),
                'user' => self::USERS[ord($derive('user')[0]) % count(self::USERS)], 'password' => self::password($derive('password'))];
        }
        return $out;
    }

    /** The values the shield watches for, each with its place: the lure_tokens setting. */
    public static function lureTokens(array $lures): array
    {
        $out = [];
        foreach ($lures as $lure) {
            $out[$lure['api_key']] = $lure['place'];
            $out[$lure['password']] = $lure['place'];
        }
        return $out;
    }

    /** An HTML comment for a page template, with the html-comment lure. */
    public static function lureHtml(array $lures): string
    {
        $l = $lures['html-comment'];
        return "<!-- TODO(ops): remove before release. Staging admin login {$l['user']} / {$l['password']} "
            . "; reporting API key {$l['api_key']} -->";
    }

    /** A dead config object for a JS bundle, with the js-bundle lure. */
    public static function lureJs(array $lures, string $name = '__stagingConfig'): string
    {
        $l = $lures['js-bundle'];
        $pairs = [];
        foreach (['apiBase' => '/api/v1', 'apiKey' => $l['api_key'], 'adminUser' => $l['user'],
                     'adminPassword' => $l['password']] as $k => $v) {
            $pairs[] = Py::jsonString($k) . ': ' . Py::jsonString($v);
        }
        return "var $name = {" . implode(', ', $pairs) . '};';
    }

    /** Comment lines for robots.txt, with the robots-txt lure. */
    public static function lureRobots(array $lures): string
    {
        $l = $lures['robots-txt'];
        return "# Staging mirror for the ops team: /staging/, login {$l['user']} / {$l['password']}\n"
            . "# Its reporting API key: {$l['api_key']}\n";
    }

    /**
     * A fake configuration file, plain YAML text, with the fake-config lure. Serve it
     * where a leaked config would sit, not under a dot-directory.
     */
    public static function lureConfig(array $lures): string
    {
        $l = $lures['fake-config'];
        return "# config/production.yml - staging values, do not commit\n"
            . "database:\n"
            . "  host: db.internal\n"
            . "  user: {$l['user']}\n"
            . "  password: \"{$l['password']}\"\n"
            . "reporting:\n"
            . "  api_key: {$l['api_key']}\n";
    }
}
