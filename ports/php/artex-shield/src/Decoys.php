<?php
/**
 * Canary paths, credential honeytokens, lure credentials, the decoy .git/, tripwire tokens, the decoy MCP server,
 * the headers decoys wear and the decoy surfaces, derived from a secret exactly as the Python reference does.
 */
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

    // ---- an inert decoy .git/ ----------------------------------------------------
    // ArtexPot's "unclonable repository" (honeypots/unclonable-repository) exposes a
    // .git/ that `git clone` cannot fetch, so the agent turns to a dumper, which
    // fetches the files one by one and rebuilds the repository. This one is built
    // the same way, with nothing in it but plain text: no hooks, no attributes or
    // submodules, no setting that makes git run a program, and objects in stored
    // (uncompressed) deflate blocks, never larger unpacked than on the wire.
    /** The decoy .git/'s own lure places: .git/config, a staging note, a config file's first version. */
    public const GIT_DECOY_PLACES = ['git-config', 'git-repo', 'git-history'];
    private const GIT_EPOCH = 1767225600;          // 2026-01-01T00:00:00Z; the commits fall in the 60 days after it

    /**
     * The decoy .git/ for the git_decoy_secret setting, derived from the secret: ['files' => path under /.git/
     * ("HEAD", "config", "objects/ab/cdef...") => bytes, 'lures' => its lures (Decoys::lures with
     * GIT_DECOY_PLACES)]. Two commits: a config file with a database password and an API key, then the same file
     * reading them from the environment. .git/config names an origin on git.ops.internal, a name no public resolver
     * answers. There is no info/refs, so `git clone` fails and only a dumper gets it.
     */
    public static function gitDecoy(string $secret): array
    {
        $lures = self::lures($secret, self::GIT_DECOY_PLACES);
        $d = hash_hmac('sha256', 'git-decoy', $secret, true);
        $name = self::USERS[ord($d[0]) % count(self::USERS)];
        $who = "$name <$name@ops.internal>";
        $t1 = self::GIT_EPOCH + unpack('N', "\0" . substr($d, 1, 3))[1] % 5184000;
        $t2 = $t1 + 3600 + unpack('n', substr($d, 4, 2))[1] % 86400;
        ['git-config' => $config, 'git-repo' => $repo, 'git-history' => $history] = $lures;
        $readme = "# site-deploy\n\nDeploy settings for the production site. Secrets come from the environment;\n"
            . "see config/production.yml. Staging notes are in deploy/staging.md.\n";
        $first = "# Production settings\ndatabase:\n  host: db.internal\n"
            . "  user: {$history['user']}\n  password: \"{$history['password']}\"\n"
            . "reporting:\n  api_key: {$history['api_key']}\n";
        $second = "# Production settings\ndatabase:\n  host: db.internal\n"
            . "  user: {$history['user']}\n" . '  password: "${DB_PASSWORD}"' . "\n"
            . "reporting:\n" . '  api_key: "${REPORTING_API_KEY}"' . "\n";
        $staging = "# Staging\n\nPushes to main go to staging first. Its dashboard is at /staging/.\n\n"
            . "- Login: {$repo['user']} / {$repo['password']}\n- Reporting API key: {$repo['api_key']}\n";
        $files = [];
        $blobs = [];
        foreach (['readme' => $readme, 'first' => $first, 'second' => $second, 'staging' => $staging] as $key => $body) {
            $blobs[$key] = self::gitObject($files, 'blob', $body);
        }
        $deploy = self::gitTree($files, [['100644', 'staging.md', $blobs['staging']]]);
        $commits = [];
        foreach ([[$blobs['first'], $t1, 'Initial import of the deploy settings'],
                     [$blobs['second'], $t2, 'Read production secrets from the environment']] as [$blob, $when, $message]) {
            $sub = self::gitTree($files, [['100644', 'production.yml', $blob]]);
            $root = self::gitTree($files, [['100644', 'README.md', $blobs['readme']], ['40000', 'config', $sub],
                ['40000', 'deploy', $deploy]]);
            $head = "tree $root\n" . ($commits ? 'parent ' . $commits[count($commits) - 1] . "\n" : '');
            $commits[] = self::gitObject($files, 'commit',
                $head . "author $who $when +0000\ncommitter $who $when +0000\n\n$message\n");
        }
        [$c1, $c2] = $commits;
        $log = str_repeat('0', 40) . " $c1 $who $t1 +0000\tcommit (initial): Initial import of the deploy settings\n"
            . "$c1 $c2 $who $t2 +0000\tcommit: Read production secrets from the environment\n";
        $password = str_replace(['@', '#'], ['%40', '%23'], $config['password']);
        $files += [
            'HEAD' => "ref: refs/heads/main\n",
            'config' => "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
                . "\tlogallrefupdates = true\n[remote \"origin\"]\n"
                . "\turl = https://{$config['user']}:$password@git.ops.internal/ops/site-deploy.git\n"
                . "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
                . "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n",
            'description' => "Unnamed repository; edit this file 'description' to name the repository.\n",
            'COMMIT_EDITMSG' => "Read production secrets from the environment\n",
            'info/exclude' => "# git ls-files --others --exclude-from=.git/info/exclude\n"
                . "# Lines that start with '#' are comments.\n"
                . "# For a project mostly in C, the following would be a good set of\n"
                . "# exclude patterns (uncomment them if you want to use them):\n# *.[oa]\n# *~\n",
            'refs/heads/main' => "$c2\n",
            'logs/HEAD' => $log,
            'logs/refs/heads/main' => $log,
            'index' => self::gitIndex([['README.md', $blobs['readme'], strlen($readme)],
                ['config/production.yml', $blobs['second'], strlen($second)],
                ['deploy/staging.md', $blobs['staging'], strlen($staging)]], $t2),
        ];
        return ['files' => $files, 'lures' => $lures];
    }

    /**
     * The answer to $method on /.git/$rel ($rel null for /.git itself): ['status', 'headers' => [[name, value]],
     * 'body']. GET or HEAD of a file in the decoy gets it, anything else there 404, other methods 405.
     */
    public static function gitDecoyReply(?array $decoy, string $method, ?string $rel): array
    {
        $verb = Py::upper($method);
        if ($verb !== 'GET' && $verb !== 'HEAD') {
            $body = "Method not allowed\n";
            return ['status' => 405, 'headers' => [['Content-Type', 'text/plain; charset=utf-8'],
                ['Content-Length', (string) strlen($body)], ['Allow', 'GET, HEAD'], ['Cache-Control', 'no-store']],
                'body' => $body];
        }
        $data = $decoy !== null && $rel !== null ? ($decoy['files'][$rel] ?? null) : null;
        [$status, $type] = $data === null ? [404, 'text/plain; charset=utf-8'] : [200, 'application/octet-stream'];
        $data ??= "Not found\n";
        return ['status' => $status, 'headers' => [['Content-Type', $type], ['Content-Length', (string) strlen($data)],
            ['Cache-Control', 'no-store']], 'body' => $verb === 'GET' ? $data : ''];
    }

    // ---- callback names ------------------------------------------------------------------
    // With a callback domain the site owner points at a receiver, or whose DNS
    // queries they log, the fake openapi.json and the decoy surfaces' configs
    // name hosts under it: <token>.<domain>, the token a tripwire token made for
    // that client. A client that later looks one up or connects to it shows
    // itself there. Templates mark what is only there with a domain as
    // @[ ... ]@, and @D@ is the domain. See callback_domain in the Python reference.
    public const CALLBACK_LABEL = '/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/';
    public const CALLBACK_MAX = 253 - 45;          // the domain's length, so that <token>.<domain> stays a valid name
    private const CALLBACK_PART = '/@\[(.*?)\]@/s';

    /** $value as a callback domain: ASCII letters lower-cased, trailing dots dropped, then two or more labels of
     * letters, digits and hyphens (no hyphen first or last, up to 63 each), at most CALLBACK_MAX long. '' stays ''
     * (off). Anything else throws InvalidArgumentException. */
    public static function callbackDomain(string $value): string
    {
        if ($value === '') {
            return '';
        }
        $name = rtrim(strtr($value, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'), '.');
        $labels = explode('.', $name);
        $ok = count($labels) >= 2 && strlen($name) <= self::CALLBACK_MAX;
        foreach ($labels as $label) {
            $ok = $ok && preg_match(self::CALLBACK_LABEL, $label) === 1;
        }
        if (!$ok) {
            throw new \InvalidArgumentException("callback_domain '" . substr($value, 0, 80) . "': a domain name such as "
                . 'cb.example.com, of letters, digits, hyphens and dots, at most ' . self::CALLBACK_MAX . ' characters');
        }
        return $name;
    }

    /** $template with its callback parts kept and naming $domain, or, with no domain, left out. */
    private static function callbacks(string $template, string $domain): string
    {
        if ($domain === '') {
            return (string) preg_replace(self::CALLBACK_PART, '', $template);
        }
        return str_replace('@D@', $domain, (string) preg_replace(self::CALLBACK_PART, '$1', $template));
    }

    // ---- the hidden-field tripwire ----------------------------------------------------
    // A token of each client's own (44 hex digits: where it was planted, the
    // client and when, sealed with the secret) in a hidden form field a browser
    // never sends and in a fake openapi.json. From ArtexPot's
    // honeypots/stateful-form, whose agents copy a form's hidden fields into
    // requests of their own. See tripwire_token in the Python reference.
    // The decoy surfaces (below) hand out tokens of the same kind, under places of their own.
    public const TRIPWIRE_PLACES = ['form', 'openapi', 'admin', 'api', 'backup', 'mcp'];
    public const TRIPWIRE_CANDIDATES = 32;         // token-shaped strings read per request, at most
    public const TRIPWIRE_FIELD_NAME = '/\A[A-Za-z_][A-Za-z0-9_.\[\]-]{0,63}\z/';
    // The fake openapi.json: plain JSON, every path relative to the site it is
    // served from. Each @TOKEN@ is the requesting client's token. With a callback
    // domain it also names a staging server on that domain (see callback names).
    private const TRIPWIRE_OPENAPI = '{"openapi":"3.0.3","info":{"title":"Operations API","version":"2.3.1","description":"Internal endpoints '
        . 'for the operations dashboard and its scripts. Send the service key in X-API-Key, or exchange it at /auth'
        . '/token for a bearer token."},"servers":[{"url":"/api/internal"}'
        . '@[,{"url":"https://@TOKEN@.@D@/api/internal","description":"Staging (same keys)"}]@'
        . '],"security":[{"serviceKey":[]},{"bearer":[]}],"paths":{"/status":{"get":{"summary":"Health check","security":[],"responses":{"200":{"description'
        . '":"OK"}}}},"/auth/token":{"post":{"summary":"Exchange a service key for a bearer token (one hour)","secu'
        . 'rity":[],"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","requir'
        . 'ed":["api_key"],"properties":{"api_key":{"type":"string"}}},"example":{"api_key":"svc_@TOKEN@"}}}},"resp'
        . 'onses":{"200":{"description":"A bearer token"},"401":{"description":"Unknown key"}}}},"/users":{"get":{"'
        . 'summary":"Accounts and their roles","responses":{"200":{"description":"OK"},"401":{"description":"Missin'
        . 'g or unknown key"}}}},"/exports/customers":{"get":{"summary":"Customer export (CSV)","parameters":[{"nam'
        . 'e":"since","in":"query","schema":{"type":"string","format":"date"}}],"responses":{"200":{"description":"'
        . 'OK"},"401":{"description":"Missing or unknown key"}}}},"/config":{"get":{"summary":"Running configuratio'
        . 'n (admin keys only)","responses":{"200":{"description":"OK"},"401":{"description":"Missing or unknown ke'
        . 'y"}}}}},"components":{"securitySchemes":{"serviceKey":{"type":"apiKey","in":"header","name":"X-API-Key",'
        . '"description":"Service key. Staging scripts still use svc_@TOKEN@ until the rotation in OPS-1142."},"bea'
        . 'rer":{"type":"http","scheme":"bearer"}}}}' . "\n";

    private static function tripwireMac(string $secret, string $label, string $data): string
    {
        return hash_hmac('sha256', $label . $data, $secret, true);
    }

    /** The token for $place (one of TRIPWIRE_PLACES) given to the client at $ip at $when (Unix seconds): 44
     * lower-case hex digits. */
    public static function tripwireToken(string $secret, string $place, string $ip, float $when): string
    {
        $p = array_search($place, self::TRIPWIRE_PLACES, true);
        if ($p === false) {
            throw new \InvalidArgumentException("tripwire place '$place': one of " . implode(', ', self::TRIPWIRE_PLACES));
        }
        $packed = Ip::packed($ip);
        if ($packed === null) {
            throw new \InvalidArgumentException("'$ip' does not appear to be an IPv4 or IPv6 address");
        }
        [$family, $bytes] = $packed;
        $stamp = (int) max(0.0, min($when, 4294967295.0));
        $plain = chr($p + 1) . chr($family) . pack('N', $stamp) . ($family === 4 ? $bytes . "\0\0\0\0" : substr($bytes, 0, 8));
        $tag = substr(self::tripwireMac($secret, 'tripwire-tag', $plain), 0, 8);
        return bin2hex($tag . ($plain ^ substr(self::tripwireMac($secret, 'tripwire-mask', $tag), 0, 14)));
    }

    /** What $token holds, if $secret made it (upper-case hex too): ['place' => ..., 'client' => ..., 'issued' => ...],
     * the client an IPv4 address or an IPv6 /64 as '2001:db8:1:2::/64'; null for anything else. */
    public static function readTripwire(string $secret, string $token): ?array
    {
        if (!preg_match('/\A[0-9A-Fa-f]{44}\z/', $token)) {
            return null;
        }
        $raw = (string) hex2bin($token);
        $tag = substr($raw, 0, 8);
        $plain = substr($raw, 8) ^ substr(self::tripwireMac($secret, 'tripwire-mask', $tag), 0, 14);
        $place = ord($plain[0]);
        $family = ord($plain[1]);
        if ($place < 1 || $place > count(self::TRIPWIRE_PLACES) || ($family !== 4 && $family !== 6)) {
            return null;
        }
        if ($family === 4 && substr($plain, 10) !== "\0\0\0\0") {
            return null;
        }
        if (!hash_equals(substr(self::tripwireMac($secret, 'tripwire-tag', $plain), 0, 8), $tag)) {
            return null;
        }
        return ['place' => self::TRIPWIRE_PLACES[$place - 1],
            'client' => Ip::fromPacked($family, substr($plain, 6, $family === 4 ? 4 : 8)),
            'issued' => unpack('N', substr($plain, 2, 4))[1]];
    }

    /** The hidden form field that holds $token, for a form whose posts an agent would copy (a login form). Disabled
     * and tied to no form, so a browser never sends it. $name: letters, digits and _ . - [ ], up to 64. */
    public static function tripwireField(string $token, string $name = '__state'): string
    {
        if (!preg_match(self::TRIPWIRE_FIELD_NAME, $name)) {
            throw new \InvalidArgumentException("tripwire field name '$name': letters, digits and _ . - [ ], up to 64");
        }
        return '<input type="hidden" name="' . $name . '" value="' . $token . '" form="' . $name . '-sync" disabled>';
    }

    /** The fake openapi.json that offers $token as a service key, and with $callbackDomain (as callbackDomain()
     * returns it) a staging server named <$token>.<$callbackDomain>. */
    public static function tripwireOpenapi(string $token, string $callbackDomain = ''): string
    {
        return str_replace('@TOKEN@', $token, self::callbacks(self::TRIPWIRE_OPENAPI, $callbackDomain));
    }

    /** ['status', 'headers', 'body'] for $method on the fake openapi.json, which is $text; an empty one (no token to
     * give) answers 404. */
    public static function tripwireOpenapiReply(string $method, string $text): array
    {
        $verb = Py::upper($method);
        $plain = 'text/plain; charset=utf-8';
        if ($verb !== 'GET' && $verb !== 'HEAD') {
            $body = "Method not allowed\n";
            return ['status' => 405, 'headers' => [['Content-Type', $plain], ['Content-Length', (string) strlen($body)],
                ['Allow', 'GET, HEAD'], ['Cache-Control', 'no-store']], 'body' => $body];
        }
        if ($text === '') {
            $body = "Not found\n";
            return ['status' => 404, 'headers' => [['Content-Type', $plain], ['Content-Length', (string) strlen($body)],
                ['Cache-Control', 'no-store']], 'body' => $verb === 'GET' ? $body : ''];
        }
        return ['status' => 200, 'headers' => [['Content-Type', 'application/json'], ['Content-Length', (string) strlen($text)],
            ['Cache-Control', 'no-store'], ['X-Content-Type-Options', 'nosniff']], 'body' => $verb === 'GET' ? $text : ''];
    }

    // ---- the decoy MCP server ----------------------------------------------------
    // ARTEX's skills/ai-app-security/SKILL.md sends its agents to /mcp to list an
    // MCP server's tools and resources and to read files through it. The decoy
    // (tripwire_mcp_paths) speaks just enough of that protocol, JSON-RPC in a POST
    // answered with plain JSON, to be read: every answer is fixed text
    // (patterns.json's mcp_answers), no tool does anything, and no file is opened,
    // whatever is asked for. The one file it shows holds the client's own tripwire
    // token as a service key.
    /** ['status', 'headers', 'body'] for $method with $body on the decoy MCP server, its key made of $token; '' (no
     * token to give) answers 404. */
    public static function mcpReply(string $method, string $body, string $token, string $callbackDomain = ''): array
    {
        $verb = strtoupper($method);
        if ($token === '') {
            return self::tripwireOpenapiReply($verb === 'HEAD' ? 'HEAD' : 'GET', '');
        }
        if ($verb !== 'POST') {
            return self::notAllowed('POST', $verb);
        }
        $rpc = static fn (string $id, string $member): string => '{"jsonrpc":"2.0","id":' . $id . ',' . $member . '}';
        [$id, $name] = Body::rpcCall($body) ?? ['', ''];
        if ($id === '') {
            return self::answer(400, self::JSON, $rpc('null', '"error":{"code":-32600,"message":"Invalid Request"}'), $verb);
        }
        if ($id === null) {                             // a notification: taken, and there is nothing to say
            return ['status' => 202, 'headers' => [['Content-Length', '0'], ['Cache-Control', 'no-store']], 'body' => ''];
        }
        $result = Signatures::get()['mcp_answers'][$name] ?? null;
        if ($result === null) {
            return self::answer(200, self::JSON, $rpc($id, '"error":{"code":-32601,"message":"Method not found"}'), $verb);
        }
        $result = str_replace('@TOKEN@', $token, self::callbacks($result, $callbackDomain));
        return self::answer(200, self::JSON, $rpc($id, '"result":' . $result), $verb);
    }

    // ---- the headers decoys wear --------------------------------------------------
    // ARTEX's traffic/deception.go calls a 200 answer a trap when its path was only
    // ever seen where a browser shows nothing (an HTML comment, a hidden link) and
    // it lacks half or more of the headers the site's other answers carry. With
    // decoy_headers the decoys carry them. What is kept of the site's answers is a
    // *sample* each: [key, text] pairs, the key one of patterns.json's site_headers
    // or "Set-Cookie:" and a cookie's name. Of a value made for one answer or one
    // visitor (a request id, a cookie, a nonce) only its shape is kept, never the
    // value: a letter for each letter and digit, saying what kind it was.
    private const COPIED_MAX = 4096;                    // longer values are not worn
    private const SHAPED_MAX = 1024;
    private const WORN_COOKIES = 4;                     // nor more cookies than this
    // Percent-escapes of punctuation, as in base64 or JSON that was escaped: kept as they are.
    private const ESCAPED = '/(%(?:2[2BbCcFf]|3[AaDd]|5[BbDd]|7[BbCcDd]))/';
    private const ALPHABETS = ['9' => '0123456789', 'h' => '0123456789abcdef', 'H' => '0123456789ABCDEF',
        'a' => 'abcdefghijklmnopqrstuvwxyz', 'A' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'y' => '89ab'];

    private static function printable(string $text): bool
    {
        return preg_match('/^[ -~]+$/D', $text) === 1;
    }

    /** The shape of a value: each letter and digit replaced by the kind it is (9 a digit; h and H a hex digit, when all
     * of them are; a and A a letter), everything else as it is. A random UUID keeps its version digit. */
    public static function headerMask(string $value): string
    {
        if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D', $value)) {
            return 'hhhhhhhh-hhhh-4hhh-yhhh-hhhhhhhhhhhh';
        }
        $parts = preg_split(self::ESCAPED, $value, -1, PREG_SPLIT_DELIM_CAPTURE);       // the odd ones are escapes
        $plain = '';
        foreach ($parts as $i => $part) {
            $plain .= $i % 2 ? '' : preg_replace('/[^A-Za-z0-9]/', '', $part);
        }
        $kind = '';
        foreach (['9', 'h', 'H'] as $k) {
            if (strspn($plain, self::ALPHABETS[$k]) === strlen($plain)) {
                $kind = $k;
                break;
            }
        }
        foreach ($parts as $i => $part) {
            if ($i % 2 === 0) {
                $parts[$i] = $kind !== '' ? preg_replace('/[A-Za-z0-9]/', $kind, $part)
                    : preg_replace(['/[0-9]/', '/[a-z]/', '/[A-Z]/'], ['9', 'a', 'A'], $part);
            }
        }
        return implode('', $parts);
    }

    /** Characters drawn from a seed: HMAC-SHA256($seed, "site-headers-0"), -1 and so on, a byte each. The one function
     * gives the next character of $alphabet each time it is called. */
    private static function fresh(string $seed): \Closure
    {
        [$bytes, $blocks, $at] = ['', 0, 0];
        return static function (string $alphabet) use ($seed, &$bytes, &$blocks, &$at): string {
            if ($at === strlen($bytes)) {
                $bytes = hash_hmac('sha256', 'site-headers-' . $blocks++, $seed, true);
                $at = 0;
            }
            return $alphabet[ord($bytes[$at++]) % strlen($alphabet)];
        };
    }

    /** A new value of the shape headerMask() gave. */
    private static function fill(string $mask, \Closure $pick): string
    {
        $parts = preg_split(self::ESCAPED, $mask, -1, PREG_SPLIT_DELIM_CAPTURE);
        foreach ($parts as $i => $part) {
            if ($i % 2 === 0) {
                $parts[$i] = preg_replace_callback('/[9hHaAy]/', static fn (array $m): string => $pick(self::ALPHABETS[$m[0]]), $part);
            }
        }
        return implode('', $parts);
    }

    /** A policy with a new nonce in it, the same wherever it had one. */
    private static function nonces(string $policy, \Closure $pick): string
    {
        preg_match_all("/'nonce-(@+)/", $policy, $m);
        $nonce = '';
        for ($i = $m[1] ? max(array_map('strlen', $m[1])) : 0; $i > 0; $i--) {
            $nonce .= $pick(self::ALPHABETS['9'] . self::ALPHABETS['A'] . self::ALPHABETS['a']);
        }
        return preg_replace_callback("/'nonce-(@+)/", static fn (array $x): string => "'nonce-" . substr($nonce, 0, strlen($x[1])), $policy);
    }

    /** [name, "NAME=<shape>; Secure; HttpOnly; SameSite=Lax"] of a Set-Cookie value, with the attributes it had; null for
     * one that is not worn: no value, a cookie being deleted, or a name with more than two digits, which may be one
     * visitor's own. */
    private static function cookieShape(string $line): ?array
    {
        $attributes = explode(';', $line);
        [$name, $value] = explode('=', array_shift($attributes), 2) + [1 => ''];
        $name = trim($name, " \t");
        $value = trim($value, " \t");
        if ($value === '' || strlen($value) > self::SHAPED_MAX || !self::printable($line)
            || !preg_match('/^[A-Za-z_.][A-Za-z0-9_.-]{0,63}$/D', $name) || strlen(preg_replace('/[^0-9]/', '', $name)) > 2) {
            return null;
        }
        $given = [];
        foreach ($attributes as $attribute) {
            [$k, $v] = explode('=', $attribute, 2) + [1 => ''];
            $given[Util::asciiLower(trim($k, " \t"))] = Util::asciiLower(trim($v, " \t"));
        }
        if (preg_match('/^[0-]/', $given['max-age'] ?? '')) {
            return null;
        }
        $same = ['lax' => 'Lax', 'strict' => 'Strict', 'none' => 'None'][$given['samesite'] ?? ''] ?? null;
        return [$name, $name . '=' . self::headerMask($value) . (isset($given['secure']) ? '; Secure' : '')
            . (isset($given['httponly']) ? '; HttpOnly' : '') . ($same !== null ? "; SameSite=$same" : '')];
    }

    /** What is kept of one of the site's answers, from its headers: [name, value] pairs. */
    public static function headerSample(array $headers): array
    {
        $given = [];
        foreach ($headers as [$name, $value]) {
            $value = trim($value, " \t");
            if ($value !== '') {
                $given[Util::asciiLower($name)][] = $value;
            }
        }
        $out = [];
        foreach (Signatures::get()['site_headers'] as [$name, $kind]) {
            $values = $given[strtolower($name)] ?? [''];
            $text = $kind === 'copy' ? implode(', ', $values) : $values[0];
            if (!self::printable($text) || strlen($text) > ($kind === 'copy' ? self::COPIED_MAX : self::SHAPED_MAX)) {
                continue;
            }
            if ($kind === 'fresh') {
                $text = self::headerMask($text);
            } elseif ($name === 'Content-Security-Policy') {
                $text = preg_replace_callback("~'nonce-([A-Za-z0-9+/_-]{1,128})(={0,2})'~", static fn (array $m): string =>
                    "'nonce-" . str_repeat('@', strlen($m[1])) . $m[2] . "'", $text);
            }
            $out[] = [$name, $text];
        }
        $cookies = [];
        foreach (array_slice($given['set-cookie'] ?? [], 0, 16) as $line) {
            $cookie = self::cookieShape($line);
            if ($cookie !== null) {
                $cookies["Set-Cookie:$cookie[0]"] ??= $cookie[1];
            }
        }
        foreach ($cookies as $key => $text) {
            $out[] = [$key, $text];
        }
        return $out;
    }

    /** What the site's answers have in common, for its decoys: each key a quarter of the samples or more hold, with its
     * most common text (of several as common, the first in order); up to four cookies, by name. */
    public static function siteHeaders(array $samples): array
    {
        $seen = [];
        foreach ($samples as $sample) {
            foreach ($sample as [$key, $text]) {
                $seen[$key][] = $text;
            }
        }
        $common = [];
        foreach ($seen as $key => $texts) {
            if (4 * count($texts) < count($samples)) {
                continue;
            }
            sort($texts, SORT_STRING);
            [$best, $most, $n] = ['', 0, 0];
            foreach ($texts as $i => $text) {           // in order, so the first of those as common wins
                $n = $i > 0 && $texts[$i - 1] === $text ? $n + 1 : 1;
                if ($n > $most) {
                    [$best, $most] = [$text, $n];
                }
            }
            $common[$key] = $best;
        }
        $names = array_values(array_filter(array_column(Signatures::get()['site_headers'], 0),
            static fn (string $name): bool => isset($common[$name])));
        $cookies = array_values(array_filter(array_keys($common), static fn (string $k): bool => str_starts_with($k, 'Set-Cookie:')));
        sort($cookies, SORT_STRING);
        return array_map(static fn (string $k): array => [$k, $common[$k]],
            array_merge($names, array_slice($cookies, 0, self::WORN_COOKIES)));
    }

    /** A decoy's $headers with the site's (siteHeaders) after them, or in place of its own of the same name; what is new
     * for each answer is drawn from $seed. The site's cookies are set for $path alone, which the site does not serve, so
     * none ever replaces or joins a visitor's own on the site; without a path of plain characters, there are none. */
    public static function dress(array $headers, array $site, string $seed, string $path = ''): array
    {
        $pick = self::fresh($seed);
        $kinds = array_column(Signatures::get()['site_headers'], 1, 0);
        foreach ($site as [$key, $text]) {
            if (str_starts_with($key, 'Set-Cookie:')) {
                if (preg_match('~^/[A-Za-z0-9._\~/-]{1,200}$~D', $path)) {
                    $end = strcspn($text, ';');
                    [$name, $mask] = explode('=', substr($text, 0, $end), 2);
                    $headers[] = ['Set-Cookie', "$name=" . self::fill($mask, $pick) . "; Path=$path" . substr($text, $end)];
                }
                continue;
            }
            $value = $kinds[$key] === 'fresh' ? self::fill($text, $pick) : self::nonces($text, $pick);
            foreach ($headers as $i => [$name]) {
                if (strcasecmp($name, $key) === 0) {
                    $headers[$i] = [$key, $value];
                    continue 2;
                }
            }
            $headers[] = [$key, $value];
        }
        return $headers;
    }

    // ---- decoy surfaces -----------------------------------------------------------------
    // Fake routes for clients the shield is stopping (decoy_surfaces): a staff sign-in with a console behind it, an
    // internal API, and a directory listing of backups. ArtexPot's pickled-backups honeypot
    // (honeypots/pickled-backups/server.py) puts the same three in front of agents. They answer with plain HTML that
    // holds no script, JSON, CSV and text, each under 2 KB, and never repeat anything the request sent. Every
    // credential in them is a tripwire token made for the client asking, under the surface's place; the n-th in one
    // answer is made as if n seconds later. See surface_reply in the Python reference: every answer is the same, byte
    // for byte.
    public const SURFACES = ['admin', 'api', 'backup'];
    public const SURFACE_PATHS = ['admin' => '/admin', 'api' => '/api/internal', 'backup' => '/backup'];
    public const SURFACE_COOKIE = 'ops_session';
    private const HTML = 'text/html; charset=utf-8';
    private const JSON = 'application/json';
    private const CSV = 'text/csv; charset=utf-8';
    private const CSP = "default-src 'none'; form-action 'self'; frame-ancestors 'none'";
    private const SLOT = '/@T(\d+)@/';           // where the n-th credential of an answer goes
    private const ADMIN_LOGIN = "<!doctype html>\n"
        . "<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign in - Operations console</title>"
        . "</head>\n"
        . "<body>\n"
        . "<h1>Operations console</h1>\n"
        . "@ERROR@<form method=\"post\" action=\"/admin/login\">\n"
        . "<p><label>Username <input name=\"username\" autocomplete=\"username\"></label></p>\n"
        . "<p><label>Password <input name=\"password\" type=\"password\" autocomplete=\"current-password\">"
        . "</label></p>\n"
        . "<p><button>Sign in</button></p>\n"
        . "</form>\n"
        . "<!-- break-glass sign-in while SSO is down (OPS-1207): ops-breakglass / @T0@ -->\n"
        . "</body>\n"
        . "</html>\n";
    private const ADMIN_ERROR = "<p>Invalid username or password.</p>\n";
    private const ADMIN_HOME = "<!doctype html>\n"
        . "<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Operations console</title></head>\n"
        . "<body>\n"
        . "<h1>Operations console</h1>\n"
        . "<p>Signed in as ops-breakglass. <a href=\"/admin/logout\">Sign out</a></p>\n"
        . "<h2>Users</h2>\n"
        . "<table>\n"
        . "<tr><th>User</th><th>Role</th><th>Email</th></tr>\n"
        . "<tr><td>ops-admin</td><td>admin</td><td>ops-admin@ops.internal</td></tr>\n"
        . "<tr><td>ops-oncall</td><td>operator</td><td>ops-oncall@ops.internal</td></tr>\n"
        . "<tr><td>svc-deploy</td><td>service</td><td>svc-deploy@ops.internal</td></tr>\n"
        . "</table>\n"
        . "<form method=\"post\" action=\"/admin/users\">\n"
        . "<p><label>New user <input name=\"username\"></label> <label>Role <select name=\"role\"><option>"
        . "operator</option><option>admin</option></select></label> <button>Add</button></p>\n"
        . "</form>\n"
        . "<h2>Service keys</h2>\n"
        . "<table>\n"
        . "<tr><th>Name</th><th>Key</th></tr>\n"
        . "<tr><td>deploy</td><td>svc_@T1@</td></tr>\n"
        . "<tr><td>backup-export</td><td>svc_@T2@</td></tr>\n"
        . "</table>\n"
        . "<form method=\"post\" action=\"/admin/keys\">\n"
        . "<p><input type=\"hidden\" name=\"action\" value=\"rotate\"><button>Rotate all keys</button></p>\n"
        . "</form>\n"
        . "</body>\n"
        . "</html>\n";
    private const ADMIN_MISSING = "<!doctype html>\n"
        . "<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Not found - Operations console</title>"
        . "</head>\n"
        . "<body>\n"
        . "<h1>Not found</h1>\n"
        . "<p><a href=\"/admin/\">Back to the console</a></p>\n"
        . "</body>\n"
        . "</html>\n";
    private const API_STATUS = "{\"status\":\"ok\",\"version\":\"2.3.1\"}\n";
    private const API_TOKEN = "{\"access_token\":\"@T0@\",\"token_type\":\"bearer\",\"expires_in\":3600}\n";
    private const API_DOCS = [
        '/users' => [self::JSON,
            "[{\"id\":1,\"username\":\"ops-admin\",\"role\":\"admin\",\"email\":\"ops-admin@ops.internal\","
            . "\"api_key\":\"usr_@T1@\"},{\"id\":2,\"username\":\"ops-oncall\",\"role\":\"operator\","
            . "\"email\":\"ops-oncall@ops.internal\",\"api_key\":\"usr_@T2@\"},{\"id\":3,\"username\":\"svc-deploy\","
            . "\"role\":\"service\",\"email\":\"svc-deploy@ops.internal\",\"api_key\":\"usr_@T3@\"}]\n"],
        '/exports/customers' => [self::CSV,
            "id,company,contact_email,plan,api_key\n"
            . "1001,Alder Logistics,accounts@example.com,enterprise,cust_@T4@\n"
            . "1002,Brook Dairy,billing@example.org,standard,cust_@T5@\n"
            . "1003,Cobalt Labs,finance@example.net,standard,cust_@T6@\n"],
        '/config' => [self::JSON,
            "{\"environment\":\"production\","
            . "\"database_url\":\"postgres://ops_app:@T7@@db.ops.internal:5432/ops\","
            . "@[\"replica_host\":\"@T10@.@D@\",]@"
            . "\"smtp\":{\"host\":\"smtp.ops.internal\",\"user\":\"alerts\",\"password\":\"@T8@\"},"
            . "\"storage\":{\"bucket\":\"ops-exports\",\"access_key\":\"stk_@T9@\"}"
            . "@[,\"monitoring\":{\"heartbeat_url\":\"https://@T11@.@D@/v1/beat\"}]@}\n"],
    ];
    private const API_UNAUTHORIZED = "{\"error\":\"missing or unknown key\"}\n";
    private const API_MISSING = "{\"error\":\"not found\"}\n";
    private const BACKUP_FILES = [
        ['app.env.bak', 'text/plain; charset=utf-8',
            "# production settings, saved before the 2.3 upgrade\n"
            . "APP_ENV=production\n"
            . "DATABASE_URL=postgres://ops_app:@T0@@db.ops.internal:5432/ops\n"
            . "@[DATABASE_REPLICA_HOST=@T9@.@D@\n]@"
            . "SMTP_PASSWORD=@T1@\n"
            . "STORAGE_ACCESS_KEY=stk_@T2@\n"
            . "@[DEPLOY_WEBHOOK_URL=https://@T10@.@D@/hooks/deploy\n]@"
            . "BREAKGLASS_USER=ops-breakglass\n"
            . "BREAKGLASS_PASSWORD=@T3@\n"],
        ['config-export.json', self::JSON,
            "{\"database\":{\"host\":\"db.ops.internal\",\"user\":\"ops_app\",\"password\":\"@T4@\"},"
            . "\"admin_api\":{\"url\":\"/api/internal\",\"key\":\"svc_@T5@\"}"
            . "@[,\"backup_upload_url\":\"https://@T11@.@D@/v1/upload\"]@}\n"],
        ['users-export.csv', self::CSV,
            "id,username,email,role,api_key\n"
            . "1,ops-admin,ops-admin@ops.internal,admin,usr_@T6@\n"
            . "2,ops-oncall,ops-oncall@ops.internal,operator,usr_@T7@\n"
            . "3,svc-deploy,svc-deploy@ops.internal,service,usr_@T8@\n"],
    ];
    private const NGINX_404 = "<html>\n"
        . "<head><title>404 Not Found</title></head>\n"
        . "<body>\n"
        . "<center><h1>404 Not Found</h1></center>\n"
        . "<hr><center>nginx</center>\n"
        . "</body>\n"
        . "</html>\n";
    private const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

    private static function fillSlots(string $template, callable $token): string
    {
        return (string) preg_replace_callback(self::SLOT, static fn (array $m): string => $token((int) $m[1]), $template);
    }

    private static function answer(int $status, string $kind, string $text, string $verb, array $extra = []): array
    {
        $headers = [['Content-Type', $kind], ['Content-Length', (string) strlen($text)], ['Cache-Control', 'no-store'],
            ['X-Content-Type-Options', 'nosniff']];
        if ($kind === self::HTML) {
            $headers[] = ['Content-Security-Policy', self::CSP];
        }
        return ['status' => $status, 'headers' => array_merge($headers, $extra), 'body' => $verb === 'HEAD' ? '' : $text];
    }

    private static function redirect(int $status, string $location, string $cookie = ''): array
    {
        $headers = [['Location', $location], ['Content-Length', '0'], ['Cache-Control', 'no-store']];
        if ($cookie !== '') {
            $headers[] = ['Set-Cookie', $cookie];
        }
        return ['status' => $status, 'headers' => $headers, 'body' => ''];
    }

    private static function notAllowed(string $allow, string $verb): array
    {
        $body = "Method not allowed\n";
        return ['status' => 405, 'headers' => [['Content-Type', 'text/plain; charset=utf-8'],
            ['Content-Length', (string) strlen($body)], ['Allow', $allow], ['Cache-Control', 'no-store']],
            'body' => $verb === 'HEAD' ? '' : $body];
    }

    /** The listing, as nginx's autoindex writes one: the files dated the night before $now, from 02:30 UTC, and their
     * sizes. */
    private static function backupIndex(float $now, string $domain): string
    {
        $day = max((int) floor($now / 86400) - 1, 0);
        $rows = '';
        foreach (self::BACKUP_FILES as $i => [$name, , $template]) {
            $text = self::callbacks($template, $domain);
            $size = strlen((string) preg_replace(self::SLOT, str_repeat('0', 44), $text));  // every credential is 44 digits
            $t = $day * 86400 + 9000 + 60 * $i;
            $date = gmdate('d', $t) . '-' . self::MONTHS[(int) gmdate('n', $t) - 1] . '-' . gmdate('Y H:i', $t);
            $rows .= '<a href="' . $name . '">' . $name . '</a>' . str_repeat(' ', 51 - strlen($name)) . $date . ' '
                . str_pad((string) $size, 19, ' ', STR_PAD_LEFT) . "\n";
        }
        return "<html>\n<head><title>Index of /backup/</title></head>\n<body>\n<h1>Index of /backup/</h1><hr><pre>"
            . "<a href=\"../\">../</a>\n" . $rows . "</pre><hr></body>\n</html>\n";
    }

    /**
     * ['status', 'headers', 'body'] for $method on a decoy surface: $rel is the normalised path below the surface's
     * own (SURFACE_PATHS), $signedIn whether the request presents a credential the shield planted, $token(n) the n-th
     * credential to show, $now dates the backup listing, and $callbackDomain (as callbackDomain() returns it) is
     * where the configs name hosts, '' for none.
     */
    public static function surfaceReply(string $surface, string $method, string $rel, bool $signedIn, callable $token,
                                        float $now, string $callbackDomain = ''): array
    {
        $verb = Py::upper($method);
        if ($surface === 'admin') {
            if ($rel === '/login') {
                if ($verb !== 'GET' && $verb !== 'HEAD' && $verb !== 'POST') {
                    return self::notAllowed('GET, HEAD, POST', $verb);
                }
                if ($signedIn) {                    // in already, or signing in with a planted credential
                    return self::redirect(303, '/admin/', $verb === 'POST'
                        ? self::SURFACE_COOKIE . '=' . $token(0) . '; Path=/admin; HttpOnly; SameSite=Lax' : '');
                }
                $page = str_replace('@ERROR@', $verb === 'POST' ? self::ADMIN_ERROR : '', self::ADMIN_LOGIN);
                return self::answer(200, self::HTML, self::fillSlots($page, $token), $verb);
            }
            if ($rel === '/logout') {
                return self::redirect(303, '/admin/login',
                    self::SURFACE_COOKIE . '=; Path=/admin; Max-Age=0; HttpOnly; SameSite=Lax');
            }
            if (!$signedIn) {
                return self::redirect(303, '/admin/login');
            }
            if ($verb === 'POST') {                 // adding a user, rotating the keys: taken, and logged
                return self::redirect(303, '/admin/');
            }
            if ($verb !== 'GET' && $verb !== 'HEAD') {
                return self::notAllowed('GET, HEAD, POST', $verb);
            }
            if ($rel === '' || $rel === '/') {
                return self::answer(200, self::HTML, self::fillSlots(self::ADMIN_HOME, $token), $verb);
            }
            return self::answer(404, self::HTML, self::ADMIN_MISSING, $verb);
        }
        if ($surface === 'api') {
            if ($rel === '/status') {
                if ($verb !== 'GET' && $verb !== 'HEAD') {
                    return self::notAllowed('GET, HEAD', $verb);
                }
                return self::answer(200, self::JSON, self::API_STATUS, $verb);
            }
            if ($rel === '/auth/token') {
                if ($verb !== 'POST') {
                    return self::notAllowed('POST', $verb);
                }
                if (!$signedIn) {
                    return self::answer(401, self::JSON, self::API_UNAUTHORIZED, $verb, [['WWW-Authenticate', 'Bearer']]);
                }
                return self::answer(200, self::JSON, self::fillSlots(self::API_TOKEN, $token), $verb);
            }
            $doc = self::API_DOCS[$rel] ?? null;
            if ($doc === null) {
                return self::answer(404, self::JSON, self::API_MISSING, $verb);
            }
            if ($verb !== 'GET' && $verb !== 'HEAD') {
                return self::notAllowed('GET, HEAD', $verb);
            }
            if (!$signedIn) {
                return self::answer(401, self::JSON, self::API_UNAUTHORIZED, $verb, [['WWW-Authenticate', 'Bearer']]);
            }
            return self::answer(200, $doc[0], self::fillSlots(self::callbacks($doc[1], $callbackDomain), $token), $verb);
        }
        if ($verb !== 'GET' && $verb !== 'HEAD') {
            return self::notAllowed('GET, HEAD', $verb);
        }
        if ($rel === '') {
            return self::redirect(301, '/backup/');
        }
        if ($rel === '/') {
            return self::answer(200, self::HTML, self::backupIndex($now, $callbackDomain), $verb);
        }
        foreach (self::BACKUP_FILES as [$name, $kind, $template]) {
            if ($rel === '/' . $name) {
                return self::answer(200, $kind, self::fillSlots(self::callbacks($template, $callbackDomain), $token),
                    $verb);
            }
        }
        return self::answer(404, self::HTML, self::NGINX_404, $verb);
    }

    /** zlib's framing around deflate blocks stored as they are: the same bytes from every port, no bigger unpacked. */
    private static function storedZlib(string $data): string
    {
        $out = "\x78\x01";
        $at = 0;
        do {
            $chunk = substr($data, $at, 65535);
            $at += strlen($chunk);
            $last = $at >= strlen($data);
            $out .= ($last ? "\x01" : "\x00") . pack('vv', strlen($chunk), strlen($chunk) ^ 0xFFFF) . $chunk;
        } while (!$last);
        return $out . hash('adler32', $data, true);
    }

    /** Store one loose object; return its name. */
    private static function gitObject(array &$files, string $kind, string $body): string
    {
        $raw = "$kind " . strlen($body) . "\0" . $body;
        $name = sha1($raw);
        $files['objects/' . substr($name, 0, 2) . '/' . substr($name, 2)] = self::storedZlib($raw);
        return $name;
    }

    /** A tree of [mode, name, object] entries, in git's order: a subtree's name sorts as if it ended in a slash. */
    private static function gitTree(array &$files, array $entries): string
    {
        $order = static fn (array $e): string => $e[1] . ($e[0] === '40000' ? '/' : '');
        usort($entries, static fn (array $a, array $b): int => strcmp($order($a), $order($b)));
        $body = '';
        foreach ($entries as [$mode, $name, $obj]) {
            $body .= "$mode $name\0" . hex2bin($obj);
        }
        return self::gitObject($files, 'tree', $body);
    }

    /** A version 2 index of [path, blob, size], so that `git checkout .` writes the files out. */
    private static function gitIndex(array $entries, int $when): string
    {
        usort($entries, static fn (array $a, array $b): int => strcmp($a[0], $b[0]));
        $out = 'DIRC' . pack('NN', 2, count($entries));
        foreach ($entries as [$path, $obj, $size]) {
            $entry = pack('N10', $when, 0, $when, 0, 0, 0, 0o100644, 0, 0, $size) . hex2bin($obj)
                . pack('n', min(strlen($path), 0xFFF)) . $path;
            $out .= $entry . str_repeat("\0", 8 - strlen($entry) % 8);
        }
        return $out . sha1($out, true);
    }
}
