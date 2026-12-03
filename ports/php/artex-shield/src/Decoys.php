<?php
/**
 * Canary paths, credential honeytokens, lure credentials and the decoy .git/, derived from a secret exactly as the
 * Python reference does.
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
