<?php
/** Paths, decoding and the "did a page make the browser send this" test, as util.py does them. */
declare(strict_types=1);

namespace ArtexShield;

final class Util
{
    /** Undo up to two layers of URL encoding (with + as a space). */
    public static function decode(string $text): string
    {
        for ($i = 0; $i < 2; $i++) {
            $next = Py::unquotePlus($text);
            if ($next === $text) {
                break;
            }
            $text = $next;
        }
        return $text;
    }

    /** The path as the shield compares it: percent-decoded, // collapsed, rooted. */
    public static function normPath(string $path): string
    {
        $p = Py::unquote($path === '' ? '/' : $path);
        $p = (string) preg_replace('~/{2,}~', '/', $p);
        return str_starts_with($p, '/') ? $p : '/' . $p;
    }

    /** Validate path prefixes and drop trailing slashes. */
    public static function prefixes(mixed $entries, string $field): array
    {
        if (is_string($entries)) {
            throw new \InvalidArgumentException("$field must be a list of paths, not one string");
        }
        $out = [];
        foreach ((array) $entries as $entry) {
            if (!is_string($entry) || !str_starts_with($entry, '/') || trim($entry, '/') === '') {
                throw new \InvalidArgumentException("$field: " . json_encode($entry) . " must start with '/' and name a path below it");
            }
            $out[] = rtrim((string) preg_replace('~/{2,}~', '/', $entry), '/');
        }
        return $out;
    }

    /** Letters A-Z in lower case, and nothing else: strtolower follows the locale before PHP 8.2. */
    public static function asciiLower(string $s): string
    {
        return strtr($s, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
    }

    /** Validate a list of host names: letters, digits, hyphens and dots, as in
     * s3.example.com. Returned in lower case, without a trailing dot. */
    public static function hosts(mixed $entries, string $field): array
    {
        if (is_string($entries)) {
            throw new \InvalidArgumentException("$field must be a list of host names, not one string");
        }
        $out = [];
        foreach ((array) $entries as $entry) {
            $name = is_string($entry) ? rtrim(self::asciiLower($entry), '.') : '';
            if (strlen($name) > 253 || !preg_match('/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/D', $name)) {
                throw new \InvalidArgumentException("$field: " . json_encode($entry) . ' must be a host name, such as s3.example.com');
            }
            $out[] = $name;
        }
        return $out;
    }

    /** True when the name a Host header holds is one of $names or lies below
     * one: "s3.example.com" covers "bucket.s3.example.com". Its port and a
     * trailing dot are left out, and letters compared in ASCII lower case. */
    public static function hostUnder(string $host, array $names): bool
    {
        if (!$names) {
            return false;
        }
        $name = self::asciiLower(rtrim(explode(':', trim($host, " \t"), 2)[0], '.'));
        foreach ($names as $n) {
            if ($name === $n || str_ends_with($name, ".$n")) {
                return true;
            }
        }
        return false;
    }

    /** Is this path segment a step up, as some server reads it? "..", and also
     * "..;param" (Tomcat, Jetty and Spring drop the parameter), ".." cut short
     * by a NUL, and dots and spaces after it, which some servers trim away. */
    public static function climbs(string $segment): bool
    {
        foreach ([';', "\0"] as $stop) {
            $cut = strpos($segment, $stop);
            if ($cut !== false) {
                $segment = substr($segment, 0, $cut);
            }
        }
        return str_starts_with($segment, '..') && trim($segment, '. ') === '';
    }

    /** $path is one of $list or below one, by whole segments, never when it climbs (see climbs). */
    public static function under(string $path, array $list): bool
    {
        if (!$list) {
            return false;
        }
        $p = (string) preg_replace('~/{2,}~', '/', $path === '' ? '/' : $path);
        foreach (explode('/', str_replace('\\', '/', self::decode($p))) as $segment) {
            if (self::climbs($segment)) {
                return false;
            }
        }
        foreach ($list as $prefix) {
            if ($p === $prefix || str_starts_with($p, $prefix . '/')) {
                return true;
            }
        }
        return false;
    }

    /** Lower-case extension of the last path segment, without the dot. */
    public static function extension(string $path): string
    {
        $slash = strrpos($path, '/');
        $name = $slash === false ? $path : substr($path, $slash + 1);
        $dot = strrpos($name, '.');
        return $dot === false ? '' : Py::lower(substr($name, $dot + 1));
    }

    /** Did a web page, not the person, make the browser send this request? $h: lower-case names. */
    public static function induced(array $h): bool
    {
        $site = Py::lower(Py::strip($h['sec-fetch-site'] ?? ''));
        if ($site === 'cross-site' || $site === 'same-site') {
            return true;
        }
        if ($site === 'same-origin') {
            return !in_array(Py::lower(Py::strip($h['sec-fetch-dest'] ?? '')), ['', 'document', 'empty', 'websocket'], true);
        }
        if ($site !== '') {
            return false;
        }
        $host = Py::lower(Py::strip($h['host'] ?? ''));
        if ($host === '') {
            return false;
        }
        // Browsers send Origin with a form a page posts, also over plain HTTP where there are no Sec-Fetch-*
        // headers and the page can withhold the Referer: "null" from an opaque origin, else the page's own.
        $sent = Py::lower(Py::strip($h['origin'] ?? ''));
        if ($sent === 'null') {
            return true;
        }
        foreach ([$sent, $h['referer'] ?? ''] as $header) {
            if ($header === '') {
                continue;
            }
            try {
                $origin = Py::netloc(Py::strip($header));
            } catch (\InvalidArgumentException $e) {
                return false;
            }
            $at = strrpos($origin, '@');
            $origin = Py::lower($at === false ? $origin : substr($origin, $at + 1));
            if ($origin !== '' && $origin !== $host) {
                return true;
            }
        }
        return false;
    }

    /**
     * Did a page of this site send it: a link followed, a form, the site's own
     * script? Sec-Fetch-Site: same-origin, or without it a Referer from the same host.
     */
    public static function ownPage(array $h): bool
    {
        $site = Py::lower(Py::strip($h['sec-fetch-site'] ?? ''));
        if ($site !== '') {
            return $site === 'same-origin';
        }
        $referer = $h['referer'] ?? '';
        $host = Py::lower(Py::strip($h['host'] ?? ''));
        if ($referer === '' || $host === '') {
            return false;
        }
        try {
            $origin = Py::netloc(Py::strip($referer));
        } catch (\InvalidArgumentException $e) {
            return false;
        }
        $at = strrpos($origin, '@');
        return Py::lower($at === false ? $origin : substr($origin, $at + 1)) === $host;
    }

    /** The distinct query parameter names, decoded as the payload scan decodes them, in the order they came: at
     * most 64. */
    public static function paramNames(string $query): array
    {
        $names = [];
        foreach (explode('&', $query) as $pair) {
            if ($pair === '') {
                continue;
            }
            $name = self::decode(explode('=', $pair, 2)[0]);
            if ($name !== '' && !isset($names[$name])) {
                $names[$name] = true;
                if (count($names) === 64) {
                    break;
                }
            }
        }
        return array_map('strval', array_keys($names));
    }

    /** UNION/**\/SELECT with comments turned into spaces; MySQL's /*!50000 ... *\/ keeps
     * its contents. Null when there is nothing to strip. */
    public static function stripSqlComments(string $text): ?string
    {
        if (strpos($text, '/*') === false) {
            return null;
        }
        $out = '';
        $i = 0;
        while (true) {
            $a = strpos($text, '/*', $i);
            if ($a === false) {
                $out .= substr($text, $i);
                break;
            }
            $out .= substr($text, $i, $a - $i) . ' ';
            $b = strpos($text, '*/', $a + 2);
            if ($b === false) {
                break;
            }
            if (substr($text, $a + 2, 1) === '!') {
                $out .= ltrim(substr($text, $a + 3, $b - $a - 3), '0123456789') . ' ';
            }
            $i = $b + 2;
        }
        return $out;
    }

    /** $text with fullwidth characters as the ASCII ones they stand for, as an app reads them that brings text to one
     * form; but a run of nothing but the marks Chinese and Japanese prose is typed with, space ! ( ) , : ; ? ~, stays.
     * In bytes: U+3000 is E3 80 80, and U+FF01 to U+FF5E are EF BC 81 to EF BD 9E. */
    public static function halfwidth(string $text): string
    {
        static $plain = null, $prose = null;
        if (strpos($text, "\xEF") === false && strpos($text, "\xE3") === false) {
            return $text;
        }
        if ($plain === null) {
            $plain = ["\u{3000}" => ' '];
            for ($code = 0x21; $code < 0x7F; $code++) {
                $plain[$code < 0x60 ? "\xEF\xBC" . chr($code + 0x60) : "\xEF\xBD" . chr($code + 0x20)] = chr($code);
            }
            $prose = array_fill_keys(array_keys(array_intersect($plain, str_split(' !(),:;?~'))), '');
        }
        return (string) preg_replace_callback(
            '/(?:\xE3\x80\x80|\xEF(?:\xBC[\x81-\xBF]|\xBD[\x80-\x9E]))++/',
            static fn (array $m): string => strtr($m[0], $prose) === '' ? $m[0] : strtr($m[0], $plain),
            $text
        );
    }

    /** The decoded path, then each decoded query name and value, joined by NUL. With SQL comments in it, the same
     * twice more, the comments as spaces: taken over the whole (a comment can run from one value into the next), and
     * in each part alone (a slash-star in one value hides nothing of the next). With fullwidth characters in it, all
     * of these again with the ASCII they stand for. */
    public static function urlTexts(string $path, string $query): array
    {
        $parts = [self::decode($path)];
        foreach (explode('&', $query) as $pair) {
            if ($pair === '') {
                continue;
            }
            $eq = strpos($pair, '=');
            $parts[] = self::decode($eq === false ? $pair : substr($pair, 0, $eq));
            $parts[] = self::decode($eq === false ? '' : substr($pair, $eq + 1));
        }
        $texts = [];
        foreach ([$parts, array_map([self::class, 'halfwidth'], $parts)] as $some) {
            $text = implode("\0", $some);
            if (in_array($text, $texts, true)) {
                break;                              // nothing fullwidth in it
            }
            $texts[] = $text;
            $whole = self::stripSqlComments($text);
            if ($whole !== null) {
                $each = implode("\0", array_map(static fn (string $part): string => self::stripSqlComments($part) ?? $part, $some));
                array_push($texts, ...($whole === $each ? [$whole] : [$whole, $each]));
            }
        }
        return $texts;
    }
}
