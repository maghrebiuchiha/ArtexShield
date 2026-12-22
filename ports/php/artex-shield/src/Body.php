<?php
/**
 * What a request body says, as the app behind the shield would read it, for
 * payload matching (inspect_body), and in which encoding it says it
 * (encoding_probes): the port of the Python reference's body.py.
 * The charset is undone, then the escapes, then each field is read on its own
 * and repeated ones joined as well. Nothing here fails on a broken or cut-off
 * body: it reads what is there. Texts are UTF-8.
 */
declare(strict_types=1);

namespace ArtexShield;

final class Body
{
    public const FORM = 'application/x-www-form-urlencoded';
    public const MULTIPART = 'multipart/form-data';
    // How a body is written, for spelling(): one of these charsets, or 0, plus a bit for each thing that is unusual.
    private const CHARSET_CODES = ['ibm037' => 1, 'ibm500' => 2, 'utf-16be' => 3, 'utf-16le' => 4];
    private const QUOTED = 8;
    private const EXTRA = 16;
    private const ESCAPED = 32;
    private const ODD_CASE = 64;
    private const BLANKS = 128;
    private const BLANK = " \t\r\n";
    private const ESCAPES = ['b' => "\x08", 'f' => "\f", 'n' => "\n", 'r' => "\r", 't' => "\t"];

    /**
     * `form-data; name="a"` as ['form-data', ['name' => 'a']]: names in lower case, the first of a repeated one
     * kept, a ";" inside quotes part of the value.
     */
    public static function headerParams(string $value): array
    {
        $cut = strpos($value, ';');
        $base = $cut === false ? $value : substr($value, 0, $cut);
        $rest = $cut === false ? '' : substr($value, $cut + 1);
        $n = strlen($rest);
        $params = [];
        $i = 0;
        while ($i < $n) {
            $eq = strpos($rest, '=', $i);
            if ($eq === false) {
                break;
            }
            $semi = strrpos(substr($rest, $i, $eq - $i), ';');        // words with no value come before it
            if ($semi !== false) {
                $i += $semi + 1;
            }
            $name = Py::lower(trim(substr($rest, $i, $eq - $i), self::BLANK));
            $i = $eq + 1;
            $i += strspn($rest, self::BLANK, $i);
            $text = '';
            if ($i < $n && $rest[$i] === '"') {
                $i++;
                while ($i < $n && $rest[$i] !== '"') {
                    if ($rest[$i] === '\\' && $i + 1 < $n && ($rest[$i + 1] === '"' || $rest[$i + 1] === '\\')) {
                        $i++;
                    }
                    $text .= $rest[$i++];
                }
                $end = $i < $n ? strpos($rest, ';', $i) : false;
            } else {
                $end = $i < $n ? strpos($rest, ';', $i) : false;
                $text = trim(substr($rest, $i, ($end === false ? $n : $end) - $i), self::BLANK);
            }
            if ($name !== '' && !isset($params[$name])) {
                $params[$name] = $text;
            }
            if ($end === false) {
                break;
            }
            $i = $end + 1;
        }
        return [Py::lower(trim($base, self::BLANK)), $params];
    }

    /** A code point as UTF-8; a lone surrogate as U+FFFD. */
    private static function chr(int $cp): string
    {
        if ($cp < 0x80) {
            return \chr($cp);
        }
        if ($cp < 0x800) {
            return \chr(0xC0 | $cp >> 6) . \chr(0x80 | $cp & 0x3F);
        }
        if ($cp >= 0xD800 && $cp < 0xE000) {
            return "\u{FFFD}";
        }
        if ($cp < 0x10000) {
            return \chr(0xE0 | $cp >> 12) . \chr(0x80 | $cp >> 6 & 0x3F) . \chr(0x80 | $cp & 0x3F);
        }
        return \chr(0xF0 | $cp >> 18) . \chr(0x80 | $cp >> 12 & 0x3F) . \chr(0x80 | $cp >> 6 & 0x3F) . \chr(0x80 | $cp & 0x3F);
    }

    private static function utf16(string $data, string $order): string
    {
        $even = strlen($data) & ~1;
        $units = $even ? array_values(unpack(($order === 'be' ? 'n' : 'v') . '*', substr($data, 0, $even))) : [];
        $out = '';
        for ($i = 0, $n = count($units); $i < $n; $i++) {
            $u = $units[$i];
            $low = $units[$i + 1] ?? 0;
            if ($u >= 0xD800 && $u < 0xDC00 && $low >= 0xDC00 && $low < 0xE000) {
                $u = 0x10000 + (($u - 0xD800) << 10) + $low - 0xDC00;
                $i++;
            }
            $out .= self::chr($u);
        }
        return $out . (strlen($data) & 1 ? "\u{FFFD}" : '');
    }

    /** The charset a body can be disguised in that a client means by $charset, or '' for any other. */
    public static function charsetName(string $charset): string
    {
        return Signatures::get()['body_charsets'][(string) preg_replace('/[^a-z0-9]/', '', Py::lower($charset))] ?? '';
    }

    /** $data as text: as UTF-8 always, and as the charset named, or UTF-16 told by its byte order mark or a zero byte
     * in the first two. */
    public static function readings(string $data, string $charset): array
    {
        $out = [Py::utf8($data)];
        $sig = Signatures::get();
        $name = self::charsetName($charset);
        if (isset($sig['ebcdic'][$name])) {
            $out[] = strtr($data, $sig['ebcdic'][$name]);
            return $out;
        }
        $head = substr($data, 0, 2);
        if ($head === "\xff\xfe" || $head === "\xfe\xff") {
            $orders = [$head === "\xff\xfe" ? 'le' : 'be'];
            $data = substr($data, 2);
        } elseif ($name === 'utf-16') {
            $orders = ['be', 'le'];
        } elseif ($name !== '') {
            $orders = [substr($name, -2)];
        } elseif (strlen($head) === 2 && ($head[0] === "\0") !== ($head[1] === "\0")) {
            $orders = [$head[0] === "\0" ? 'be' : 'le'];
        } else {
            return $out;
        }
        foreach ($orders as $order) {
            $out[] = self::utf16($data, $order);
        }
        return $out;
    }

    /** The string whose opening quote is before $i, escapes undone, and where it ends. */
    private static function jsonString(string $text, int $i): array
    {
        $n = strlen($text);
        $out = '';
        while (true) {
            $run = strcspn($text, '"\\', $i);
            $out .= substr($text, $i, $run);
            $i += $run;
            if ($i >= $n) {
                return [$out, $n];
            }
            if ($text[$i] === '"') {
                return [$out, $i + 1];
            }
            $i++;
            if ($i >= $n) {
                return [$out, $n];
            }
            $c = $text[$i++];
            if ($c !== 'u') {
                $out .= self::ESCAPES[$c] ?? $c;
                continue;
            }
            if (strspn($text, '0123456789abcdefABCDEF', $i, 4) !== 4) {
                $out .= 'u';
                continue;
            }
            $code = (int) hexdec(substr($text, $i, 4));
            $i += 4;
            if ($code >= 0xD800 && $code < 0xDC00 && substr($text, $i, 2) === '\\u'
                && strspn($text, '0123456789abcdefABCDEF', $i + 2, 4) === 4) {
                $low = (int) hexdec(substr($text, $i + 2, 4));
                if ($low >= 0xDC00 && $low < 0xE000) {
                    $code = 0x10000 + (($code - 0xD800) << 10) + $low - 0xDC00;
                    $i += 6;
                }
            }
            $out .= self::chr($code);
        }
    }

    /**
     * [id, method] of a JSON-RPC request, for the decoy MCP server (Decoys::mcpReply); null for anything else. The id
     * is as it goes back in the answer: a whole number of up to 15 digits, or a string of up to 64 printable ASCII
     * characters without " and \, in its quotes; '' for one that is none of these, null when there is none (a
     * notification). Only the object's own members are read, the first of each name.
     */
    public static function rpcCall(string $data): ?array
    {
        $text = trim($data, self::BLANK);
        if (($text[0] ?? '') !== '{') {
            return null;
        }
        $id = null;
        $method = null;
        $n = strlen($text);
        for ($i = 1, $depth = 1; $depth;) {
            $i += strcspn($text, '"{}[],', $i);
            if ($i >= $n) {
                break;
            }
            $c = $text[$i++];
            if ($c !== '"') {
                $depth += ['{' => 1, '[' => 1, '}' => -1, ']' => -1, ',' => 0][$c];
                continue;
            }
            [$name, $i] = self::jsonString($text, $i);
            if ($depth !== 1) {
                continue;
            }
            $j = $i + strspn($text, self::BLANK, $i);
            if (($text[$j] ?? '') !== ':') {
                continue;                               // a value
            }
            $i = $j + 1 + strspn($text, self::BLANK, $j + 1);
            if ($name === 'method' && $method === null) {
                $method = '';
                if (($text[$i] ?? '') === '"') {
                    [$method, $i] = self::jsonString($text, $i + 1);
                }
            } elseif ($name === 'id' && $id === null) {
                $id = '';
                if (($text[$i] ?? '') === '"') {
                    [$value, $i] = self::jsonString($text, $i + 1);
                    if (preg_match('/^[ !#-\[\]-~]{1,64}$/D', $value)) {
                        $id = '"' . $value . '"';
                    }
                } elseif (preg_match('/\G-?(?:0|[1-9][0-9]{0,14})(?=[ \t\r\n,}])/', $text, $m, 0, $i)) {
                    $id = $m[0];
                }
            }
        }
        return $method === null || $method === '' ? null : [$id, $method];
    }

    /** Every key and string of a JSON text, each with the key it is under; what is under an exempt key left out. */
    private static function json(string $text, \Closure $exempt): array
    {
        $out = [];
        $stack = [];                         // [is an object, all in it exempt, the key being read, that key exempt]
        $n = strlen($text);
        $i = 0;
        while (true) {
            $i += strcspn($text, '"{}[],', $i);
            if ($i >= $n) {
                return $out;
            }
            $c = $text[$i++];
            $k = count($stack) - 1;
            if ($c === '"') {
                [$s, $i] = self::jsonString($text, $i);
                if ($k < 0) {
                    $out[] = ['', $s];
                    continue;
                }
                if ($stack[$k][0]) {
                    $j = $i + strspn($text, self::BLANK, $i);
                    if ($j < $n && $text[$j] === ':') {
                        $stack[$k][2] = $s;
                        $stack[$k][3] = $exempt($s);
                        $i = $j + 1;
                        if (!$stack[$k][1]) {
                            $out[] = [$s, $s];
                        }
                        continue;
                    }
                }
                if (!$stack[$k][1] && !$stack[$k][3]) {
                    $out[] = [$stack[$k][2], $s];
                }
            } elseif ($c === '{' || $c === '[') {
                $stack[] = [$c === '{', $k >= 0 && ($stack[$k][1] || $stack[$k][3]), $k >= 0 ? $stack[$k][2] : '', false];
            } elseif ($c === ',') {
                if ($k >= 0 && $stack[$k][0]) {
                    $stack[$k][2] = '';
                    $stack[$k][3] = false;
                }
            } else {
                array_pop($stack);
            }
        }
    }

    /** Each field sent more than once, its values joined with commas, as ASP.NET hands them to the app. */
    private static function joined(array $values): array
    {
        $out = [];
        foreach ($values as $name => $sent) {
            if (count($sent) > 1) {
                $out[] = [(string) $name, implode(',', $sent)];
            }
        }
        return $out;
    }

    private static function form(string $text, \Closure $exempt): array
    {
        $out = $values = [];
        foreach (explode('&', $text) as $pair) {
            if ($pair === '') {
                continue;
            }
            [$name, $value] = explode('=', $pair, 2) + [1 => ''];
            $name = Util::decode($name);
            $out[] = [$name, $name];
            if (!$exempt($name)) {
                $value = Util::decode($value);
                $out[] = [$name, $value];
                $values[$name][] = $value;
            }
        }
        return array_merge($out, self::joined($values));
    }

    /** The fields of a multipart form. Of an upload, its name alone. */
    private static function multipart(string $data, string $boundary, \Closure $exempt): array
    {
        $out = $values = [];
        // Header text is Latin-1 read as UTF-8 (Py::latin1): back to the bytes sent.
        $delim = '--' . preg_replace_callback('/([\xc2\xc3])([\x80-\xbf])/',
            static fn (array $m): string => \chr((\ord($m[1]) & 3) << 6 | \ord($m[2]) & 0x3F), $boundary);
        $at = 0;
        if (!str_starts_with($data, $delim)) {
            $at = strpos($data, "\n$delim");
            if ($at === false) {
                return $out;
            }
            $at++;
        }
        while (true) {
            $start = $at + strlen($delim);
            if (substr($data, $start, 2) === '--') {
                break;
            }
            $after = $start < strlen($data) ? strpos($data, "\n$delim", $start) : false;
            $part = $after === false ? substr($data, $start) : substr($data, $start, $after - $start);
            $lines = [];
            $value = null;
            $i = strpos($part, "\n");
            $i = $i === false ? 0 : $i + 1;
            while ($i > 0) {
                $end = $i < strlen($part) ? strpos($part, "\n", $i) : false;
                if ($end === false) {                       // the headers never end: cut off
                    break;
                }
                $line = Py::utf8(rtrim(substr($part, $i, $end - $i), "\r"));
                $i = $end + 1;
                if ($line === '') {
                    $value = substr($part, $i);
                    break;
                }
                if (($line[0] === ' ' || $line[0] === "\t") && $lines) {
                    $lines[count($lines) - 1] .= $line;
                } else {
                    $lines[] = $line;
                }
            }
            if ($value !== null) {
                if ($after !== false && str_ends_with($value, "\r")) {
                    $value = substr($value, 0, -1);
                }
                $head = [];
                foreach ($lines as $line) {
                    [$key, $text] = explode(':', $line, 2) + [1 => ''];
                    $head += [Py::lower(trim($key, self::BLANK)) => $text];
                }
                $params = self::headerParams($head['content-disposition'] ?? '')[1];
                $name = $params['name'] ?? '';
                $out[] = [$name, $name];
                if (isset($params['filename'])) {
                    $out[] = [$name, $params['filename']];
                } elseif (!$exempt($name)) {
                    $texts = self::readings($value, self::headerParams($head['content-type'] ?? '')[1]['charset'] ?? '');
                    foreach ($texts as $text) {
                        $out[] = [$name, $text];
                    }
                    $values[$name][] = end($texts);
                }
            }
            if ($after === false) {
                break;
            }
            $at = $after + 1;
        }
        return array_merge($out, self::joined($values));
    }

    /**
     * $text with its line breaks as spaces, but for the first when what comes before it can be one value: `127.0.0.1`
     * then a line `id -a` is an injection, a message with a line `curl https://...` says what someone ran. A value is
     * ASCII (fullwidth characters as what they stand for) with no space or tab in it, and does not end like a
     * sentence or a greeting.
     */
    public static function flat(string $text): string
    {
        $at = strcspn($text, "\r\n");
        if ($at === strlen($text)) {
            return $text;
        }
        $prose = preg_match('/[ \t\x80-\xff]|[,.:;!?]\z/', Util::halfwidth(substr($text, 0, $at)));
        $at = $prose ? 0 : $at + strspn($text, "\r\n", $at);
        return substr($text, 0, $at) . strtr(substr($text, $at), "\r\n", '  ');
    }

    /** The field's name for an event: 64 characters, printable ASCII. */
    public static function fieldLabel(string $name): string
    {
        return substr((string) preg_replace('/[^\x21-\x7e]/u', '.', $name), 0, 64);
    }

    /** Whether a field name is exempt: the whole of it, or any part between dots and brackets, whatever its case. */
    public static function exempts(array $fields): \Closure
    {
        $names = [];
        foreach ($fields as $f) {
            $names[Py::lower($f)] = true;
        }
        if (!$names) {
            return static fn (string $name): bool => false;
        }
        return static function (string $name) use ($names): bool {
            $low = Py::lower($name);
            if (isset($names[$low])) {
                return true;
            }
            foreach (preg_split('/[\[\].]/', $low) as $part) {
                if ($part !== '' && isset($names[$part])) {
                    return true;
                }
            }
            return false;
        };
    }

    /** What a body of this type holds: 'json', 'form', '' when it has to be looked at, or null for nothing that is read. */
    private static function known(string $base): ?string
    {
        if (str_contains($base, 'json')) {
            return 'json';
        }
        return $base === self::FORM ? 'form' : ($base === '' || $base === 'text/plain' ? '' : null);
    }

    private static function looks(string $text): string
    {
        $bare = (string) preg_replace('/\A(?:[ \t\r\n]|\xef\xbb\xbf)+/', '', $text);
        $bare = rtrim($bare, self::BLANK);
        $first = $bare[0] ?? '';
        return $first === '{' || $first === '[' ? 'json'
            : (str_contains($bare, '=') && strpbrk($bare, self::BLANK) === false ? 'form' : '');
    }

    /** The texts in a form, multipart or JSON body, each as [field, text], in order. */
    public static function entries(string $contentType, string $data, \Closure $exempt): array
    {
        [$base, $params] = self::headerParams($contentType);
        $found = [];
        if ($base === self::MULTIPART) {
            $boundary = $params['boundary'] ?? '';
            $found = $boundary === '' ? [] : self::multipart($data, $boundary, $exempt);
        } else {
            $known = self::known($base);
            if ($known === null) {
                return [];
            }
            foreach (self::readings($data, $params['charset'] ?? '') as $text) {
                $kind = $known === '' ? self::looks($text) : $known;
                if ($kind !== '') {
                    array_push($found, ...($kind === 'json' ? self::json($text, $exempt) : self::form($text, $exempt)));
                }
            }
        }
        $out = [];
        foreach ($found as [$name, $text]) {
            if ($text !== '') {
                $out[] = [$name, self::flat($text)];
            }
        }
        return $out;
    }

    /** Whether a JSON text writes an ASCII letter or digit as an escape: no library does. */
    private static function needlessEscape(string $text): bool
    {
        for ($i = 0; ($i = strpos($text, '\\', $i)) !== false && $i + 1 < strlen($text); $i += 2) {
            if (substr($text, $i + 1, 3) === 'u00' && strspn($text, '0123456789abcdefABCDEF', $i + 4, 2) === 2
                && ctype_alnum(\chr((int) hexdec(substr($text, $i + 4, 2))))) {
                return true;
            }
        }
        return false;
    }

    /**
     * How a form, multipart or JSON body is written, and what it says, as [how, what]: two bodies that say the same
     * in two encodings differ in the first alone. Null when it is neither, or says nothing. What ordinary clients
     * differ in is left out.
     */
    public static function spelling(string $contentType, string $data): ?array
    {
        [$base, $params] = self::headerParams($contentType);
        $none = static fn (string $name): bool => false;
        $how = preg_match('/;[ \t]*(?:charset|boundary)[ \t]*=[ \t]*"/i', $contentType) ? self::QUOTED : 0;
        if (array_diff(array_map('strval', array_keys($params)), ['charset', 'boundary'])) {
            $how |= self::EXTRA;
        }
        if ($base === self::MULTIPART) {
            $kind = 'multipart';
            $boundary = $params['boundary'] ?? '';
            $found = $boundary === '' ? [] : self::multipart($data, $boundary, $none);
            preg_match_all('/(?:^|\n)(content-disposition)([ \t]*):([ \t]*)/i', $data, $all, PREG_SET_ORDER);
            foreach ($all as [, $name, $before, $after]) {
                $how |= (preg_match('/[a-z][A-Z]/', $name) ? self::ODD_CASE : 0)
                    | ($before !== '' || ($after !== '' && $after !== ' ') ? self::BLANKS : 0);
            }
        } else {
            $known = self::known($base);
            if ($known === null) {
                return null;
            }
            $charset = $params['charset'] ?? '';
            $name = self::charsetName($charset);
            $texts = self::readings($data, $charset);
            $text = end($texts);
            if (isset(Signatures::get()['ebcdic'][$name])) {
                $how |= self::CHARSET_CODES[$name];
            } elseif (count($texts) > 1) {               // UTF-16: which bytes come first, the body says best
                $mark = substr($data, 0, 2);
                $big = $mark === "\xfe\xff" || ($mark !== "\xff\xfe"
                    && ($name === 'utf-16be' || ($name !== 'utf-16le' && $data[0] === "\0")));
                $text = $big ? $texts[1] : $text;
                $how |= self::CHARSET_CODES[$big ? 'utf-16be' : 'utf-16le'];
            }
            $kind = $known === '' ? self::looks($text) : $known;
            if ($kind === '') {
                return null;
            }
            $found = $kind === 'json' ? self::json($text, $none) : self::form($text, $none);
            if ($kind === 'json' && self::needlessEscape($text)) {
                $how |= self::ESCAPED;
            }
        }
        $said = [];
        foreach ($found as [$name, $text]) {
            if ($text !== '') {
                $said[] = "$name\0$text";
            }
        }
        sort($said, SORT_STRING);
        return $said ? [$how, $kind . "\1" . implode("\1", $said)] : null;
    }
}
