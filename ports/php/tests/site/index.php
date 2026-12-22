<?php
/**
 * A stand-in site for tests/prepend.php: one front controller, as most PHP
 * frameworks have, run by PHP's built-in server with examples/prepend.php
 * prepended. Pages under /missing are 404s; /api/... answers JSON; /readonly/...
 * answers JSON to GET and 405 to any other method; /login is a login form with
 * the tripwire's hidden field in it, when there is one; /shop sends a session, a request id and a content policy;
 * anything else is an HTML page. Each request it serves is counted, so the test can tell what reached the
 * site.
 */
declare(strict_types=1);

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$log = getenv('SITE_LOG');
if ($log) {
    file_put_contents($log, ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR']) . ' ' . $path . "\n", FILE_APPEND | LOCK_EX);
}
if (str_starts_with($path, '/missing')) {
    http_response_code(404);
    header('Content-Type: text/html; charset=utf-8');
    echo '<h1>Not found</h1>';
    return;
}
if (str_starts_with($path, '/readonly/')) {
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
        http_response_code(405);
        header('Allow: GET');
        return;
    }
    header('Content-Type: application/json');
    echo '{"ok":true}';
    return;
}
if (str_starts_with($path, '/api/')) {
    header('Content-Type: application/json');
    echo '{"ok":true}';
    return;
}
if ($path === '/shop') {
    header('Content-Type: text/html; charset=UTF-8');
    header('X-Request-Id: ' . bin2hex(random_bytes(8)));
    header("Content-Security-Policy: default-src 'self'");
    header('Set-Cookie: shop_session=' . bin2hex(random_bytes(8)) . 'xyz; path=/; HttpOnly');
    header('Set-Cookie: theme=dark; path=/', false);
    echo '<!doctype html><html><body>shop</body></html>', "\n";
    return;
}
if ($path === '/login') {
    header('Content-Type: text/html; charset=utf-8');
    echo '<html><body><form method="post" action="/login"><input name="user"><input type="password" name="password">',
        $_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD'] ?? '', '<button>Sign in</button></form></body></html>';
    return;
}
header('Content-Type: text/html; charset=utf-8');
echo '<html><body>page</body></html>';
