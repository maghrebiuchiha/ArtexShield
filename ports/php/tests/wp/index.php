<?php
/**
 * The front controller for `php -S 127.0.0.1:PORT tests/wp/index.php`: loads
 * the plugin as WordPress would (which decides on the request at once), then
 * answers like a small site, calling the hooks WordPress calls.
 */
declare(strict_types=1);

require __DIR__ . '/stubs.php';
require dirname(__DIR__, 2) . '/artex-shield/artex-shield.php';
wp_magic_quotes();

$path = (string) parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
$input = (string) file_get_contents('php://input');

switch ($path) {
    case '/':
        header('Content-Type: text/html; charset=UTF-8');
        echo "<!doctype html><html><head><title>Shielded</title>\n";
        do_action('wp_head');
        echo "</head><body><h1>Shielded</h1>\n";
        do_action('wp_footer');
        echo "</body></html>\n";
        break;
    case '/my-account':
        // A theme's own login form, printing the field through the plugin's action.
        header('Content-Type: text/html; charset=UTF-8');
        echo '<!doctype html><html><body><form id="account">';
        do_action('artex_shield_tripwire_field');
        echo '<input name="username"></form></body></html>', "\n";
        break;
    case '/shop':
        // What a shop plugin and a security plugin add to its pages.
        header('Content-Type: text/html; charset=UTF-8');
        header('X-Request-Id: ' . bin2hex(random_bytes(8)));
        header("Content-Security-Policy: default-src 'self'");
        header('Set-Cookie: shop_session=' . bin2hex(random_bytes(8)) . 'xyz; path=/; HttpOnly');
        header('Set-Cookie: theme=dark; path=/', false);
        echo '<!doctype html><html><body>shop</body></html>', "\n";
        break;
    case '/robots.txt':
        header('Content-Type: text/plain; charset=utf-8');
        echo apply_filters('robots_txt', "User-agent: *\nDisallow: /wp-admin/\n", true);
        break;
    case '/wp-login.php':
        if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET') {
            // The form, with the hook WordPress fires inside it for the action asked for.
            $hook = ['register' => 'register_form', 'lostpassword' => 'lostpassword_form'][$_GET['action'] ?? ''] ?? 'login_form';
            header('Content-Type: text/html; charset=UTF-8');
            echo '<!doctype html><html><body><form name="loginform" id="loginform" method="post" action="/wp-login.php">',
                '<input type="text" name="log"><input type="password" name="pwd">', "\n";
            do_action($hook);
            echo '<input type="submit" name="wp-submit" value="Log In"></form></body></html>', "\n";
            break;
        }
        // A form posted: answered as /echo answers.
    case '/echo':
        header('Content-Type: application/json');
        echo json_encode(['input' => strlen($input), 'sha' => hash('sha256', $input), 'post' => count($_POST)]);
        break;
    default:
        http_response_code(404);
        header('Content-Type: text/html; charset=UTF-8');
        echo '<p>Not found</p>';
}
