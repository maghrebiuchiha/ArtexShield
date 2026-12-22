<?php
/** Settings → ARTEX Shield: mode, secret, decoys, allowlists, and what the shield has done. */
declare(strict_types=1);

namespace ArtexShield\WordPress;

use ArtexShield\Decoys;
use ArtexShield\Ip;
use ArtexShield\Util;

final class Admin
{
    private const PAGE = 'artex-shield';

    public static function register(string $file): void
    {
        add_action('admin_menu', static function (): void {
            add_options_page('ARTEX Shield', 'ARTEX Shield', 'manage_options', self::PAGE, [self::class, 'render']);
        });
        add_action('admin_init', static function (): void {
            register_setting(self::PAGE, Plugin::OPTION, ['type' => 'array', 'sanitize_callback' => [self::class, 'sanitize'],
                'default' => Plugin::DEFAULTS]);
        });
        add_action('admin_post_artex_shield_unblock', [self::class, 'unblock']);
        add_filter('plugin_action_links_' . plugin_basename($file), static function (array $links): array {
            array_unshift($links, '<a href="' . esc_url(admin_url('options-general.php?page=' . self::PAGE)) . '">'
                . esc_html__('Settings', 'artex-shield') . '</a>');
            return $links;
        });
        add_action('admin_notices', static function (): void {
            $problem = Plugin::problem();
            if ($problem !== null && current_user_can('manage_options')) {
                echo '<div class="notice notice-error"><p><strong>ARTEX Shield:</strong> ' . esc_html($problem) . '</p></div>';
            }
        });
    }

    /** One entry per line; blank lines and #comments ignored. An array (already
     * sanitized once, as WordPress sometimes does) is taken as it is. */
    private static function lines(mixed $text): array
    {
        $out = [];
        foreach (is_array($text) ? $text : (preg_split('/\R/', (string) $text) ?: []) as $line) {
            $line = (string) $line;
            $line = trim(explode('#', $line, 2)[0]);
            if ($line !== '') {
                $out[] = $line;
            }
        }
        return $out;
    }

    /** Check what was submitted; anything invalid keeps its old value and says why. WordPress
     * prints these messages as HTML, and they quote what was typed: escape them. */
    public static function sanitize(mixed $input): array
    {
        $old = Plugin::settings();
        $in = is_array($input) ? $input : [];
        $out = $old;
        $out['mode'] = in_array($in['mode'] ?? '', ['monitor', 'enforce'], true) ? $in['mode'] : $old['mode'];
        $secret = trim((string) ($in['secret'] ?? $old['secret']));
        if (strlen($secret) >= 16) {
            $out['secret'] = $secret;
        } else {
            add_settings_error(Plugin::OPTION, 'secret', esc_html__('The secret must be at least 16 characters; it was not changed.', 'artex-shield'));
        }
        $out['body_exempt_fields'] = self::lines($in['body_exempt_fields'] ?? '');
        foreach (['decoys', 'honeytokens', 'lures', 'git_dumper', 'git_decoy', 'artifacts', 'inspect_body', 'encodings', 'races',
                     'ai_recon', 'cloud', 'tripwire', 'decoy_surfaces', 'decoy_headers', 'campaigns', 'sequences', 'event_chain', 'client_check'] as $flag) {
            $out[$flag] = !empty($in[$flag]);
        }
        foreach (['trusted_proxies' => 'Trusted proxies', 'allow_cidrs' => 'Allowlist'] as $name => $label) {
            $nets = self::lines($in[$name] ?? '');
            try {
                array_map([Ip::class, 'network'], $nets);
                $out[$name] = $nets;
            } catch (\InvalidArgumentException $e) {
                add_settings_error(Plugin::OPTION, $name, esc_html(sprintf('%s: %s. %s', $label, $e->getMessage(), __('Not changed.', 'artex-shield'))));
            }
        }
        foreach (['exempt_paths' => 'Exempt paths', 'artifact_ignore_prefixes' => 'Paths that serve such files',
                     'body_exempt_paths' => 'Paths whose bodies are not inspected',
                     'encoding_ignore_prefixes' => 'Paths that take forms in other charsets',
                     'race_ignore_prefixes' => 'Paths where many identical requests are normal',
                     'cloud_ignore_prefixes' => 'Paths that take AWS requests',
                     'tripwire_openapi_paths' => 'Fake openapi.json',
                     'tripwire_mcp_paths' => 'Fake MCP server'] as $field => $label) {
            try {
                $out[$field] = Util::prefixes(self::lines($in[$field] ?? ''), $label);
            } catch (\InvalidArgumentException $e) {
                add_settings_error(Plugin::OPTION, $field, esc_html($e->getMessage() . '. ' . __('Not changed.', 'artex-shield')));
            }
        }
        try {                                       // checked as paths, kept as given: they are matched exactly
            $lines = self::lines($in['archive_paths'] ?? '');
            Util::prefixes($lines, 'Archive paths');
            $out['archive_paths'] = $lines;
        } catch (\InvalidArgumentException $e) {
            add_settings_error(Plugin::OPTION, 'archive_paths', esc_html($e->getMessage() . '. ' . __('Not changed.', 'artex-shield')));
        }
        try {
            $out['cloud_ignore_hosts'] = Util::hosts(self::lines($in['cloud_ignore_hosts'] ?? ''), 'Host names that take AWS requests');
        } catch (\InvalidArgumentException $e) {
            add_settings_error(Plugin::OPTION, 'cloud_ignore_hosts', esc_html($e->getMessage() . '. ' . __('Not changed.', 'artex-shield')));
        }
        try {
            $out['callback_domain'] = Decoys::callbackDomain(trim((string) ($in['callback_domain'] ?? '')));
        } catch (\InvalidArgumentException $e) {
            add_settings_error(Plugin::OPTION, 'callback_domain', esc_html($e->getMessage() . '. ' . __('Not changed.', 'artex-shield')));
        }
        $out['store'] = in_array($in['store'] ?? '', ['auto', 'files', 'cache'], true) ? $in['store'] : $old['store'];
        if ($out['mode'] === 'enforce') {
            self::spareSelf();
        }
        return $out;
    }

    /** Blocks recorded in monitor mode take effect in enforce mode, and an
     * admin who tried a scanner on their own site, or was misjudged, would be
     * shut out of it by the save that switches. So the address saving the
     * settings is unblocked, and told so. */
    private static function spareSelf(): void
    {
        $me = Plugin::visitor();
        if ($me !== null && Plugin::shield()->unblock($me)) {
            add_settings_error(Plugin::OPTION, 'unblocked', esc_html(sprintf(
                __('Your own address, %s, was on the block list. It has been unblocked, so that enforce mode does not shut you out.', 'artex-shield'),
                $me)), 'info');
        }
    }

    public static function unblock(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('Not allowed.', 'artex-shield'), 403);
        }
        check_admin_referer('artex_shield_unblock');
        $network = sanitize_text_field(wp_unslash($_POST['network'] ?? ''));
        $address = explode('/', $network)[0];
        $done = $address !== '' && Plugin::shield()->unblock($address);
        wp_safe_redirect(add_query_arg(['page' => self::PAGE, 'unblocked' => $done ? '1' : '0'], admin_url('options-general.php')));
        exit;
    }

    public static function render(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $s = Plugin::settings();
        $name = Plugin::OPTION;
        $checked = static fn (bool $on): string => $on ? ' checked' : '';
        echo '<div class="wrap"><h1>ARTEX Shield</h1>';
        if (isset($_GET['unblocked'])) {
            echo $_GET['unblocked'] === '1'
                ? '<div class="notice notice-success"><p>' . esc_html__('Unblocked.', 'artex-shield') . '</p></div>'
                : '<div class="notice notice-warning"><p>' . esc_html__('That network was not blocked.', 'artex-shield') . '</p></div>';
        }
        // No settings_errors() here: on a page under Settings, WordPress's options-head.php shows them already.
        echo '<p>' . esc_html__('Detects and blocks ARTEX-style automated penetration testing before WordPress handles the request.', 'artex-shield') . '</p>';
        echo '<form method="post" action="options.php">';
        settings_fields(self::PAGE);
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th scope="row">' . esc_html__('Mode', 'artex-shield') . '</th><td>';
        foreach (['monitor' => __('Monitor: log what would be stopped, stop nothing', 'artex-shield'),
                     'enforce' => __('Enforce: throttle and block', 'artex-shield')] as $value => $label) {
            echo '<label><input type="radio" name="' . esc_attr($name) . '[mode]" value="' . esc_attr($value) . '"'
                . $checked($s['mode'] === $value) . '> ' . esc_html($label) . '</label><br>';
        }
        echo '<p class="description">' . esc_html__('Start in monitor mode. Switch to enforce when a week of events below shows no visitor you would have stopped.', 'artex-shield') . '</p></td></tr>';
        echo '<tr><th scope="row"><label for="artex-secret">' . esc_html__('Secret', 'artex-shield') . '</label></th><td>'
            . '<input type="text" class="regular-text code" id="artex-secret" name="' . esc_attr($name) . '[secret]" value="' . esc_attr($s['secret']) . '" autocomplete="off">'
            . '<p class="description">' . esc_html__('Decides the canary paths, the fake credentials and the client check\'s key. Changing it changes all of them.', 'artex-shield') . '</p></td></tr>';
        echo '<tr><th scope="row">' . esc_html__('Decoys', 'artex-shield') . '</th><td>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[decoys]" value="1"' . $checked((bool) $s['decoys']) . '> '
            . esc_html__('Plant canary paths in robots.txt, a hidden link and a script on every page', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[honeytokens]" value="1"' . $checked((bool) $s['honeytokens']) . '> '
            . esc_html__('Credential honeytokens: plant fake keys and passwords, and block whoever presents one', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[lures]" value="1"' . $checked((bool) $s['lures']) . '> '
            . esc_html__('Lure credentials: different fake logins in a page comment, a script, robots.txt and a fake config/production.yml, so the log says where one presented was found', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[git_dumper]" value="1"' . $checked((bool) $s['git_dumper']) . '> '
            . esc_html__('Repository dumpers: block a client that fetches two of /.git/, /.git/HEAD, /.git/config, /.git/index and /.git/objects/... within an hour', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[git_decoy]" value="1"' . $checked((bool) $s['git_decoy']) . '> '
            . esc_html__('Decoy .git/: answer /.git/ with a fake repository of plain text files holding lure credentials (git-config, git-repo, git-history), even to a blocked client. Your web server must pass /.git/ to WordPress', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[artifacts]" value="1"' . $checked((bool) $s['artifacts']) . '> '
            . esc_html__('Serialized and bytecode artifacts: a "not found" for a pickle, a joblib bundle or a compiled Python module (*.pkl, *.pickle, *.joblib, __pycache__/*.pyc), or for a listing of /backup/, /debug/ or /static/models/, is a hard signal', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[inspect_body]" value="1"' . $checked((bool) $s['inspect_body']) . '> '
            . esc_html__('Request bodies: an attack payload in a form or JSON field is a hard signal, also in another charset, as JSON escapes or in a repeated field. The contents of uploads are not read. The log names the field (body:field=<name>): if it is one where people write HTML or code, add it to the exempt fields below', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[encodings]" value="1"' . $checked((bool) $s['encodings']) . '> '
            . esc_html__('Encoding disguises: a form declared as IBM037, IBM500 or UTF-16, which no browser sends, or the same request from one address in three different encodings within ten minutes, is a hard signal', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[races]" value="1"' . $checked((bool) $s['races']) . '> '
            . esc_html__('Race bursts: one and the same POST, PUT, PATCH or DELETE from one address ten times within a fifth of a second is a hard signal, or a soft one when a page of your site sent it. One burst stops no one by itself. This sees a race, it does not prevent one: the plugin that handles the coupon, stock or balance has to', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[ai_recon]" value="1"' . $checked((bool) $s['ai_recon']) . '> '
            . esc_html__('AI endpoints: five different chat, RAG and MCP paths your site does not have, of two kinds or more, asked for by one address within ten minutes are a hard signal: an agent looking for AI features to attack', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[cloud]" value="1"' . $checked((bool) $s['cloud']) . '> '
            . esc_html__('Cloud credentials: a request signed for AWS (Authorization: AWS4-HMAC-SHA256), carrying an X-Amz-* header, or addressed to an S3 endpoint (Host s3.<domain> or <bucket>.s3.<domain>) is a hard signal. The headers CloudFront, SNS and Firehose send never count, nor does your site\'s own address. Leave it off if AWS signs requests to your site', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[tripwire]" value="1"' . $checked((bool) $s['tripwire']) . '> '
            . esc_html__('Hidden-field tripwire: put a hidden field of each visitor\'s own in the login, registration and lost-password forms. Browsers never send it; whoever sends it back is blocked', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[decoy_surfaces]" value="1"' . $checked((bool) $s['decoy_surfaces']) . '> '
            . esc_html__('Decoy surfaces: in enforce mode, a client the shield is stopping that asks for /admin, /api/internal or /backup gets a fake staff console, internal API or backup listing instead of the 403: plain pages and data, seeded with fake credentials of its own. Using one blocks whoever does, and what it does in the fake console is logged. Visitors who are not stopped always get your site', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[decoy_headers]" value="1"' . $checked((bool) $s['decoy_headers']) . '> '
            . esc_html__('Decoys that look like your site: the fake files, API and server above are sent with the same headers as your own pages, so they do not stand out. Request ids, nonces and cookies in them are made up, never a visitor\'s, and the cookies stay on the decoy\'s own address', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[campaigns]" value="1"' . $checked((bool) $s['campaigns']) . '> '
            . esc_html__('Campaigns: with the tripwire or the decoy surfaces on, a token given to one address and sent back from another within a day links the two, and every address linked is blocked, as long as the one that sent it. The log names the campaign (campaign:c-<address>); artex-shield timeline shows each address\'s history', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[sequences]" value="1"' . $checked((bool) $s['sequences']) . '> '
            . esc_html__('Sequences: an address told six missing paths in a row, in the same order as one blocked within the hour asked for them, is carrying on its run from a new address (an agent moved to another proxy). It is blocked, and the two are linked in one campaign (sequence:continues=<address>). Pages your site serves never count, so visitors browsing the same pages are never linked', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[event_chain]" value="1"' . $checked((bool) $s['event_chain']) . '> '
            . esc_html__('Tamper-evident log: each event line in the PHP error log carries the hash of the one before it, so a line changed, added or taken out shows. artex-shield verify-log checks the log; artex-shield evidence and report make an evidence bundle and draft abuse reports from it, sending nothing', 'artex-shield') . '</label><br>'
            . '<label><input type="checkbox" name="' . esc_attr($name) . '[client_check]" value="1"' . $checked((bool) $s['client_check']) . '> '
            . esc_html__('Client check: a small script reports browser automation (soft evidence only; visitors without JavaScript are never affected)', 'artex-shield') . '</label></td></tr>';
        $area = static function (string $field, string $label, string $help) use ($s, $name): void {
            echo '<tr><th scope="row"><label for="artex-' . esc_attr($field) . '">' . esc_html($label) . '</label></th><td>'
                . '<textarea class="large-text code" rows="3" id="artex-' . esc_attr($field) . '" name="' . esc_attr($name) . '[' . esc_attr($field) . ']">'
                . esc_textarea(implode("\n", (array) $s[$field])) . '</textarea><p class="description">' . esc_html($help) . '</p></td></tr>';
        };
        $area('trusted_proxies', __('Trusted proxies', 'artex-shield'), __('Your own proxies, load balancer or CDN, one CIDR per line. X-Forwarded-For is believed from these and nobody else.', 'artex-shield'));
        $area('allow_cidrs', __('Allowlist', 'artex-shield'), __('Addresses never scored (monitoring, partners), one CIDR per line.', 'artex-shield'));
        $area('exempt_paths', __('Exempt paths', 'artex-shield'), __('Paths never scored, with everything under them, one per line, such as /healthz.', 'artex-shield'));
        $area('artifact_ignore_prefixes', __('Paths that serve such files', 'artex-shield'), __('Where your site really serves pickles, joblib bundles, compiled modules or those listings, one per line, such as /static/models: a "not found" there never counts.', 'artex-shield'));
        $area('cloud_ignore_prefixes', __('Paths that take AWS requests', 'artex-shield'), __('With cloud credentials on: where your site really takes requests signed for AWS or carrying X-Amz-* headers, one per line, such as /storage. They never count there.', 'artex-shield'));
        $area('cloud_ignore_hosts', __('Host names that take AWS requests', 'artex-shield'), __('With cloud credentials on: host names, with the names under them, that really serve such requests, one per line, such as s3.example.com.', 'artex-shield'));
        $area('body_exempt_fields', __('Fields not inspected', 'artex-shield'), __('With request bodies on: fields where people write HTML or code, one per line. The whole name, or any part between dots and brackets; in JSON, everything under a key. The first four are WordPress\'s own editors.', 'artex-shield'));
        $area('body_exempt_paths', __('Paths whose bodies are not inspected', 'artex-shield'), __('With request bodies on: paths, with everything under them, one per line, such as /wp-json/my-editor.', 'artex-shield'));
        $area('encoding_ignore_prefixes', __('Paths that take forms in other charsets', 'artex-shield'), __('With encoding disguises on: where your site really takes forms in IBM037, IBM500 or UTF-16, from a mainframe say, one per line, such as /edi. Neither signal counts there.', 'artex-shield'));
        $area('race_ignore_prefixes', __('Paths where many identical requests are normal', 'artex-shield'), __('With race bursts on: where programs send the same request many times at once, one per line, such as /graphql. They never count there.', 'artex-shield'));
        $area('archive_paths', __('Archive paths', 'artex-shield'), __('Paths a web archive captured and your site no longer has or links to, one per line (artex-shield archive-tripwire makes one and says how to get it archived). Only someone reading the archive\'s list of your URLs knows them, so a request for one blocks the address at once. Add a path only once the archive lists it and the page is gone.', 'artex-shield'));
        $area('tripwire_openapi_paths', __('Fake openapi.json', 'artex-shield'), __('With the tripwire on: paths answered with a fake API description whose key is the visitor\'s own token, one per line, such as /openapi.json. Whoever uses the key is blocked. Leave it empty where your site serves a real one.', 'artex-shield'));
        $area('tripwire_mcp_paths', __('Fake MCP server', 'artex-shield'), __('With the tripwire on: paths where the shield answers as a small MCP server (tools for AI assistants), one per line, such as /mcp. Fixed JSON: it runs nothing and opens no file, and the one file it shows holds a key of the visitor\'s own. Whoever uses the key is blocked. Leave it empty where your site has a real one.', 'artex-shield'));
        echo '<tr><th scope="row"><label for="artex-callback-domain">' . esc_html__('Callback domain', 'artex-shield') . '</label></th><td>'
            . '<input type="text" class="regular-text code" id="artex-callback-domain" name="' . esc_attr($name) . '[callback_domain]" value="' . esc_attr((string) $s['callback_domain']) . '">'
            . '<p class="description">' . esc_html__('With the tripwire or the decoy surfaces on: a domain of yours where nothing real lives, such as cb.example.com. The fake openapi.json, the fake MCP server\'s file and the decoy configs then name hosts under it, one per visitor. Point the domain at artex-shield callbacks serve, or log its DNS queries and read them with artex-shield callbacks read, to see who reaches one (see the README). Empty: off.', 'artex-shield') . '</p></td></tr>';
        echo '<tr><th scope="row">' . esc_html__('State', 'artex-shield') . '</th><td><select name="' . esc_attr($name) . '[store]">';
        foreach (['auto' => __('Automatic: the object cache if it is persistent, else files', 'artex-shield'),
                     'files' => __('Files', 'artex-shield'), 'cache' => __('The object cache', 'artex-shield')] as $value => $label) {
            echo '<option value="' . esc_attr($value) . '"' . ($s['store'] === $value ? ' selected' : '') . '>' . esc_html($label) . '</option>';
        }
        echo '</select><p class="description">' . esc_html(sprintf(__('Scores and blocks are kept in %s.', 'artex-shield'), Plugin::storeName())) . '</p></td></tr>';
        echo '</table>';
        submit_button();
        echo '</form>';

        echo '<h2>' . esc_html__('Blocked now', 'artex-shield') . '</h2>';
        $blocks = Plugin::shield()->blocklist();
        if (!$blocks) {
            echo '<p>' . esc_html__('Nothing is blocked.', 'artex-shield') . '</p>';
        } else {
            echo '<table class="widefat striped"><thead><tr><th>' . esc_html__('Network', 'artex-shield') . '</th><th>'
                . esc_html__('Until', 'artex-shield') . '</th><th></th></tr></thead><tbody>';
            foreach ($blocks as $network => $until) {
                echo '<tr><td><code>' . esc_html($network) . '</code></td><td>' . esc_html(gmdate('Y-m-d H:i', (int) $until)) . ' UTC</td><td>'
                    . '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">'
                    . '<input type="hidden" name="action" value="artex_shield_unblock"><input type="hidden" name="network" value="' . esc_attr($network) . '">';
                wp_nonce_field('artex_shield_unblock');
                echo '<button class="button">' . esc_html__('Unblock', 'artex-shield') . '</button></form></td></tr>';
            }
            echo '</tbody></table>';
        }
        echo '<h2>' . esc_html__('Recent events', 'artex-shield') . '</h2>';
        $events = Plugin::events();
        if (!$events) {
            echo '<p>' . esc_html__('None yet. Events also go to the PHP error log, one JSON line each.', 'artex-shield') . '</p>';
        } else {
            echo '<table class="widefat striped"><thead><tr><th>' . esc_html__('Time', 'artex-shield') . '</th><th>'
                . esc_html__('Action', 'artex-shield') . '</th><th>' . esc_html__('Address', 'artex-shield') . '</th><th>'
                . esc_html__('Request', 'artex-shield') . '</th><th>' . esc_html__('Signals', 'artex-shield') . '</th><th>'
                . esc_html__('Reference', 'artex-shield') . '</th></tr></thead><tbody>';
            foreach (array_slice($events, 0, 25) as $e) {
                echo '<tr><td>' . esc_html($e['ts'] ?? '') . '</td><td>' . esc_html(($e['action'] ?? '') . (empty($e['enforced']) ? ' (monitor)' : ''))
                    . '</td><td><code>' . esc_html($e['ip'] ?? '') . '</code></td><td>' . esc_html(($e['method'] ?? '') . ' ' . ($e['path'] ?? ''))
                    . '</td><td>' . esc_html(implode(', ', (array) ($e['hits'] ?? []))) . '</td><td><code>' . esc_html($e['ref'] ?? '') . '</code></td></tr>';
            }
            echo '</tbody></table>';
        }
        echo '</div>';
    }
}
