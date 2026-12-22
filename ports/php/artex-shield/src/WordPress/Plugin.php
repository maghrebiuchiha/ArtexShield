<?php
/**
 * The WordPress side: settings in, a decision on every request as soon as
 * the plugin loads, the site's answer fed back at shutdown, and the decoys
 * planted on the site's pages.
 */
declare(strict_types=1);

namespace ArtexShield\WordPress;

use ArtexShield\Decision;
use ArtexShield\Decoys;
use ArtexShield\Guard;
use ArtexShield\Request;
use ArtexShield\Shield;
use ArtexShield\Signatures;
use ArtexShield\Store\FileStore;
use ArtexShield\Store\MemoryStore;
use ArtexShield\Store\ObjectCacheStore;
use ArtexShield\Store\Store;
use ArtexShield\Util;

final class Plugin
{
    public const OPTION = 'artex_shield_settings';
    public const DEFAULTS = [
        'mode' => 'monitor',            // log only; enforce once the log shows no visitor you would stop
        'secret' => '',                 // made on activation; decides canaries, honeytokens and the check's key
        'decoys' => false,              // plant canaries (and honeytokens, if on) on the site's pages (off unless turned on)
        'honeytokens' => false,         // fake credentials in a comment and a script (off unless turned on)
        'lures' => false,               // lure credentials, one set per place planted (off unless turned on)
        'git_dumper' => false,          // two .git/ files a dumper fetches first, within an hour: a hard signal
        'git_decoy' => false,           // answer /.git/ with an inert decoy repository holding lure credentials
        'artifacts' => false,           // a 404 for a pickle, joblib bundle, compiled module or a listing of where they are kept: hard
        'artifact_ignore_prefixes' => [],   // where the site really serves such files: its 404s there never count
        'cloud' => false,               // an AWS signature, an X-Amz-* header or an S3 endpoint's Host, on a site with no storage API: hard
        'cloud_ignore_prefixes' => [],  // paths that do take such requests
        'cloud_ignore_hosts' => [],     // host names that do, with the names under them (the site's own are added)
        'tripwire' => false,            // a hidden field of each visitor's own in wp-login.php's forms: sent back, it blocks
        'tripwire_openapi_paths' => [], // with the tripwire on: a fake openapi.json here, its key the visitor's own token
        'tripwire_mcp_paths' => [],     // with the tripwire on: a fake MCP server here, the same key in the file it shows
        'inspect_body' => false,        // attack payloads in form, multipart and JSON bodies: hard
        // Where WordPress's own editors hold HTML and code: the post editors, the theme and plugin file
        // editors, the Customizer. Payloads there are not looked for.
        'body_exempt_fields' => ['content', 'excerpt', 'newcontent', 'customized'],
        'body_exempt_paths' => [],
        'encodings' => false,           // a form in IBM037, IBM500 or UTF-16, or one request in three encodings: hard
        'encoding_ignore_prefixes' => [],   // paths that do take such forms
        'races' => false,               // one POST, PUT, PATCH or DELETE ten times within a fifth of a second: hard
        'race_ignore_prefixes' => [],   // paths where that is normal
        'ai_recon' => false,            // five missing chat, RAG and MCP paths of two kinds within ten minutes: hard
        'archive_paths' => [],          // paths only a web archive still lists (artex-shield archive-tripwire): hard
        'decoy_surfaces' => false,      // a fake console, API and backup listing, for clients the shield is stopping
        'decoy_headers' => false,       // the decoys carry the headers of the site's own pages
        'callback_domain' => '',        // with the tripwire or the surfaces: their configs name hosts <token>.<this domain>
        'campaigns' => false,           // with the tripwire or the surfaces: a token sent back from another address links
                                        // the two for a day, and every address linked is blocked
        'sequences' => false,           // an address told the same missing paths, in the same order, as one blocked
                                        // within the hour is carrying on its run: blocked, and the two linked
        'event_chain' => false,         // each event line carries the hash of the one before (artex-shield verify-log)
        'client_check' => false,
        'trusted_proxies' => [],
        'allow_cidrs' => [],
        'exempt_paths' => [],
        'store' => 'auto',              // auto: the object cache if it is persistent, else files
    ];
    private const EVENTS_KEPT = 50;

    private static ?Shield $shield = null;
    private static ?Store $store = null;
    private static ?string $problem = null;
    private static string $file = '';

    public static function boot(string $file): void
    {
        self::$file = $file;
        register_activation_hook($file, [self::class, 'activate']);
        register_deactivation_hook($file, [self::class, 'deactivate']);
        add_action('activated_plugin', [self::class, 'loadFirst']);
        add_action('artex_shield_prune', [self::class, 'prune']);
        if (is_admin()) {
            Admin::register($file);
        }
        if ((defined('WP_CLI') && WP_CLI) || PHP_SAPI === 'cli') {
            return;
        }
        try {
            self::guard();
        } catch (\Throwable $e) {
            // A broken setting or an unwritable store must not take the site down.
            self::$problem = $e->getMessage();
            error_log('artex-shield: ' . $e->getMessage());
        }
    }

    /** The settings, completed with defaults. */
    public static function settings(): array
    {
        $saved = get_option(self::OPTION, []);
        return array_merge(self::DEFAULTS, is_array($saved) ? $saved : []);
    }

    public static function problem(): ?string
    {
        return self::$problem;
    }

    /** The shield for these settings, built once per request. */
    public static function shield(): Shield
    {
        if (self::$shield !== null) {
            return self::$shield;
        }
        $s = self::settings();
        $secret = (string) $s['secret'];
        $options = [
            'mode' => $s['mode'] === 'enforce' ? 'enforce' : 'monitor',
            'trusted_proxies' => array_values((array) $s['trusted_proxies']),
            'allow_cidrs' => array_values((array) $s['allow_cidrs']),
            'exempt_paths' => array_values((array) $s['exempt_paths']),
            'git_dumper_window' => $s['git_dumper'] ? 3600.0 : 0.0,
            'artifact_probes' => (bool) $s['artifacts'],
            'artifact_ignore_prefixes' => array_values((array) $s['artifact_ignore_prefixes']),
            'archive_paths' => array_values((array) ($s['archive_paths'] ?? [])),
            'inspect_body' => (bool) $s['inspect_body'],
            'body_exempt_fields' => array_values((array) $s['body_exempt_fields']),
            'body_exempt_paths' => array_values((array) $s['body_exempt_paths']),
            'encoding_probes' => (bool) $s['encodings'],
            'encoding_ignore_prefixes' => array_values((array) $s['encoding_ignore_prefixes']),
            'race_threshold' => $s['races'] ? 10 : 0,
            'race_ignore_prefixes' => array_values((array) $s['race_ignore_prefixes']),
            'ai_recon_threshold' => $s['ai_recon'] ? 5 : 0,
            'decoy_headers' => (bool) $s['decoy_headers'],
            'cloud_probes' => (bool) $s['cloud'],
            'cloud_ignore_prefixes' => array_values((array) $s['cloud_ignore_prefixes']),
            'cloud_ignore_hosts' => array_merge(array_values((array) $s['cloud_ignore_hosts']), $s['cloud'] ? self::ownS3Hosts() : []),
            'event_chain' => (bool) $s['event_chain'],
            'on_event' => [self::class, 'record'],
        ];
        if ($secret !== '') {
            $options['canary_paths'] = Decoys::canaries($secret);
            $options['debug_build_paths'] = [Decoys::debugBuild($secret)];
            if ($s['honeytokens']) {
                $options['honeytokens'] = Decoys::honeytokens($secret);
            }
            if ($s['lures']) {
                $options['lure_tokens'] = Decoys::lureTokens(Decoys::lures($secret));
            }
            if ($s['git_decoy']) {
                $options['git_decoy_secret'] = $secret;
            }
            if ($s['tripwire'] || $s['decoy_surfaces']) {      // the surfaces hand out tripwire tokens
                $options['tripwire_secret'] = hash_hmac('sha256', 'tripwire', $secret);
            }
            if ($s['tripwire']) {
                $options['tripwire_openapi_paths'] = array_values((array) $s['tripwire_openapi_paths']);
                $options['tripwire_mcp_paths'] = array_values((array) $s['tripwire_mcp_paths']);
            }
            if ($s['decoy_surfaces']) {
                $options['decoy_surfaces'] = Decoys::SURFACES;
            }
            if (($s['tripwire'] || $s['decoy_surfaces']) && (string) $s['callback_domain'] !== '') {
                $options['callback_domain'] = (string) $s['callback_domain'];
            }
            if (($s['tripwire'] || $s['decoy_surfaces']) && $s['campaigns']) {
                $options['campaign_window'] = 86400.0;
            }
            if ($s['sequences']) {
                $options['sequence_window'] = 3600.0;
            }
            if ($s['client_check']) {
                $options['client_check'] = true;
                $options['client_check_secret'] = hash_hmac('sha256', 'client-check', $secret);
            }
        }
        return self::$shield = new Shield($options, self::store());
    }

    public static function store(): Store
    {
        if (self::$store !== null) {
            return self::$store;
        }
        $choice = self::settings()['store'];
        $cache = function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache();
        if ($choice === 'cache' || ($choice === 'auto' && $cache)) {
            return self::$store = new ObjectCacheStore();
        }
        try {
            return self::$store = new FileStore(self::dataDir());
        } catch (\RuntimeException $e) {
            self::$problem = $e->getMessage() . ': scores last one request only until this is fixed';
            return self::$store = new MemoryStore();
        }
    }

    public static function storeName(): string
    {
        $store = self::store();
        return $store instanceof ObjectCacheStore ? 'the object cache' : ($store instanceof FileStore ? 'files in ' . self::dataDir() : 'memory (one request)');
    }

    public static function dataDir(): string
    {
        return (defined('ARTEX_SHIELD_DATA_DIR') ? (string) constant('ARTEX_SHIELD_DATA_DIR') : WP_CONTENT_DIR . '/artex-shield-data');
    }

    /** The address the shield scores this request under, as guard() works it out, or null outside a web request. */
    public static function visitor(): ?string
    {
        if (!isset($_SERVER['REMOTE_ADDR'])) {
            return null;
        }
        $request = Request::fromGlobals($_SERVER);
        return self::shield()->clientIp($request->peer, $request->headers['x-forwarded-for'] ?? null);
    }

    /** Decide on this request before WordPress goes on (ArtexShield\Guard), and plant the decoys. */
    private static function guard(): void
    {
        Guard::protect(self::shield());
        self::plant();
    }

    /** What a stopped request gets: 403 or 429, plain text, a reference to quote. */
    public static function reply(Decision $d): array
    {
        return Guard::reply($d);
    }

    /** Canaries and the decoy debug build in robots.txt and the page, honeytokens in a comment and a script,
     * lures (if on) in all three and a fake config file, the tripwire's field (if on) in the login forms, the
     * check's tag. */
    private static function plant(): void
    {
        $s = self::settings();
        $secret = (string) $s['secret'];
        if ($secret === '') {
            return;
        }
        if ($s['decoys']) {
            $canaries = Decoys::canaries($secret);
            $build = Decoys::debugBuild($secret);
            add_filter('robots_txt', static fn ($out): string => rtrim((string) $out) . "\n\n"
                . Decoys::robotsTxtBlock([...$canaries, $build]), 99);
            add_action('wp_footer', static function () use ($canaries, $build, $s, $secret): void {
                echo Decoys::htmlTrap($canaries[0]), "\n", Decoys::debugBuildHtml($build), "\n";
                $script = Decoys::jsTrap($canaries[1]) . "\n" . Decoys::debugBuildJs($build);
                if ($s['honeytokens']) {
                    $tokens = Decoys::honeytokens($secret);
                    echo Decoys::honeytokenHtml($tokens), "\n";
                    $script .= "\n" . Decoys::honeytokenJs($tokens);
                }
                echo "<script>\n", $script, "\n</script>\n";
            }, 99);
        }
        if ($s['lures']) {
            // Each place its own credentials, so the event of whoever presents
            // one names the place: lure:html-comment, lure:js-bundle,
            // lure:robots-txt, lure:fake-config.
            $lures = Decoys::lures($secret);
            Guard::serveText(self::lureConfigPath(), Decoys::lureConfig($lures), null, self::shield());
            add_filter('robots_txt', static fn ($out): string => rtrim((string) $out) . "\n\n"
                . Decoys::lureRobots($lures), 100);
            add_action('wp_footer', static function () use ($lures): void {
                echo Decoys::lureHtml($lures), "\n<script>\n", Decoys::lureJs($lures, '__opsConfig'), "\n</script>\n";
            }, 100);
        }
        if ($s['tripwire']) {
            // The visitor's own hidden field in wp-login.php's login, registration and
            // lost-password forms (pages no cache keeps: the field differs per visitor),
            // and wherever a theme or plugin calls do_action('artex_shield_tripwire_field')
            // inside a form of its own. Browsers never send it; a request that sends it
            // back is blocked. Read now: once plugins are loaded, WordPress adds slashes
            // to everything in $_SERVER.
            $field = (string) ($_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD'] ?? '');
            foreach (['login_form', 'register_form', 'lostpassword_form', 'artex_shield_tripwire_field'] as $form) {
                add_action($form, static fn () => print($field . "\n"));
            }
        }
        if ($s['client_check']) {
            add_action('wp_head', static fn () => print(self::shield()->clientCheckTag() . "\n"), 1);
        }
    }

    /** The site's own host names that look like an S3 endpoint (s3.example.com), which every visitor sends:
     * the cloud probes leave them alone. */
    private static function ownS3Hosts(): array
    {
        $out = [];
        foreach ([home_url('/'), site_url('/')] as $url) {
            $host = rtrim(Util::asciiLower((string) parse_url($url, PHP_URL_HOST)), '.');
            if (preg_match('/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/D', $host) && Signatures::search(Signatures::get()['s3_host'], $host)) {
                $out[] = $host;
            }
        }
        return array_values(array_unique($out));
    }

    /** Where the fake config lure is served: config/production.yml under the site's address. */
    public static function lureConfigPath(): string
    {
        return rtrim((string) parse_url(home_url('/'), PHP_URL_PATH), '/') . '/config/production.yml';
    }

    /** Each event: the PHP error log (its line as given, when the log is chained), and the last few for the
     * settings page. */
    public static function record(array $event, ?string $line = null): void
    {
        error_log('artex-shield: ' . ($line ?? Shield::line($event)));
        $store = self::store();
        $store->lock('events');
        try {
            $events = $store->get('events');
            $events = is_array($events) ? $events : [];
            $events[] = $event;
            $store->set('events', array_slice($events, -self::EVENTS_KEPT), 30 * 86400);
        } finally {
            $store->unlock('events');
        }
    }

    public static function events(): array
    {
        $events = self::store()->get('events');
        return is_array($events) ? array_reverse($events) : [];
    }

    public static function activate(): void
    {
        $s = self::settings();
        if ($s['secret'] === '') {
            $s['secret'] = bin2hex(random_bytes(32));
        }
        update_option(self::OPTION, $s, true);
        if (!wp_next_scheduled('artex_shield_prune')) {
            wp_schedule_event(time() + 3600, 'hourly', 'artex_shield_prune');
        }
    }

    public static function deactivate(): void
    {
        wp_clear_scheduled_hook('artex_shield_prune');
    }

    /** Load before other plugins, so the check runs before they do. */
    public static function loadFirst(string $plugin): void
    {
        $self = plugin_basename(self::$file);
        if ($plugin !== $self) {
            return;
        }
        $active = (array) get_option('active_plugins', []);
        $at = array_search($self, $active, true);
        if ($at !== false && $at !== 0) {
            unset($active[$at]);
            array_unshift($active, $self);
            update_option('active_plugins', array_values($active));
        }
    }

    public static function prune(): void
    {
        $store = self::store();
        if ($store instanceof FileStore) {
            $store->prune();
        }
    }
}
