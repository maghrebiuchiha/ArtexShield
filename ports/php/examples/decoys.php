<?php
/**
 * What to plant on a PHP site for the decoys examples/prepend.php watches
 * for, made from the same secret: as artex-shield-proxy --print-decoys does.
 *
 *   ARTEX_SHIELD_SECRET='...' php examples/decoys.php
 *   ARTEX_SHIELD_SECRET='...' ARTEX_SHIELD_CLIENT_CHECK=1 php examples/decoys.php
 *   ARTEX_SHIELD_SECRET='...' ARTEX_SHIELD_LURES=1 php examples/decoys.php
 *   ARTEX_SHIELD_SECRET='...' ARTEX_SHIELD_GIT_DECOY=1 php examples/decoys.php
 *   ARTEX_SHIELD_SECRET='...' ARTEX_SHIELD_TRIPWIRE=1 php examples/decoys.php
 *   ARTEX_SHIELD_SECRET='...' ARTEX_SHIELD_DECOY_SURFACES=admin,api,backup php examples/decoys.php
 *   ARTEX_SHIELD_SECRET='...' ARTEX_SHIELD_DECOY_SURFACES=backup ARTEX_SHIELD_CALLBACK_DOMAIN=cb.example.com php examples/decoys.php
 */
declare(strict_types=1);

use ArtexShield\ClientCheck;
use ArtexShield\Decoys;

require __DIR__ . '/../artex-shield/autoload.php';

$secret = (string) (getenv('ARTEX_SHIELD_SECRET') ?: '');
if ($secret === '') {
    fwrite(STDERR, "Set ARTEX_SHIELD_SECRET to the secret examples/prepend.php uses.\n");
    exit(2);
}
$canaries = Decoys::canaries($secret);
$build = Decoys::debugBuild($secret);
$tokens = Decoys::honeytokens($secret);
echo "# robots.txt: add these lines\n", Decoys::robotsTxtBlock([...$canaries, $build]),
    "# HTML: a link no visitor sees, for your page template\n", Decoys::htmlTrap($canaries[0]), "\n\n",
    "# JavaScript: a dead constant, for your bundle\n", Decoys::jsTrap($canaries[count($canaries) - 1]), "\n\n",
    "# HTML: a comment pointing at the decoy debug build, for your page template\n",
    Decoys::debugBuildHtml($build), "\n\n",
    "# JavaScript: the same, as a dead constant for your bundle\n", Decoys::debugBuildJs($build), "\n\n",
    "# JavaScript: fake credentials, for your bundle\n", Decoys::honeytokenJs($tokens, 0), "\n\n",
    "# HTML: a comment with fake credentials, for your page template\n", Decoys::honeytokenHtml($tokens, 1), "\n";
if (in_array((string) getenv('ARTEX_SHIELD_LURES'), ['1', 'true', 'yes', 'on'], true)) {
    $lures = Decoys::lures($secret);
    echo "\n# Lures: fake credentials of their own for each place, so the log says where one was harvested\n",
        "# HTML: a comment, for your page template (lure:html-comment)\n", Decoys::lureHtml($lures), "\n\n",
        "# JavaScript: a dead config object, for your bundle (lure:js-bundle)\n", Decoys::lureJs($lures), "\n\n",
        "# robots.txt: add these comment lines (lure:robots-txt)\n", Decoys::lureRobots($lures), "\n",
        "# The fake config file (lure:fake-config): prepend.php serves it at /config/production.yml\n",
        "# (ARTEX_SHIELD_LURE_CONFIG_PATH), where missing paths reach PHP\n", Decoys::lureConfig($lures);
}
if (in_array((string) getenv('ARTEX_SHIELD_GIT_DECOY'), ['1', 'true', 'yes', 'on'], true)) {
    echo "\n# The decoy .git/ (ARTEX_SHIELD_GIT_DECOY) is answered by prepend.php at /.git/: nothing to plant. Its lures\n",
        "# are named lure:git-config, lure:git-repo and lure:git-history in the log.\n";
}
if (in_array((string) getenv('ARTEX_SHIELD_TRIPWIRE'), ['1', 'true', 'yes', 'on'], true)) {
    $paths = array_values(array_filter(preg_split('/[\s,]+/', (string) getenv('ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS')) ?: []));
    echo "\n# The hidden-field tripwire (ARTEX_SHIELD_TRIPWIRE): each client's own hidden field is in\n",
        "# \$_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD']. Print it as it is inside each form (a login form), and keep\n",
        "# pages that hold it out of shared caches. In a PHP template:\n",
        "#   <?= \$_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD'] ?? '' ?>\n";
    if ($paths !== []) {
        echo '# The fake openapi.json is answered by prepend.php at ', implode(', ', $paths), ": nothing to plant.\n",
            "# To lead an agent there, name it in a script your pages load, not in an HTML comment:\n",
            Decoys::jsTrap($paths[0], '__apiDocs'), "\n";
    }
    $paths = array_values(array_filter(preg_split('/[\s,]+/', (string) getenv('ARTEX_SHIELD_TRIPWIRE_MCP_PATHS')) ?: []));
    if ($paths !== []) {
        echo '# The decoy MCP server is answered by prepend.php at ', implode(', ', $paths), ": nothing to plant.\n",
            "# To lead an agent there, name it in a script your pages load, not in an HTML comment:\n",
            Decoys::jsTrap($paths[0], '__mcpEndpoint'), "\n";
    }
}
$surfaces = array_values(array_filter(preg_split('/[\s,]+/', (string) getenv('ARTEX_SHIELD_DECOY_SURFACES')) ?: []));
$paths = array_values(array_intersect_key(Decoys::SURFACE_PATHS, array_flip($surfaces)));
if ($paths !== []) {
    echo "\n# The decoy surfaces (ARTEX_SHIELD_DECOY_SURFACES) are answered by prepend.php at ", implode(', ', $paths),
        ",\n# to clients it is stopping, in enforce mode, where those paths reach PHP: nothing to plant.\n";
}
$openapi = in_array((string) getenv('ARTEX_SHIELD_TRIPWIRE'), ['1', 'true', 'yes', 'on'], true)
    && trim(getenv('ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS') . getenv('ARTEX_SHIELD_TRIPWIRE_MCP_PATHS'), ", \t\r\n") !== '';
$domain = (string) getenv('ARTEX_SHIELD_CALLBACK_DOMAIN');
if ($domain !== '' && ($paths !== [] || $openapi)) {
    try {
        $domain = Decoys::callbackDomain($domain);
    } catch (InvalidArgumentException $e) {
        fwrite(STDERR, $e->getMessage() . "\n");
        exit(2);
    }
    echo "\n# Callback names (ARTEX_SHIELD_CALLBACK_DOMAIN): the fake openapi.json's and MCP server's and the decoy\n",
        "# surfaces' configs name hosts <token>.$domain, each made for one client. Point that domain at `artex-shield callbacks serve`\n",
        "# (a wildcard DNS record), or read its DNS query log with `artex-shield callbacks read`, to see who reaches one.\n";
}
if (in_array((string) getenv('ARTEX_SHIELD_CLIENT_CHECK'), ['1', 'true', 'yes', 'on'], true)) {
    echo "\n# HTML: the client check, on every page\n", ClientCheck::tag('/_artex/check'), "\n";
}
