# Hiding version strings

ARTEX's target fingerprint records the `Server` header of the site it is pointed at, and hands it to the agent with the
page's title and status (`server/target_fingerprint.go`, the `server=` in its summary). Its patch-diff skill turns a
vendor's security fix into a working exploit for the builds before it: a CVE with no public exploit, or a backport a
distribution has not picked up yet (`skills/patch-diff/SKILL.md`). A version string tells the agent which fixes your
site lacks, and so where to start. Both were checked at ARTEX
[`1a42d611f241`](https://github.com/BaaRai/ARTEX/tree/1a42d611f2415dbcf42896abe0bd2aab6a1568f2).

Hiding the version does not patch anything: a scanner can still try every exploit it has. It takes away the shortcut,
and it makes the agent guess, which costs it requests the shield scores. Keep patching; then hide what is left.

## In front of the site: `artex-shield-proxy`

Two settings, both off by default:

```toml
[proxy]
hide_headers = ["X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "X-Drupal-Cache",
                "X-Drupal-Dynamic-Cache", "X-Runtime", "X-Version", "X-Pingback", "X-Redirect-By",
                "X-Litespeed-Cache", "Liferay-Portal", "X-Jenkins", "X-Varnish"]
server_header = "web"
```

- `hide_headers` takes those headers out of every answer the site gives, whatever their case. The list above is the
  proxy's `VERSION_HEADERS` less `Server`. The headers needed to read an answer (`Content-Length`,
  `Transfer-Encoding`, `Content-Type`, `Connection`, `Upgrade`) cannot be listed. Put `Server` in it to send none.
- `server_header` sends one `Server` value with every answer, in place of the site's: the site's pages, and the
  proxy's own answers (its 403 and 429, the decoys, its errors), which otherwise carry none, so they would stand out.

As environment variables: `ARTEX_SHIELD_HIDE_HEADERS=X-Powered-By,X-Generator` and `ARTEX_SHIELD_SERVER_HEADER=web`.

## In the site and its server

The proxy only sees headers. Version strings in pages, files and error pages have to be removed where they are made.

### WordPress

- The `<meta name="generator">` tag and the generator line in feeds, in a small plugin or the theme's `functions.php`:
  `remove_action('wp_head', 'wp_generator');` and `add_filter('the_generator', '__return_empty_string');`
- The `?ver=6.x` WordPress adds to its own scripts and styles: a filter on `style_loader_src` and `script_loader_src`
  that drops the `ver` query argument when it equals `get_bloginfo('version')`. Plugins' own `?ver=` give their
  versions away the same way.
- `readme.html` and `license.txt` in the site's root say it is WordPress, and older releases' `readme.html` names the
  version: delete them after each update (updates put them back), or deny them in the web server.
- `X-Pingback` (and `xmlrpc.php` itself, if you do not use it): `add_filter('wp_headers', function ($h) {
  unset($h['X-Pingback']); return $h; });`, or `hide_headers` above. `X-Redirect-By: WordPress` the same way, or
  `add_filter('x_redirect_by', '__return_false');`.
- The ARTEX Shield plugin does not change any of this: it guards requests and leaves the site's pages as they are.

### PHP

- `expose_php = Off` in `php.ini` stops `X-Powered-By: PHP/8.x`. In `ports/php/examples/prepend.php` setups the same
  `php.ini` applies; `header_remove('X-Powered-By');` in code does it for one site.

### nginx and OpenResty

- `server_tokens off;` in `http {}` leaves the version out of `Server` and of nginx's own error pages.
- To change or remove the `Server` header itself, the headers-more module (in OpenResty's builds):
  `more_set_headers "Server: web";` and `more_clear_headers X-Powered-By X-Generator;`. In front of a site with
  `ports/openresty`, put them in the same `server {}` block as the shield.

### Apache

- `ServerTokens Prod` and `ServerSignature Off`: `Server: Apache`, with no version or OS, and no version line on its
  error pages.
- `Header always unset X-Powered-By` (mod_headers) for what the applications behind it add.

### IIS and ASP.NET

- `<httpRuntime enableVersionHeader="false" />` stops `X-AspNet-Version`; `MvcHandler.DisableMvcResponseHeader = true`
  stops `X-AspNetMvc-Version`.
- `<requestFiltering removeServerHeader="true" />` (IIS 10) stops `Server`; remove `X-Powered-By` under
  `<httpProtocol><customHeaders>`.

### Node.js and Express

- `app.disable('x-powered-by')`. With `ports/node`, add it next to the shield's middleware.

### Python: Django, Flask, gunicorn, uvicorn

- gunicorn sends `Server: gunicorn` (older releases add their version) and uvicorn `server: uvicorn`; uvicorn's
  `--no-server-header` leaves it out, and `server_header` above replaces either. The development servers (`runserver`, `flask run`) name Python's version: never expose them.
- Django's and Flask's debug pages name every version: `DEBUG = False` in production.

### Java: Tomcat, Jetty

- Tomcat: `server=" "` on the `<Connector>` in `server.xml`, and `showServerInfo="false"` on the
  `ErrorReportValve` so its error pages give no version.
- Jetty: `httpConfig.setSendServerVersion(false)`.

### Error pages and the rest

Default error pages, admin login pages, `/server-status`, `/phpinfo.php`, framework debug toolbars and source maps
give versions away as well. Replace the default error pages with your own, and keep diagnostic pages off the public
site. Then look at what is left: `curl -sI https://www.example.com/` and a missing page, `curl -s
https://www.example.com/no-such-page`, show what a client sees.
