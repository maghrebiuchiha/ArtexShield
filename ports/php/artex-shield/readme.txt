=== ARTEX Shield ===
Tags: security, firewall, bot, scanner, honeypot
Requires at least: 6.0
Tested up to: 7.1
Requires PHP: 8.1
Stable tag: 1.2.0
License: MIT

Detects and blocks ARTEX-style automated penetration testing before WordPress handles the request.

== Description ==

ARTEX is a self-hosted, AI-driven penetration-testing platform. This plugin scores each visitor's address from what it does on your site. It looks at scanner User-Agents, probes for files that should not exist, attack payloads in URLs, guessing of paths, machine-paced requests, and decoys nobody should touch. It throttles (429) and then blocks (403) the ones that add up.

* **Monitor mode by default.** It logs what it would stop and stops nothing until you switch to enforce.
* **Decoys, planted for you:** canary paths in robots.txt and the page, a decoy debug build that only robots.txt, an HTML comment and a script mention, and optional fake credentials (honeytokens) that block whoever presents them. Lure credentials, off unless you turn them on, plant a different fake login in each place, so the log also says where the one presented was found.
* **Repository dumpers, optional:** block a client that fetches the files a .git/ dumper asks for first, and answer /.git/ with a decoy repository of plain text files whose fake credentials block whoever tries them. Both are off unless you turn them on, and need your web server to hand /.git/ to WordPress.
* **A hidden-field tripwire, optional:** each visitor's own hidden field in the login, registration and lost-password forms. Browsers never send it; an automated agent that copies every field of a form posts it back and is blocked. A fake openapi.json, and a fake MCP server (tools and files for AI assistants, fixed text that runs nothing), can offer a service key that does the same. Off unless you turn it on. Keep pages that hold the field out of shared caches.
* **Serialized and bytecode artifacts, optional:** a "not found" for a pickle, a joblib bundle or a compiled Python module, or for a listing of /backup/, /debug/ or /static/models/, counts as a hard signal. Off unless you turn it on; paths where your site really serves such files can be left out.
* **Decoy surfaces, optional:** in enforce mode, a client the shield is stopping that asks for /admin, /api/internal or /backup gets a fake staff console, internal API or backup listing instead of the 403: plain pages and data, seeded with fake credentials of its own. Using one blocks whoever does, and what it does in the fake console is logged. Visitors who are not stopped always get your site. Off unless you turn it on.
* **Decoys that look like your site, optional:** the decoys are sent with the same headers as your own pages, so an agent that compares them finds no difference. Request ids, nonces and cookies in them are made up, never a visitor's. Off unless you turn it on.
* **Callback names, optional:** with the tripwire or the decoy surfaces on, a callback domain of yours (where nothing real lives) makes the fake API description and the decoy configs name hosts under it, one per visitor. Point the domain at the receiver in the artex-shield Python package, or log its DNS queries, and a later lookup or request is linked to the visitor it was made for. The receiver only logs and answers with an empty response. Off unless you set a domain.
* **Campaigns, optional:** with the tripwire or the decoy surfaces on, a token made for one visitor's address and sent back from another address within a day links the two, and every address linked is blocked as long as the one that sent it. The log names the campaign, and the artex-shield Python package's timeline command reads each address's history back from it. Off unless you turn it on.
* **A tamper-evident log, optional:** each event line in the PHP error log names the hash of the one before, so a line changed, added or taken out shows. The artex-shield Python package checks the log (verify-log), exports an evidence bundle for a campaign, and drafts abuse reports to the networks the addresses belong to, found through the registries' RDAP. It sends nothing: you read each draft and send it yourself if you decide to. Off unless you turn it on.
* **Request bodies, optional:** attack payloads in forms, JSON and file-upload forms count too, however they are disguised (odd charsets, JSON escapes, repeated fields). One body can slow a visitor down, never block one. The fields of WordPress's own editors are left out from the start; add the ones where people write HTML or code on purpose. Off unless you turn it on.
* **Encoding disguises, optional:** a form in a charset no browser sends one in (IBM037, IBM500, UTF-16), or one request sent in three encodings within ten minutes, counts as a hard signal. Off unless you turn it on.
* **Race bursts, optional:** ten copies of one form or API request at the same moment, as an attempt to use a coupon twice, count as a hard signal. Double clicks, retries and uploads never do. It shows the attempt; only the code that handles the request can prevent it. Off unless you turn it on.
* **AI endpoints, optional:** five different chat, RAG and MCP paths your site does not have, of two kinds or more, asked for by one address within ten minutes, count as a hard signal: an agent looking for AI features to attack. Off unless you turn it on.
* **Cloud credentials, optional:** a request signed for AWS, carrying an X-Amz-* header (not CloudFront's, SNS's or Firehose's) or addressed to an S3 host name, as a storage client does with a key it found, counts as a hard signal. Off unless you turn it on; paths and host names that really take such requests can be left out, and your site's own address is left out for you.
* **An optional client-side check** that notices driven browsers, as soft evidence only. Visitors without JavaScript are never affected.
* **Requests a page made a visitor's browser send** are never held against the visitor.
* **Blocks expire,** and repeat offences double the time.
* **State lives where it lasts:** in the object cache when it is persistent, otherwise in files.

It is a port of the open-source artex-shield Python package and is held to the same test cases.

== Installation ==

1. Upload the `artex-shield` folder to `wp-content/plugins/`, or the zip under Plugins → Add New.
2. Activate it. It makes a random secret and starts in monitor mode, with the decoys off. Turn them on under Settings → ARTEX Shield.
3. Behind a load balancer, proxy or CDN, list its address ranges under Settings → ARTEX Shield → Trusted proxies. Otherwise every visitor looks like the proxy.
4. Watch "Recent events" on the same page for a week. When it shows no visitor you would have stopped, choose Enforce. Blocks recorded in monitor mode then take effect, except one on the address you saved from, which is lifted so that you are not shut out.

== Frequently Asked Questions ==

= Someone was blocked by mistake =

They see a reference in the 403 page. Find it under Recent events or in the PHP error log, then press Unblock next to their network under "Blocked now".

= Does it attack anyone back? =

No. It detects, deceives on your own server and reports. Its decoys are plain data that your site serves to whoever asks for them. It never connects to a visitor, never sends anything that runs on their machine, and sends no report by itself: the abuse-report drafts of the artex-shield Python package are for you to read and send, or not. Laws differ between countries: get legal advice before you use callback names or send abuse reports.

= Does it read request bodies? =

Only with a setting on that needs it. With honeytokens, the hidden-field tripwire or the decoy surfaces on, it looks for the credentials and tokens it planted, in the first 64 KiB. With "Request bodies", "Encoding disguises" or "Race bursts" on, it reads the first 16 KiB, for attack payloads, for disguises, and to tell whether two requests are the same. It changes nothing in them, and an event never holds what was in a field, only the field's name. The exception is the decoy surfaces: what someone signed in to the fake console sends there is logged.

== Changelog ==

= 1.2.0 =
* New, each off until you turn it on: attack payloads in request bodies, encoding disguises, race bursts, AI endpoints, a fake MCP server, and decoys with the headers of your own pages.
* Payloads in the URL: a comment opened in one parameter no longer hides what another holds, and payloads in fullwidth characters are recognised.
* Also new since 1.0.0, off until you turn them on: lure credentials, repository dumpers and the decoy .git/, the hidden-field tripwire and the fake openapi.json, serialized and bytecode artifacts, cloud credentials, decoy surfaces, callback names, campaigns, and a tamper-evident log.
* Also since 1.0.0, always on: runs of ARTEX's API wordlist, its method matrix, guessing of parameter names and its opening probe are scored; a visitor's past blocks are remembered for a week.

= 1.0.0 =
* First release.
