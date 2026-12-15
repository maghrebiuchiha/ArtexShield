"""artex_shield - layered detection and blocking for ARTEX-style automated
penetration-testing traffic. Standard library only; Python 3.9+.

Built from a read of the ARTEX source (github.com/BaaRai/ARTEX). The layout
follows an air-defence network:

    Radar          sensors that score each request (signatures, header shape,
                   payloads, enumeration, cadence, TLS fingerprint from the edge)
    IFF            friend-or-foe: allowlists, and authorised assessments verified
                   by engagement reference + source range + time window
    Decoys         canary paths planted where only a harvester/crawler looks
    Tracking       one decaying threat score per client (IPv4 address, IPv6 /64)
    Fire control   graduated response: pass -> throttle (429) -> block (403)
    Command post   JSON event log, callbacks, blocklist export for the edge

ARTEX is self-hosted, so there is no list of "ARTEX IPs" to import. Addresses
are blocked because of how they behave, and blocks expire.
"""
from .core import Config, Decision, Engagement, Shield
from .client_check import tag as _client_check_tag
from .decoys import (GIT_DECOY_PLACES, LURE_PLACES, SURFACES, TRIPWIRE_PLACES, GitDecoy, Honeytokens, Lure, Tripwire,
                     archive_page, archive_urls, callback_domain, debug_build_html, debug_build_js, honeytoken_html, honeytoken_js, html_trap, js_trap, lure_config,
                     lure_html, lure_js, lure_robots, lure_tokens, make_archive_path, make_canaries, make_debug_build, make_git_decoy,
                     make_honeytokens, make_lures, read_tripwire, robots_txt_block, tripwire_field, tripwire_openapi,
                     tripwire_token)
from .middleware import ShieldASGI, ShieldWSGI


def client_check_tag(config: Config) -> str:
    """The <script> tag for the optional client check, to put on every HTML page."""
    return _client_check_tag(config.client_check_path.rstrip("/"))


__all__ = ["Shield", "Config", "Engagement", "Decision", "ShieldWSGI", "ShieldASGI",
           "make_canaries", "robots_txt_block", "html_trap", "js_trap", "client_check_tag",
           "make_debug_build", "debug_build_html", "debug_build_js",
           "make_archive_path", "archive_page", "archive_urls",
           "LURE_PLACES", "Lure", "make_lures", "lure_tokens", "lure_html", "lure_js", "lure_robots", "lure_config",
           "GIT_DECOY_PLACES", "GitDecoy", "make_git_decoy",
           "TRIPWIRE_PLACES", "Tripwire", "tripwire_token", "read_tripwire", "tripwire_field", "tripwire_openapi",
           "SURFACES", "callback_domain",
           "Honeytokens", "make_honeytokens", "honeytoken_js", "honeytoken_html"]
__version__ = "1.0.0"
