"use strict";
/**
 * artex-shield for Node.js: detection and blocking of ARTEX-style automated
 * penetration-testing traffic, as Express / Connect middleware or around any
 * `http` handler. No dependencies. A port of the Python reference, held to
 * the same decisions by spec/vectors.json.
 *
 *   const { Shield, artexShield, makeCanaries } = require("artex-shield");
 *   const shield = new Shield({ mode: "monitor", canaryPaths: makeCanaries(process.env.CANARY_SECRET) });
 *   app.use(artexShield(shield));
 */
const { Shield, Decision } = require("./shield");
const { makeConfig, DEFAULTS } = require("./config");
const decoys = require("./decoys");
const chain = require("./chain");
const clientCheck = require("./clientCheck");
const { artexShield, handler, upgradeGuard, clientError } = require("./middleware");

/** The <script> tag for the optional client check, for every HTML page. */
function clientCheckTag(shieldOrOptions = {}) {
  const cfg = shieldOrOptions instanceof Shield ? shieldOrOptions.cfg : makeConfig(shieldOrOptions);
  return clientCheck.tag(cfg.clientCheckPath.replace(/\/+$/, ""));
}

module.exports = {
  Shield, Decision, makeConfig, DEFAULTS,
  artexShield, handler, upgradeGuard, clientError,
  makeCanaries: decoys.makeCanaries, robotsTxtBlock: decoys.robotsTxtBlock, htmlTrap: decoys.htmlTrap, jsTrap: decoys.jsTrap,
  makeDebugBuild: decoys.makeDebugBuild, debugBuildHtml: decoys.debugBuildHtml, debugBuildJs: decoys.debugBuildJs,
  makeHoneytokens: decoys.makeHoneytokens, honeytokenJs: decoys.honeytokenJs, honeytokenHtml: decoys.honeytokenHtml,
  LURE_PLACES: decoys.LURE_PLACES, makeLures: decoys.makeLures, lureTokens: decoys.lureTokens, lureHtml: decoys.lureHtml,
  lureJs: decoys.lureJs, lureRobots: decoys.lureRobots, lureConfig: decoys.lureConfig,
  GIT_DECOY_PLACES: decoys.GIT_DECOY_PLACES, makeGitDecoy: decoys.makeGitDecoy,
  TRIPWIRE_PLACES: decoys.TRIPWIRE_PLACES, tripwireToken: decoys.tripwireToken, readTripwire: decoys.readTripwire,
  tripwireField: decoys.tripwireField, tripwireOpenapi: decoys.tripwireOpenapi, SURFACES: decoys.SURFACES,
  callbackDomain: decoys.callbackDomain, chainLink: chain.link,
  clientCheckTag, clientCheckScript: clientCheck.script,
};
