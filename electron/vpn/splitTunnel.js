'use strict';

const { execFile } = require('child_process');
const util = require('util');
const execFileP = util.promisify(execFile);

// Split tunneling.
//
// Two complementary mechanisms are implemented:
//
// 1. IP/CIDR based (fully functional, route-table driven):
//    - "exclude" mode: listed networks bypass the tunnel by pinning a route
//      for them to the original physical default gateway.
//    - "include" mode: only listed networks are routed into the tunnel; this is
//      applied by rewriting WireGuard AllowedIPs (see applyToWireGuardConfig).
//
// 2. App based (route rewriting for WireGuard AllowedIPs + a stored exclusion
//    list surfaced to the user). True per-process tunneling on Windows needs a
//    WFP callout driver; here we expose the rule set and apply what the route
//    table allows, and clearly report scope to the UI.

async function getDefaultGateway() {
  try {
    // Parse `route print 0.0.0.0` for the lowest-metric default route gateway.
    const { stdout } = await execFileP('route', ['print', '0.0.0.0']);
    const rows = stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => /^0\.0\.0\.0\s+0\.0\.0\.0\s+/.test(l));
    if (!rows.length) return null;
    // Choose the row with the smallest metric.
    let best = null;
    for (const r of rows) {
      const cols = r.split(/\s+/);
      const gw = cols[2];
      const metric = Number(cols[4]) || 9999;
      if (gw && gw !== 'On-link' && (!best || metric < best.metric)) {
        best = { gateway: gw, metric };
      }
    }
    return best ? best.gateway : null;
  } catch {
    return null;
  }
}

// Rewrite a WireGuard config's AllowedIPs to implement include/exclude.
function applyToWireGuardConfig(configText, split) {
  if (!split || split.mode === 'off') return configText;
  const ips = (split.ips || []).map((x) => x.trim()).filter(Boolean);
  if (!ips.length) return configText;

  if (split.mode === 'include') {
    // Only the listed networks go through the tunnel.
    return configText.replace(/^(\s*AllowedIPs\s*=).*$/gim, `$1 ${ips.join(', ')}`);
  }

  if (split.mode === 'exclude') {
    // Route everything except the listed networks. We compute the complement
    // of the excluded CIDRs over 0.0.0.0/0 using the well-known WireGuard
    // subtraction trick is complex; instead we keep AllowedIPs = 0.0.0.0/0
    // and pin explicit bypass routes for the excluded networks at runtime
    // (see addExcludeRoutes). So config is unchanged here.
    return configText;
  }
  return configText;
}

// For "exclude" mode: pin routes so the listed networks use the physical
// gateway instead of the tunnel. Returns the list applied so they can be undone.
async function addExcludeRoutes(split, { onLog, gateway } = {}) {
  if (!split || split.mode !== 'exclude') return [];
  const ips = (split.ips || []).map((x) => x.trim()).filter(Boolean);
  if (!ips.length) return [];
  const gw = gateway || await getDefaultGateway();
  if (!gw) {
    onLog?.('Split-tunnel: could not determine physical gateway; exclude routes skipped.');
    return [];
  }
  const applied = [];
  for (const cidr of ips) {
    const [net, prefix] = cidr.includes('/') ? cidr.split('/') : [cidr, '32'];
    const mask = prefixToMask(Number(prefix));
    try {
      await execFileP('route', ['add', net, 'mask', mask, gw, 'metric', '1']);
      applied.push({ net, mask, gateway: gw });
      onLog?.(`Split-tunnel: ${cidr} bypasses VPN via ${gw}.`);
    } catch (e) {
      await removeExcludeRoutes(applied, { onLog });
      throw new Error(`Could not add route for ${cidr}: ${e.message}`);
    }
  }
  return applied;
}

async function removeExcludeRoutes(applied, { onLog } = {}) {
  for (const { net, mask, gateway } of applied || []) {
    try {
      await execFileP('route', ['delete', net, 'mask', mask, ...(gateway ? [gateway] : [])]);
    } catch {
      /* route may already be gone */
    }
  }
  if (applied && applied.length) onLog?.('Split-tunnel: bypass routes removed.');
}

function prefixToMask(prefix) {
  const p = Number(prefix);
  if (!Number.isInteger(p) || p < 0 || p > 32) throw new Error('Invalid IPv4 prefix');
  const mask = p === 0 ? 0 : (0xffffffff << (32 - p)) >>> 0;
  return [24, 16, 8, 0].map((s) => (mask >>> s) & 0xff).join('.');
}

module.exports = {
  prefixToMask,
  getDefaultGateway,
  applyToWireGuardConfig,
  addExcludeRoutes,
  removeExcludeRoutes,
};
