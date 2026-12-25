// Cloudflare Workers entry point.

import { handle, maintenance } from "./app.js";
import { loadConfig } from "./config.js";
import { checkDashboardAuth, isDashboardRequest, makePrivate } from "./auth.js";

export default {
  async fetch(request, env, ctx) {
    const isDashboard = isDashboardRequest(new URL(request.url), loadConfig(env));
    if (isDashboard) {
      const denied = await checkDashboardAuth(request, env);
      if (denied) return denied;
    }
    const cf = request.cf || {};
    const client = {
      ip: request.headers.get("cf-connecting-ip") || "",
      country: cf.country || request.headers.get("cf-ipcountry") || null,
      asn: cf.asn || null,
      asOrg: cf.asOrganization || null,
      proto: cf.httpProtocol || null,
      tls: cf.tlsVersion || null,
    };
    const response = await handle(request, env, ctx, client, env.ASSETS);
    return isDashboard ? makePrivate(response) : response;
  },

  async scheduled(_event, env, ctx) {
    if (env.DB) ctx.waitUntil(maintenance(env.DB, loadConfig(env), Date.now()));
  },
};
