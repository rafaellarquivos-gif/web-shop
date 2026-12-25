// Protege o painel com HTTP Basic Auth (não existe no projeto original).
// A senha vem do secret DASHBOARD_PASSWORD. Sem ele, o painel fica fechado.

export function isDashboardRequest(url, cfg) {
  if (cfg.dashboardHosts.includes(url.hostname.toLowerCase())) return true;
  return Boolean(cfg.dashboardPath) && (url.pathname === cfg.dashboardPath || url.pathname.startsWith(cfg.dashboardPath + "/"));
}

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

// Compara os hashes por inteiro, para o tempo de resposta não revelar a senha.
async function sameText(a, b) {
  const [x, y] = await Promise.all([sha256(a), sha256(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

function deny(status, text, extra = {}) {
  return new Response(text, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", ...extra } });
}

/** Devolve null quando o acesso é permitido, ou a resposta de recusa. */
export async function checkDashboardAuth(request, env) {
  if (!env.DASHBOARD_PASSWORD) return deny(503, "Painel fechado: configure o secret DASHBOARD_PASSWORD no Worker.");
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(request.headers.get("authorization") || "");
  if (match) {
    try {
      const bytes = Uint8Array.from(atob(match[1]), (c) => c.charCodeAt(0));
      if (await sameText(new TextDecoder().decode(bytes), `admin:${env.DASHBOARD_PASSWORD}`)) return null;
    } catch {
      // base64 inválido: recusa abaixo
    }
  }
  return deny(401, "Login necessário.", { "www-authenticate": 'Basic realm="Restricted", charset="UTF-8"' });
}

/** O painel é privado: nada em cache partilhado nem acessível por outros sites. */
export function makePrivate(response) {
  const out = new Response(response.body, response);
  out.headers.set("cache-control", "private, no-store");
  out.headers.set("x-robots-tag", "noindex, nofollow");
  out.headers.delete("access-control-allow-origin");
  return out;
}
