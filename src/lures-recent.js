// Iscas para produtos com falhas exploradas entre 25/nov e 23/dez de 2026,
// segundo o catálogo KEV da CISA (https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
// Só imitam a "cara" do produto: nenhuma falha existe aqui de verdade.

const HTML = "text/html; charset=utf-8";
const TEXT = "text/plain; charset=utf-8";
const JSON_TYPE = "application/json; charset=utf-8";
const XML = "application/xml; charset=utf-8";
const ASPNET = { "x-powered-by": "ASP.NET", "x-aspnet-version": "4.0.30319" };
const OWA = { ...ASPNET, "x-owa-version": "15.2.1544.4" };
const SHAREPOINT = { ...ASPNET, microsoftsharepointteamservices: "16.0.0.10417" };

export const ASPNET_ERROR = {
  status: 500, type: HTML, headers: ASPNET,
  body: `<!DOCTYPE html><html><head><title>Runtime Error</title></head><body bgcolor="white"><h1>Server Error in '/' Application.</h1><hr><h2><i>Runtime Error</i></h2>
<p><b>Description:</b> An application error occurred on the server. The current custom error settings for this application prevent the details of the application error from being viewed remotely.</p>
<hr><b>Version Information:</b> Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4110.0</body></html>`,
};

// Página de texto simples com os "sistemas" da empresa, ligada no rodapé da loja.
const SYSTEMS = `BRAZIL SHOP - INVENTARIO DE SISTEMAS (uso interno)
Atualizado: 30/11/2026                     TODO: tirar esta pagina do ar

SISTEMA             CAMINHO                        VERSAO                 STATUS
------------------- ------------------------------ ---------------------- ----------------
Loja (WordPress)    /wp-login.php                  6.8.3 / PHP 8.2.12     patch pendente
Banco de dados      /phpmyadmin/                   5.2.1 / MySQL 8.0.35   ok
Portal legado       /default.aspx                  IIS 10 / ASP.NET 4.8   patch pendente
Email               /owa/                          Exchange 2019          patch pendente
Intranet            /_layouts/15/start.aspx        SharePoint 2019        patch pendente
Blog antigo         /mt/mt.cgi                     Movable Type 7         desativar
Site institucional  /drupal/                       Drupal 10              migrar
Mapas de entrega    /geoserver/web/                GeoServer 2.25         ok
CI/CD               /teamcity/login.html           TeamCity 2025.11       patch pendente
Monitoramento       /grafana/login                 Grafana 11.6.0         ok
Deploy              /argocd/                       Argo CD 2.11.0         ok
VPN                 /remote/login                  -                      ok
API                 /swagger.json                  2.14.3                 debug ligado
Backups             /backup/                       diario 03:00           ok
Logs                /wp-content/debug.log          -                      ok
`;

/** Recebe os ajudantes de lures.js e devolve as respostas por caminho e os logins falsos. */
export function recentLures({ ok, err, json, login }) {
  const aspx = (title, action, extra = ASPNET) => ({
    ...ok(login(title, action, "username", "password", false).replace("<h2>", '<input type="hidden" name="__VIEWSTATE" value="/wEPDwUKMTY1NDU2MTA1MmRk"><input type="hidden" name="__VIEWSTATEGENERATOR" value="CA0B0334"><h2>'), HTML),
    headers: extra,
  });
  const denied = (headers = {}) => err(401, '{"error":"unauthorized"}', JSON_TYPE, headers);
  const redirect = (location, headers = {}) => err(302, "", TEXT, { location, ...headers });

  const files = [
    [["/sistemas", "/sistemas.txt"], ok(SYSTEMS)],

    // IIS e ASP.NET (CVE-2026-142748 "NemesIIS", CVE-2026-105519)
    [["/default.aspx", "/login.aspx", "/index.aspx", "/auth.aspx"], aspx("Portal do fornecedor", "/default.aspx")],
    [["/iisstart.htm"], { ...ok("<!DOCTYPE html><html><head><title>IIS Windows Server</title></head><body><h1>Internet Information Services</h1></body></html>", HTML), headers: ASPNET }],
    [["/aspnet_client", "/web.config", "/bin", "/app_data"], err(403, "<h2>403 - Forbidden: Access is denied.</h2>", HTML, ASPNET)],
    [["/trace.axd", "/elmah.axd"], err(403, "<h2>403 - Forbidden: Access is denied.</h2>", HTML, ASPNET)],

    // Exchange e SharePoint (mesma base ASP.NET; Exchange também CVE-2026-145693)
    [["/owa", "/ecp"], redirect("/owa/auth/logon.aspx", OWA)],
    [["/owa/auth/logon.aspx", "/owa/auth.owa"], aspx("Outlook", "/owa/auth.owa", OWA)],
    [["/autodiscover/autodiscover.xml", "/autodiscover/autodiscover.json", "/ews/exchange.asmx"], err(401, "", TEXT, { ...OWA, "www-authenticate": 'Basic realm="Exchange"' })],
    [["/_layouts/15/start.aspx", "/_layouts/15/authenticate.aspx", "/_layouts/15/toolpane.aspx", "/_layouts/15/signout.aspx"], aspx("Intranet", "/_layouts/15/authenticate.aspx", SHAREPOINT)],
    [["/_api/web", "/_vti_bin/client.svc"], err(401, "", TEXT, SHAREPOINT)],

    // Drupal: instalador exposto (CVE-2026-136716) e JSON:API (CVE-2026-154269)
    [["/drupal"], { ...ok("<!DOCTYPE html><html><head><meta name=\"Generator\" content=\"Drupal 10 (https://www.drupal.org)\"><title>Institucional</title></head><body><h1>Institucional</h1><a href=\"/drupal/user/login\">Entrar</a></body></html>", HTML), headers: { "x-generator": "Drupal 10 (https://www.drupal.org)" } }],
    [["/core/install.php", "/drupal/core/install.php"], ok("<!DOCTYPE html><html><head><title>Choose language | Drupal</title></head><body><h1>Drupal</h1><h2>Choose language</h2><form method=\"post\"><select name=\"langcode\"><option value=\"pt-br\">Português</option><option value=\"en\">English</option></select><button name=\"op\">Save and continue</button></form></body></html>", HTML)],
    [["/jsonapi", "/drupal/jsonapi"], ok(json({ jsonapi: { version: "1.0" }, data: [], links: { "node--page": { href: "/jsonapi/node/page" }, "user--user": { href: "/jsonapi/user/user" } } }), "application/vnd.api+json")],
    [["/jsonapi/user/user", "/drupal/jsonapi/user/user"], ok(json({ jsonapi: { version: "1.0" }, data: [{ type: "user--user", id: "00000000-0000-4000-8000-000000000001", attributes: { display_name: "admin" } }] }), "application/vnd.api+json")],

    // Movable Type (CVE-2026-125615, CVE-2026-144980)
    [["/mt/mt-wizard.cgi", "/cgi-bin/mt/mt-wizard.cgi", "/mt-wizard.cgi"], ok("<!DOCTYPE html><html><head><title>Movable Type Configuration Wizard</title></head><body><h1>Configuration Wizard</h1><form method=\"post\"><input type=\"hidden\" name=\"__mode\" value=\"next_step\"><button>Begin</button></form></body></html>", HTML)],
    [["/mt/mt-data-api.cgi", "/cgi-bin/mt/mt-data-api.cgi", "/mt/mt-data-api.cgi/v4/sites"], ok('{"totalResults":1,"items":[{"id":1,"name":"Blog"}]}', JSON_TYPE)],

    // GeoServer (CVE-2026-120705, CVE-2026-129243)
    [["/geoserver"], redirect("/geoserver/web/")],
    [["/geoserver/ows", "/geoserver/wms", "/geoserver/wfs"], ok('<?xml version="1.0" encoding="UTF-8"?>\n<WMS_Capabilities version="1.3.0"><Service><Name>WMS</Name><Title>GeoServer Web Map Service</Title></Service></WMS_Capabilities>\n', XML)],
    [["/geoserver/rest", "/geoserver/rest/about/version.xml"], err(401, "", TEXT, { "www-authenticate": 'Basic realm="GeoServer Realm"' })],

    // TeamCity (CVE-2026-136858), Argo CD (CVE-2024-37152), Grafana (CVE-2025-4123)
    [["/teamcity"], redirect("/teamcity/login.html")],
    [["/app/rest/server", "/teamcity/app/rest/server", "/app/rest/users"], err(401, "Authentication required", TEXT, { "www-authenticate": 'Basic realm="TeamCity"' })],
    [["/api/v1/settings", "/argocd/api/v1/settings"], ok('{"appLabelKey":"app.kubernetes.io/instance","passwordPattern":"^.{8,32}$","userLoginsDisabled":false}', JSON_TYPE)],
    [["/api/health", "/grafana/api/health"], ok('{"commit":"d2fdff9ee5","database":"ok","version":"11.6.0"}', JSON_TYPE)],

    // Vite em modo de desenvolvimento (CVE-2026-140097)
    [["/@vite/client"], ok('import "/node_modules/vite/dist/client/env.mjs";\nconsole.debug("[vite] connecting...");\n', "text/javascript")],

    // BIG-IP, VPNs e firewalls (CVE-2026-145717, CVE-2026-142383, CVE-2026-147577, CVE-2026-131524, CVE-2026-0342)
    [["/mgmt/tm/util/bash", "/mgmt/tm/sys", "/mgmt/shared/authn/login"], err(401, '{"code":401,"message":"Authorization failed: no user authentication header or token detected.","restOperationId":6611,"kind":":resterrorresponse"}', JSON_TYPE, { "www-authenticate": "X-Auth-Token" })],
    [["/jsonrpc", "/api/v2.0/cmdb/system/admin"], denied()],

    // SAP NetWeaver (CVE-2026-120017)
    [["/sap/public/info"], ok("<?xml version=\"1.0\"?><rfc:RFC_SYSTEM_INFO.Response xmlns:rfc=\"urn:sap-com:document:sap:rfc:functions\"><RFCSI><RFCSYSID>PRD</RFCSYSID><RFCDBSYS>HDB</RFCDBSYS><RFCSAPRL>756</RFCSAPRL></RFCSI></rfc:RFC_SYSTEM_INFO.Response>", XML)],
  ];

  const logins = [
    ["/teamcity/login.html", ["Log in to TeamCity", "/teamcity/login.html", "username", "password"]],
    ["/grafana/login", ["Grafana", "/grafana/login", "user", "password"]],
    ["/argocd", ["Argo CD", "/argocd/", "username", "password"]],
    ["/geoserver/web", ["GeoServer: Welcome", "/geoserver/web/", "username", "password"]],
    ["/drupal/user/login", ["Entrar | Institucional", "/drupal/user/login", "name", "pass"]],
    ["/mt/mt.cgi", ["Movable Type", "/mt/mt.cgi", "username", "password"]],
    ["/remote/login", ["Acesso VPN", "/remote/logincheck", "username", "credential"]],
    ["/remote/logincheck", ["Acesso VPN", "/remote/logincheck", "username", "credential"]],
    ["/global-protect/login.esp", ["GlobalProtect Portal", "/global-protect/login.esp", "user", "passwd"]],
    ["/+cscoe+/logon.html", ["SSL VPN Service", "/+CSCOE+/logon.html", "username", "password"]],
    ["/tmui/login.jsp", ["BIG-IP", "/tmui/login.jsp", "username", "passwd"]],
    ["/cgi-mod/index.cgi", ["Email Security Gateway", "/cgi-mod/index.cgi", "user", "password"]],
    ["/portal", ["MiCollab", "/portal/", "username", "password"]],
    ["/awcuser", ["MiCollab AWV", "/awcuser/", "username", "password"]],
    ["/login.do", ["Log in | ServiceNow", "/login.do", "user_name", "user_password"]],
    ["/sap/bc/gui/sap/its/webgui", ["Logon - SAP Web Application Server", "/sap/bc/gui/sap/its/webgui", "sap-user", "sap-password"]],
  ];
  return { files, logins };
}
