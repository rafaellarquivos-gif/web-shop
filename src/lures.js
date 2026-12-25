// Iscas: arquivos vazados, painéis, APIs e erros falsos.
// Regras: nada é executado, nada do pedido é repetido na resposta, nenhum dado é real.
// As "credenciais" são geradas aqui: têm o formato certo, mas não existem em lado nenhum.

import { safeDecode } from "./classify.js";
import { ASPNET_ERROR, recentLures } from "./lures-recent.js";

const HTML = "text/html; charset=utf-8";
const TEXT = "text/plain; charset=utf-8";
const JSON_TYPE = "application/json; charset=utf-8";
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

// Texto pseudoaleatório, sempre igual para o mesmo nome.
function fake(label, length, alphabet = ALNUM) {
  let h = 2166136261;
  for (const c of label) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
  let out = "";
  for (let i = 0; i < length; i++) {
    h = (Math.imul(h, 1664525) + 1013904223) >>> 0;
    out += alphabet[Math.floor((h / 4294967296) * alphabet.length)];
  }
  return out;
}

const DB_PASS = `Lj#${fake("db", 14)}`;
const REDIS_PASS = fake("redis", 24);
const MAIL_PASS = fake("mail", 20);
// IDs reais da AWS nunca têm 0, 1, 8 ou 9: o "9" final garante que este não é de ninguém.
export const AWS_ID = "AKIA" + fake("aws-id", 15, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") + "9";
const AWS_SECRET = fake("aws-secret", 40, ALNUM + "/+");
const PAY_SECRET = "sk_" + "live_" + fake("pay", 24);
const APP_KEY = "base64:" + fake("app", 43, ALNUM + "/+") + "=";
const JWT_SECRET = fake("jwt", 48);
const WP_HASH = "$P$B" + fake("wp-hash", 30, ALNUM + "./");

const ENV_FILE = `APP_NAME="Brazil Shop"
APP_ENV=production
APP_KEY=${APP_KEY}
APP_DEBUG=true
APP_URL=http://app-01.internal

LOG_CHANNEL=stack
LOG_LEVEL=debug

DB_CONNECTION=mysql
DB_HOST=db-prod-01.internal
DB_PORT=3306
DB_DATABASE=brazilshop_prod
DB_USERNAME=shop_app
DB_PASSWORD="${DB_PASS}"

CACHE_DRIVER=redis
QUEUE_CONNECTION=redis
SESSION_DRIVER=redis
REDIS_HOST=redis-01.internal
REDIS_PASSWORD=${REDIS_PASS}
REDIS_PORT=6379

MAIL_MAILER=smtp
MAIL_HOST=smtp.internal
MAIL_PORT=587
MAIL_USERNAME=loja
MAIL_PASSWORD=${MAIL_PASS}
MAIL_ENCRYPTION=tls

AWS_ACCESS_KEY_ID=${AWS_ID}
AWS_SECRET_ACCESS_KEY=${AWS_SECRET}
AWS_DEFAULT_REGION=sa-east-1
AWS_BUCKET=brazilshop-prod-backups

STRIPE_SECRET=${PAY_SECRET}
JWT_SECRET=${JWT_SECRET}

# TODO: remover depois da migracao
ADMIN_URL=/painel/
ADMIN_USER=admin
ADMIN_PASSWORD=${fake("admin", 12)}
`;

const WP_CONFIG = `<?php
define( 'DB_NAME', 'brazilshop_wp' );
define( 'DB_USER', 'shop_wp' );
define( 'DB_PASSWORD', '${DB_PASS}' );
define( 'DB_HOST', 'db-prod-01.internal' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

define( 'AUTH_KEY',        '${fake("k1", 64)}' );
define( 'SECURE_AUTH_KEY', '${fake("k2", 64)}' );
define( 'LOGGED_IN_KEY',   '${fake("k3", 64)}' );
define( 'NONCE_KEY',       '${fake("k4", 64)}' );

$table_prefix = 'wp_';
define( 'WP_DEBUG', true );
define( 'WP_DEBUG_LOG', true );

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
`;

const SQL_DUMP = `-- MySQL dump 10.13  Distrib 8.0.35, for Linux (x86_64)
-- Host: db-prod-01.internal    Database: brazilshop_wp
-- ------------------------------------------------------
/*!40101 SET NAMES utf8mb4 */;

DROP TABLE IF EXISTS \`wp_users\`;
CREATE TABLE \`wp_users\` (
  \`ID\` bigint unsigned NOT NULL AUTO_INCREMENT,
  \`user_login\` varchar(60) NOT NULL DEFAULT '',
  \`user_pass\` varchar(255) NOT NULL DEFAULT '',
  \`user_email\` varchar(100) NOT NULL DEFAULT '',
  \`user_registered\` datetime NOT NULL,
  PRIMARY KEY (\`ID\`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO \`wp_users\` VALUES
(1,'admin','${WP_HASH}','admin@loja.internal','2024-02-11 13:02:44'),
(2,'editor','$P$B${fake("wp-hash2", 30, ALNUM + "./")}','editor@loja.internal','2024-03-05 09:41:10');

DROP TABLE IF EXISTS \`wp_options\`;
CREATE TABLE \`wp_options\` (
  \`option_id\` bigint unsigned NOT NULL AUTO_INCREMENT,
  \`option_name\` varchar(191) NOT NULL DEFAULT '',
  \`option_value\` longtext NOT NULL,
  PRIMARY KEY (\`option_id\`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO \`wp_options\` VALUES (1,'blogname','Brazil Shop'),(2,'template','storefront'),(3,'woocommerce_version','8.2.1');
-- Dump completed on 2026-11-30  3:00:07
`;

const GIT_CONFIG = `[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = http://deploy:${fake("git", 20)}@git.internal/ecommerce/brazil-shop.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
`;

const AWS_CREDENTIALS = `[default]
aws_access_key_id = ${AWS_ID}
aws_secret_access_key = ${AWS_SECRET}
region = sa-east-1
`;

const COMPOSE = `version: "3.8"
services:
  web:
    image: registry.internal/brazil-shop/web:2.14.3
    ports: ["80:80"]
    env_file: .env
  db:
    image: mysql:8.0.35
    environment:
      MYSQL_DATABASE: brazilshop_prod
      MYSQL_USER: shop_app
      MYSQL_PASSWORD: "${DB_PASS}"
  redis:
    image: redis:6.2
    command: redis-server --requirepass ${REDIS_PASS}
`;

const PROPERTIES = `spring.application.name=shop-api
spring.datasource.url=jdbc:mysql://db-prod-01.internal:3306/brazilshop_prod
spring.datasource.username=shop_app
spring.datasource.password=${DB_PASS}
management.endpoints.web.exposure.include=*
jwt.secret=${JWT_SECRET}
`;

const json = (value) => JSON.stringify(value, null, 2);

const CONFIG_JSON = json({
  env: "production",
  database: { host: "db-prod-01.internal", port: 3306, name: "brazilshop_prod", user: "shop_app", password: DB_PASS },
  redis: { host: "redis-01.internal", password: REDIS_PASS },
  aws: { accessKeyId: AWS_ID, secretAccessKey: AWS_SECRET, region: "sa-east-1" },
  jwtSecret: JWT_SECRET,
});

const TFSTATE = json({
  version: 4, terraform_version: "1.5.7", serial: 87, outputs: {},
  resources: [{
    mode: "managed", type: "aws_db_instance", name: "prod", provider: 'provider["registry.terraform.io/hashicorp/aws"]',
    instances: [{ schema_version: 1, attributes: { address: "db-prod-01.internal", engine: "mysql", engine_version: "8.0.35", username: "shop_app", password: DB_PASS, publicly_accessible: false } }],
  }],
});

const SFTP = json({ name: "producao", host: "app-01.internal", protocol: "sftp", port: 22, username: "deploy", password: fake("sftp", 16), remotePath: "/var/www/html" });

const PRIVATE_KEY = ["-----BEGIN " + "RSA PRIVATE KEY-----", ...Array.from({ length: 24 }, (_, i) => fake(`rsa${i}`, 64, ALNUM + "/+")), fake("rsa-end", 42) + "==", "-----END " + "RSA PRIVATE KEY-----", ""].join("\n");

const DEBUG_LOG = `[30-Nov-2026 02:58:41 UTC] PHP Warning:  Undefined array key "cupom" in /var/www/html/wp-content/plugins/loja-custom/cupom.php on line 88
[30-Nov-2026 03:00:07 UTC] Backup salvo em /var/www/html/backup/db_backup.sql
[30-Nov-2026 03:12:19 UTC] PHP Fatal error:  Uncaught mysqli_sql_exception: Access denied for user 'shop_wp'@'10.0.3.21' (using password: YES) in /var/www/html/wp-includes/class-wpdb.php:1988
Stack trace:
#0 /var/www/html/wp-includes/class-wpdb.php(1988): mysqli_real_connect()
#1 /var/www/html/wp-content/plugins/loja-custom/db.php(23): wpdb->db_connect()
#2 {main}
  thrown in /var/www/html/wp-includes/class-wpdb.php on line 1988
`;

const LARAVEL_LOG = `[2026-11-30 03:12:19] production.ERROR: SQLSTATE[HY000] [1045] Access denied for user 'shop_app'@'10.0.3.21' (using password: YES) {"exception":"[object] (Illuminate\\\\Database\\\\QueryException(code: 1045) at /var/www/app/vendor/laravel/framework/src/Illuminate/Database/Connection.php:760)
[stacktrace]
#0 /var/www/app/app/Http/Controllers/PedidoController.php(57): Illuminate\\\\Database\\\\Connection->run()
#1 {main}
"}
`;

const PASSWD = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
sshd:x:105:65534::/run/sshd:/usr/sbin/nologin
mysql:x:107:112:MySQL Server,,,:/nonexistent:/bin/false
deploy:x:1000:1000:deploy:/home/deploy:/bin/bash
`;

const WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n";

const PHPINFO = `<!DOCTYPE html><html><head><title>PHP 8.2.12 - phpinfo()</title><meta name="robots" content="noindex,nofollow">
<style>body{font-family:sans-serif;color:#222}table{border-collapse:collapse;width:934px;margin:1em auto}td,th{border:1px solid #666;padding:4px 5px;font-size:75%}.e{background:#ccf;width:300px;font-weight:bold}.v{background:#ddd}h1,h2{text-align:center}</style></head><body>
<h1>PHP Version 8.2.12</h1><table>
<tr><td class="e">System</td><td class="v">Linux app-01 5.15.0-88-generic x86_64</td></tr>
<tr><td class="e">Server API</td><td class="v">FPM/FastCGI</td></tr>
<tr><td class="e">Loaded Configuration File</td><td class="v">/etc/php/8.2/fpm/php.ini</td></tr>
<tr><td class="e">allow_url_include</td><td class="v">On</td></tr>
<tr><td class="e">disable_functions</td><td class="v"><i>no value</i></td></tr>
<tr><td class="e">DOCUMENT_ROOT</td><td class="v">/var/www/html</td></tr></table>
<h2>Environment</h2><table>
<tr><td class="e">DB_HOST</td><td class="v">db-prod-01.internal</td></tr>
<tr><td class="e">DB_USERNAME</td><td class="v">shop_app</td></tr>
<tr><td class="e">DB_PASSWORD</td><td class="v">${DB_PASS}</td></tr></table></body></html>`;

const listing = (path, rows) => `<!DOCTYPE html><html><head><title>Index of ${path}</title><meta name="robots" content="noindex,nofollow"></head><body>
<h1>Index of ${path}</h1><hr><pre><a href="../">../</a>
${rows.map(([name, date, size]) => `<a href="${path}${name}">${name}</a>${" ".repeat(Math.max(1, 40 - name.length))}${date}  ${size}`).join("\n")}
</pre><hr></body></html>`;

const BACKUPS = listing("/backup/", [["db_backup.sql", "30-Nov-2026 03:00", "1.4K"], ["site_full.tar.gz", "30-Nov-2026 03:04", "412M"], ["wp-config.php.bak", "11-Feb-2026 13:07", "1.1K"]]);
const UPLOADS = listing("/wp-content/uploads/", [["2025/", "31-Dec-2025 23:10", "-"], ["2026/", "01-Nov-2026 00:02", "-"], ["woocommerce_uploads/", "11-Feb-2026 13:20", "-"]]);

const errorPage = (status, title) => `<html>\r\n<head><title>${status} ${title}</title></head>\r\n<body>\r\n<center><h1>${status} ${title}</h1></center>\r\n<hr><center>nginx/1.18.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n`;

const SQL_ERROR = `<br />
<b>Fatal error</b>:  Uncaught mysqli_sql_exception: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1 in /var/www/html/produto.php:42
Stack trace:
#0 /var/www/html/produto.php(42): mysqli-&gt;query('SELECT * FROM p...')
#1 {main}
  thrown in <b>/var/www/html/produto.php</b> on line <b>42</b><br />
`;

function login(title, action, user, pass, failed) {
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><meta name="viewport" content="width=device-width"><title>${title}</title>
<style>body{font-family:sans-serif;background:#eef1f5;color:#223}form{width:300px;margin:10vh auto;background:#fff;border:1px solid #ccd;border-radius:6px;padding:24px}label{display:block;margin-top:12px}input{width:100%;box-sizing:border-box;padding:8px}button{margin-top:16px;padding:10px 18px;background:#1c4f8f;color:#fff;border:0;border-radius:4px}.err{color:#b00020}</style></head>
<body><form method="post" action="${action}"><h2>${title}</h2>${failed ? '<p class="err">Usuário ou senha inválidos.</p>' : ""}
<label>Usuário<input type="text" name="${user}" autocomplete="off"></label><label>Senha<input type="password" name="${pass}" autocomplete="off"></label><button type="submit">Entrar</button></form></body></html>`;
}

const UPLOAD = (sent) => `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>Upload</title></head><body><h3>Upload de imagens</h3>${sent ? "<p>Erro: falha ao mover o arquivo para /var/www/html/uploads/</p>" : ""}<form method="post" action="/upload.php" enctype="multipart/form-data"><input type="file" name="arquivo"><input type="submit" value="Enviar"></form></body></html>`;

const SWAGGER = json({
  openapi: "3.0.1", info: { title: "Brazil Shop API", version: "2.14.3" },
  paths: {
    "/api/login": { post: { summary: "Autenticação", responses: { 200: { description: "OK" }, 401: { description: "Não autorizado" } } } },
    "/api/v1/users": { get: { summary: "Lista usuários", responses: { 200: { description: "OK" } } } },
    "/api/v1/orders": { get: { summary: "Lista pedidos", responses: { 200: { description: "OK" } } } },
    "/api/v1/admin/export": { get: { summary: "Exporta a base (interno)", responses: { 200: { description: "OK" } } } },
  },
});

const ACTUATOR = json({ _links: Object.fromEntries(["self", "health", "env", "info", "mappings", "heapdump"].map((n) => [n, { href: n === "self" ? "/actuator" : `/actuator/${n}`, templated: false }])) });
const ACTUATOR_ENV = json({ activeProfiles: ["prod"], propertySources: [{ name: "applicationConfig", properties: { "spring.datasource.url": { value: "jdbc:mysql://db-prod-01.internal:3306/brazilshop_prod" }, "spring.datasource.username": { value: "shop_app" }, "spring.datasource.password": { value: "******" } } }] });

const plugin = (name, version) => `=== ${name} ===\nRequires at least: 5.0\nTested up to: 6.8\nStable tag: ${version}\nLicense: GPLv3\n`;

const ok = (body, type = TEXT) => ({ status: 200, body, type });
const err = (status, body, type = TEXT, headers = {}) => ({ status, body, type, headers });

// Caminho exato (minúsculas, sem barra final) -> resposta.
const FILES = new Map();
const add = (paths, response) => paths.forEach((p) => FILES.set(p, response));

add(["/wp-config.php.bak", "/wp-config.php.old", "/wp-config.php.save", "/wp-config.php.orig", "/wp-config.php.txt", "/wp-config.php~", "/wp-config.bak", "/wp-config.txt", "/wp-config.old", "/.wp-config.php.swp", "/backup/wp-config.php.bak"], ok(WP_CONFIG));
add(["/wp-config.php", "/config.php", "/wp-cron.php"], ok("", HTML));
add(["/backup.sql", "/dump.sql", "/database.sql", "/db.sql", "/db_backup.sql", "/mysql.sql", "/backup/db_backup.sql", "/backup/backup.sql"], ok(SQL_DUMP));
add(["/backup.zip", "/backup.tar.gz", "/site.zip", "/www.zip", "/backup/site_full.tar.gz"], err(403, errorPage(403, "Forbidden"), HTML));
add(["/backup", "/backups"], ok(BACKUPS, HTML));
add(["/wp-content/uploads"], ok(UPLOADS, HTML));
add(["/.git/config"], ok(GIT_CONFIG));
add(["/.git/head"], ok("ref: refs/heads/main\n"));
add(["/.git/logs/head"], ok(`${"0".repeat(40)} ${fake("commit", 40, "0123456789abcdef")} deploy <deploy@app-01.internal> 1764471600 -0300\tcommit: remove credenciais do .env\n`));
add(["/.git", "/.htaccess", "/.htpasswd", "/.ssh", "/.svn"], err(403, errorPage(403, "Forbidden"), HTML));
add(["/.aws/credentials", "/.aws/config", "/root/.aws/credentials", "/home/ubuntu/.aws/credentials"], ok(AWS_CREDENTIALS));
add(["/id_rsa", "/.ssh/id_rsa", "/server.key", "/private.key", "/key.pem"], ok(PRIVATE_KEY));
add(["/docker-compose.yml", "/docker-compose.yaml", "/docker-compose.prod.yml"], ok(COMPOSE));
add(["/application.properties", "/config/application.properties"], ok(PROPERTIES));
add(["/config.json", "/secrets.json", "/credentials.json", "/appsettings.json", "/env.json", "/api/config"], ok(CONFIG_JSON, JSON_TYPE));
add(["/terraform.tfstate"], ok(TFSTATE, JSON_TYPE));
add(["/.vscode/sftp.json", "/sftp-config.json"], ok(SFTP, JSON_TYPE));
add(["/debug.log", "/error.log", "/error_log", "/wp-content/debug.log"], ok(DEBUG_LOG));
add(["/storage/logs/laravel.log", "/laravel.log"], ok(LARAVEL_LOG));
add(["/phpinfo.php", "/info.php", "/phpinfo", "/_profiler/phpinfo", "/i.php"], ok(PHPINFO, HTML));
add(["/wp-json"], ok(json({ name: "Brazil Shop", description: "Loja online", namespaces: ["oembed/1.0", "wp/v2", "wc/v3", "wc/store/v1"] }), JSON_TYPE));
add(["/wp-content/plugins/woocommerce/readme.txt"], ok(plugin("WooCommerce", "8.2.1")));
add(["/wp-content/plugins/wp-file-manager/readme.txt"], ok(plugin("File Manager", "6.0")));
add(["/wp-content/plugins/everest-forms-pro/readme.txt"], ok(plugin("Everest Forms Pro", "1.9.12")));
add(["/wp-content/plugins/elementor/readme.txt"], ok(plugin("Elementor", "3.6.0")));
add(["/swagger.json", "/openapi.json", "/api-docs", "/v2/api-docs", "/v3/api-docs", "/api/swagger.json", "/swagger/v1/swagger.json"], ok(SWAGGER, JSON_TYPE));
add(["/actuator"], ok(ACTUATOR, JSON_TYPE));
add(["/actuator/health"], ok('{"status":"UP"}', JSON_TYPE));
add(["/actuator/env"], ok(ACTUATOR_ENV, JSON_TYPE));
add(["/actuator/heapdump"], err(500, '{"status":500,"error":"Internal Server Error","path":"/actuator/heapdump"}', JSON_TYPE));
add(["/_ignition/health-check"], ok('{"can_execute_commands":true}', JSON_TYPE));
add(["/_ignition/execute-solution"], err(500, '{"message":"Server Error"}', JSON_TYPE));
add(["/containers/json", "/v1.24/containers/json"], ok(json([{ Id: fake("container", 64, "0123456789abcdef"), Names: ["/brazil-shop-web-1"], Image: "registry.internal/brazil-shop/web:2.14.3", State: "running", Status: "Up 9 days" }]), JSON_TYPE));
add(["/api/v1/secrets", "/api/v1/pods", "/api/v1/namespaces"], err(403, json({ kind: "Status", apiVersion: "v1", status: "Failure", message: 'User "system:anonymous" cannot list resource at the cluster scope', reason: "Forbidden", code: 403 }), JSON_TYPE));
add(["/_cat/indices"], ok("yellow open pedidos  1 1 18422 12 24.1mb 24.1mb\nyellow open produtos 1 1  1310  3  2.2mb  2.2mb\n"));
add(["/graphql", "/api/graphql"], err(400, '{"errors":[{"message":"Must provide query string."}]}', JSON_TYPE));
add(["/server-status"], err(403, errorPage(403, "Forbidden"), HTML));
add(["/v1/models", "/api/v1/users", "/api/v1/orders", "/api/v1/admin/export", "/api/users", "/api/user", "/api/admin"], err(401, '{"error":"unauthorized","message":"Token ausente ou expirado"}', JSON_TYPE, { "www-authenticate": "Bearer" }));
add(["/manager/html", "/host-manager/html"], err(401, errorPage(401, "Unauthorized"), HTML, { "www-authenticate": 'Basic realm="Tomcat Manager Application"' }));
add(["/private"], err(401, errorPage(401, "Unauthorized"), HTML, { "www-authenticate": 'Basic realm="Area restrita"' }));

const LOGINS = new Map([
  ["/painel", ["Painel administrativo", "/painel/", "usuario", "senha"]],
  ["/administrator", ["Administração - Joomla!", "/administrator/index.php", "username", "passwd"]],
  ["/administrator/index.php", ["Administração - Joomla!", "/administrator/index.php", "username", "passwd"]],
  ["/adminer.php", ["Login - Adminer 4.7.8", "/adminer.php", "auth[username]", "auth[password]"]],
  ["/jenkins/login", ["Sign in [Jenkins]", "/jenkins/login", "j_username", "j_password"]],
  ["/webmail", ["Webmail", "/webmail/", "_user", "_pass"]],
]);

const recent = recentLures({ ok, err, json, login });
for (const [paths, response] of recent.files) add(paths, response);
for (const [path, form] of recent.logins) LOGINS.set(path, form);

const WP_CONFIG_BASE64 = btoa(WP_CONFIG);
const METADATA = json({ Code: "Success", Type: "AWS-HMAC", AccessKeyId: AWS_ID, SecretAccessKey: AWS_SECRET, Token: fake("sts", 120), Expiration: "2026-12-31T23:59:59Z" });

/** Devolve { status, body, type, headers } ou null quando nenhuma isca serve. */
export function lure(method, path, search) {
  const p = path.toLowerCase().replace(/(.)\/+$/, "$1");
  const isPost = method === "POST" || method === "PUT" || method === "PATCH";

  // Ataques reconhecidos no endereço: resposta fixa que parece um sucesso ou um erro real.
  const attack = safeDecode(path + search).slice(0, 4096).toLowerCase();
  if (attack.includes("etc/passwd")) return ok(PASSWD);
  if (attack.includes("win.ini")) return ok(WIN_INI);
  // NemesIIS (CVE-2026-142748): caminhos ASP.NET com "...", aspas Unicode ou separador de linha.
  if (/(\/\.{3,}){3,}/.test(attack) || (/\(x\(|\.as[phm]x/.test(attack) && /[\u2018-\u201f\u2028\u2029]/.test(attack))) return ASPNET_ERROR;
  if (p.startsWith("/latest/meta-data") || attack.includes("169.254.169.254")) return ok(METADATA, JSON_TYPE);
  if (p === "/wp-json/batch/v1") return isPost ? err(207, '{"responses":[]}', JSON_TYPE) : err(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}', JSON_TYPE);
  if (search) {
    if (attack.includes("php://filter")) return ok(WP_CONFIG_BASE64, HTML);
    if (/allow_url_include|auto_prepend_file|invokefunction|call_user_func/.test(attack)) return ok(PHPINFO, HTML);
    if (/[=;|&`\s(](id|whoami)\s*([;|&`)#]|$)/.test(attack) && /[;|`]|\$\(|(cmd|exec|command)=/.test(attack)) return ok("uid=33(www-data) gid=33(www-data) groups=33(www-data)\n");
    if (/phpinfo\s*\(/.test(attack)) return ok(PHPINFO, HTML);
    if (/union[\s/*]+(all\s+)?select|information_schema|extractvalue\(|updatexml\(|\b(or|and)\s+\d+\s*=\s*\d+|=\d*'/.test(attack)) return err(500, SQL_ERROR, HTML);
  }

  if (/^\/(?:[a-z0-9_-]+\/){0,3}\.env(?:\.(?:local|production|prod|dev|development|backup|bak|old|save|example|staging|live|test|orig))?$/.test(p)) return ok(ENV_FILE);
  if (/phpunit\/.*eval-stdin\.php$/.test(p)) return ok("", HTML);
  if (p === "/api/login" || p === "/api/auth/login" || p === "/api/v1/login") return isPost ? err(401, '{"error":"invalid_credentials","message":"Usuário ou senha inválidos"}', JSON_TYPE) : err(405, '{"message":"Method Not Allowed"}', JSON_TYPE, { allow: "POST" });
  if (p === "/upload.php" || p === "/upload") return isPost ? err(500, UPLOAD(true), HTML) : ok(UPLOAD(false), HTML);
  if (p.startsWith("/cgi-bin/")) return err(500, errorPage(500, "Internal Server Error"), HTML);

  const form = LOGINS.get(p);
  if (form) return ok(login(...form, isPost), HTML);
  if (FILES.has(p)) return FILES.get(p);
  // Páginas .aspx desconhecidas dão o 404 do IIS, não o do WordPress.
  if (/\.as[phm]x$/.test(p)) return err(404, "<h2>404 - File or directory not found.</h2>", HTML, { "x-powered-by": "ASP.NET" });
  return null;
}
