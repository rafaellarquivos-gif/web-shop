// Páginas da loja falsa (as iscas ficam em lures.js). Nothing here is ever built from request data:
// the trap never reflects input and never executes anything.

import { lure } from "./lures.js";

const BASE_HEADERS = {
  "x-robots-tag": "noindex, nofollow, noarchive",
  "cache-control": "no-store",
  server: "nginx",
  "x-powered-by": "PHP/8.2.12",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};

function page(title, body, siteName) {
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="generator" content="WordPress 6.8.3">
<meta name="generator" content="WooCommerce 8.2.1">
<link rel="https://api.w.org/" href="/wp-json/">
<link rel="stylesheet" href="/wp-content/plugins/everest-forms-pro/assets/css/everest-forms.css?ver=1.9.12">
<link rel="stylesheet" href="/wp-content/plugins/elementor/assets/css/frontend.min.css?ver=3.6.0">
<link rel="stylesheet" href="/wp-content/plugins/wp-file-manager/css/fm_common.css?ver=6.0">
<title>${title} | ${siteName}</title>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1d2327}
header,footer{background:#fff;padding:18px 24px;border-bottom:1px solid #e2e4e7}
footer{border-top:1px solid #e2e4e7;border-bottom:0;margin-top:48px;font-size:13px;color:#646970}
main{max-width:1080px;margin:32px auto;padding:0 20px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:16px}
.hero{background:linear-gradient(120deg,#0b6b3a,#1c4f8f);color:#fff;border-radius:10px;padding:40px 28px}
.hero form{display:flex;gap:8px;max-width:520px}.hero button{margin:0}
.pic{height:140px;border-radius:6px}.item h3{margin:12px 0 4px}.price{font-size:22px;font-weight:700;margin:2px 0 12px;color:#0b6b3a}
.btn{display:inline-block;background:#0b6b3a;color:#fff;padding:8px 14px;border-radius:4px;text-decoration:none}
.cats a{display:inline-block;margin:0 8px 8px 0;padding:6px 14px;border:1px solid #c3c4c7;border-radius:20px;background:#fff;text-decoration:none}
.debug{font-size:12px;margin-top:32px}
a{color:#2271b1}
nav a{margin-right:16px}
label{display:block;margin:12px 0 4px;font-weight:600}
input,textarea{width:100%;padding:8px;border:1px solid #8c8f94;border-radius:4px;box-sizing:border-box;font:inherit}
button{margin-top:16px;background:#2271b1;color:#fff;border:0;border-radius:4px;padding:10px 18px;font:inherit;cursor:pointer}
.card{background:#fff;border:1px solid #e2e4e7;border-radius:6px;padding:24px}
.notice{background:#fcf0f1;border-left:4px solid #d63638;padding:12px;margin-bottom:16px}
.ok{background:#edfaef;border-left-color:#00a32a}
</style>
</head>
<body>
<header><strong>${siteName}</strong> <nav style="display:inline;margin-left:24px"><a href="/">Início</a><a href="/loja/">Loja</a><a href="/carrinho/">Carrinho</a><a href="/minha-conta/">Minha conta</a><a href="/blog/hello-world/">Blog</a><a href="/contact/">Contato</a></nav></header>
<main>${body}</main>
<footer>&copy; ${siteName}. Proudly powered by WordPress. <a href="/wp-login.php">Log in</a> | <a href="/sistemas/">Sistemas internos</a> | <a href="/sitemap.xml">Mapa do site</a></footer>
</body>
</html>`;
}

const ITEMS = [["Tênis casual branco", "299,90", "199,90"], ["Fone de ouvido sem fio", "189,90", "129,90"], ["Mochila impermeável 20L", "199,90", "149,90"], ["Camiseta básica algodão", "79,90", "59,90"], ["Smartwatch esportivo", "449,90", "329,90"], ["Garrafa térmica 500ml", "99,90", "79,90"], ["Teclado mecânico ABNT2", "359,90", "279,90"], ["Caneca de cerâmica 300ml", "44,90", "34,90"]];
const GRID = `<div class="grid">${ITEMS.map(([name, old, price], i) => `<div class="card item"><div class="pic" style="background:linear-gradient(135deg,hsl(${i * 45} 60% 78%),hsl(${i * 45 + 40} 55% 60%))"></div><h3>${name}</h3><s>R$ ${old}</s><p class="price">R$ ${price}</p><a class="btn" href="/produto.php?id=${i + 1}">Ver produto</a></div>`).join("")}</div>`;

// Links com parâmetros clássicos de SQL injection, LFI, SSRF e upload, para os scanners seguirem.
const HOME = `<section class="hero"><h1>Ofertas de fim de ano</h1><p>Até 40% de desconto e frete grátis acima de R$ 199.</p>
<form method="get" action="/busca"><input name="q" placeholder="O que você procura?" aria-label="Buscar"><button type="submit">Buscar</button></form></section>
<p class="cats"><a href="/index.php?cat=1">Calçados</a><a href="/index.php?cat=2">Eletrônicos</a><a href="/index.php?cat=3">Acessórios</a><a href="/index.php?cat=4&amp;order=preco">Casa</a><a href="/index.php?page=promocoes.php">Promoções</a></p>
<h2>Mais vendidos</h2>${GRID}
<h2>Serviços</h2><div class="grid">
<div class="card"><h3>Rastrear pedido</h3><form method="get" action="/rastreio.php"><input name="pedido" placeholder="Número do pedido" aria-label="Pedido"><button type="submit">Rastrear</button></form></div>
<div class="card"><h3>Catálogo</h3><p><a href="/download.php?file=catalogo-2026.pdf">Baixar catálogo em PDF</a></p><p><a href="/imagem.php?src=banner.jpg">Banner da campanha</a></p></div>
<div class="card"><h3>Área do cliente</h3><p><a href="/minha-conta/">Entrar na minha conta</a></p><p><a href="/upload.php">Enviar foto para troca</a></p></div>
<div class="card"><h3>Parceiros</h3><p><a href="/default.aspx">Portal do fornecedor</a></p><p><a href="/redirect.php?url=/loja/">Loja parceira</a></p></div></div>
<p class="debug"><b>Warning</b>: include(promocoes.php): failed to open stream: No such file or directory in <b>/var/www/html/wp-content/themes/brazilshop/index.php</b> on line <b>88</b></p>
<!-- build 2.14.3 | app-01 | PHP 8.2.12 | MySQL 8.0.35 | WP_DEBUG=true -->
<!-- TODO antes de publicar: remover /phpinfo.php, /backup/ e /sistemas/ ; desligar allow_url_include -->`;

const MESSAGES = {
  "/rastreio.php": ["Rastreio", "Pedido não encontrado."],
  "/download.php": ["Download", "Arquivo não encontrado em /var/www/html/uploads/."],
  "/imagem.php": ["Imagem", "Não foi possível abrir a imagem."],
  "/redirect.php": ["Redirecionamento", "Destino indisponível no momento."],
};

const PRODUCT = `<div class="card"><h1>Camiseta básica algodão</h1><p>R$ 59,90</p><p>Produto temporariamente sem estoque.</p><a href="/loja/">Voltar à loja</a></div>`;

// A loja falsa nunca pede pagamento: assim nenhum visitante real deixa dados de cartão.
const CART = `<div class="card"><h1>Carrinho</h1><p>Seu carrinho está vazio.</p><p class="notice">Finalização de compras indisponível: sistema em manutenção.</p></div>`;

const SHOP = {
  "/loja": ["Loja", GRID], "/shop": ["Loja", GRID],
  "/busca": ["Busca", `<div class="card"><h1>Resultado da busca</h1><p>Nenhum produto encontrado.</p></div>`],
  "/carrinho": ["Carrinho", CART], "/cart": ["Carrinho", CART], "/checkout": ["Carrinho", CART],
};

const account = (failed) => `<div class="card"><h1>Minha conta</h1>${failed ? '<div class="notice"><strong>Erro:</strong> usuário ou senha incorretos.</div>' : ""}
<form method="post" action="/minha-conta/"><label for="username">Usuário</label><input id="username" name="username" autocomplete="off">
<label for="password">Senha</label><input id="password" name="password" type="password" autocomplete="off"><button type="submit">Entrar</button></form></div>`;

const POST = `<article class="card"><h1>Hello world!</h1>
<p>Welcome to our new site. This is our first post. Edit or delete it, then start writing!</p></article>
<section class="card" style="margin-top:24px"><h2>Leave a Reply</h2>
<form method="post" action="/wp-comments-post.php">
<label for="comment">Comment</label><textarea id="comment" name="comment" rows="5"></textarea>
<label for="author">Name</label><input id="author" name="author">
<label for="email">Email</label><input id="email" name="email" type="email">
<label for="url">Website</label><input id="url" name="url">
<input type="hidden" name="comment_post_ID" value="1">
<button type="submit">Post Comment</button></form></section>`;

const CONTACT = `<div class="card"><h1>Contact us</h1>
<form method="post" action="/contact/">
<label for="name">Your name</label><input id="name" name="your-name">
<label for="email">Your email</label><input id="email" name="your-email" type="email">
<label for="subject">Subject</label><input id="subject" name="your-subject">
<label for="message">Your message</label><textarea id="message" name="your-message" rows="6"></textarea>
<button type="submit">Send</button></form></div>`;

const THANKS = `<div class="card notice ok"><strong>Thank you for your message.</strong> It has been sent.</div>`;
const COMMENT_HELD = `<div class="card notice ok"><strong>Your comment is awaiting moderation.</strong></div>`;

function wpLogin(error, siteName) {
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex, nofollow">
<meta name="viewport" content="width=device-width">
<title>Log In &lsaquo; ${siteName}</title>
<style>body{background:#f0f0f1;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:13px;color:#3c434a}
#login{width:320px;margin:8% auto 0}h1 a{display:block;width:84px;height:84px;margin:0 auto 25px;border-radius:50%;background:#3c434a;text-indent:-9999px}
form{background:#fff;border:1px solid #c3c4c7;padding:26px 24px;box-shadow:0 1px 3px rgba(0,0,0,.04)}
label{display:block;margin-bottom:4px}input[type=text],input[type=password]{width:100%;font-size:24px;padding:3px 5px;margin:0 6px 16px 0;border:1px solid #8c8f94;border-radius:4px;box-sizing:border-box}
.button-primary{background:#2271b1;border:1px solid #2271b1;color:#fff;border-radius:3px;padding:0 12px;min-height:32px;float:right;cursor:pointer}
#login_error{border-left:4px solid #d63638;background:#fff;padding:12px;margin-bottom:20px;box-shadow:0 1px 1px rgba(0,0,0,.04)}
p.forget{padding:0 24px;margin:24px 0 0}</style></head>
<body class="login"><div id="login"><h1><a href="https://wordpress.org/">Powered by WordPress</a></h1>
${error ? '<div id="login_error"><strong>Error:</strong> The password you entered is incorrect. <a href="/wp-login.php?action=lostpassword">Lost your password?</a></div>' : ""}
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
<p><label for="user_login">Username or Email Address</label><input type="text" name="log" id="user_login" autocomplete="username"></p>
<p><label for="user_pass">Password</label><input type="password" name="pwd" id="user_pass" autocomplete="current-password"></p>
<p><label><input name="rememberme" type="checkbox" value="forever"> Remember Me</label></p>
<p><input type="submit" name="wp-submit" class="button-primary" value="Log In"><input type="hidden" name="redirect_to" value="/wp-admin/"><input type="hidden" name="testcookie" value="1"></p>
</form><p class="forget"><a href="/wp-login.php?action=lostpassword">Lost your password?</a></p></div></body></html>`;
}

function pmaLogin(error) {
  return `<!DOCTYPE html>
<html lang="en" dir="ltr"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow">
<title>phpMyAdmin</title>
<style>body{font-family:sans-serif;background:#fff;color:#444;font-size:82%}
.container{max-width:420px;margin:60px auto}h1{font-size:2em;font-weight:normal;text-align:center}
fieldset{border:1px solid #aaa;border-radius:4px;padding:16px;background:#eee}legend{font-weight:bold}
label{display:inline-block;width:40%}input,select{width:55%;margin:4px 0}
.error{border:1px solid #c00;color:#c00;background:#fdd;padding:8px;margin-bottom:12px}
.btn{width:auto;float:right;margin-top:8px}</style></head>
<body><div class="container"><h1>Welcome to <bdo dir="ltr" lang="en">phpMyAdmin</bdo></h1>
${error ? '<div class="error">mysqli::real_connect(): (HY000/1045): Access denied for user</div><div class="error">Cannot log in to the MySQL server</div>' : ""}
<form method="post" action="index.php" name="login_form" autocomplete="off">
<fieldset><legend>Log in</legend>
<div><label for="input_username">Username:</label><input type="text" name="pma_username" id="input_username" autocomplete="username"></div>
<div><label for="input_password">Password:</label><input type="password" name="pma_password" id="input_password" autocomplete="current-password"></div>
<div><label for="select_server">Server Choice:</label><select name="server" id="select_server"><option value="1" selected>localhost</option></select></div>
<input type="hidden" name="route" value="/"><input type="hidden" name="token" value="0000000000000000">
<input class="btn" value="Log in" type="submit" id="input_go"></fieldset></form>
<p style="margin-top:40px;text-align:center">phpMyAdmin 5.2.1</p></div></body></html>`;
}

const ROBOTS = `User-agent: *
Disallow: /wp-admin/
Allow: /wp-admin/admin-ajax.php
Disallow: /private/
Disallow: /backup/
Disallow: /painel/
Disallow: /sistemas/
Disallow: /owa/
Disallow: /aspnet_client/
Disallow: /api/v1/admin/

Sitemap: /sitemap.xml
`;

const SITEMAP = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>/</loc></url>
<url><loc>/blog/hello-world/</loc></url>
<url><loc>/contact/</loc></url>
<url><loc>/loja/</loc></url>
<url><loc>/produto.php?id=1</loc></url>
<url><loc>/index.php?cat=1</loc></url>
<url><loc>/download.php?file=catalogo-2026.pdf</loc></url>
<url><loc>/default.aspx</loc></url>
</urlset>
`;

const XMLRPC_FAULT = `<?xml version="1.0" encoding="UTF-8"?>
<methodResponse><fault><value><struct>
<member><name>faultCode</name><value><int>403</int></value></member>
<member><name>faultString</name><value><string>Incorrect username or password.</string></value></member>
</struct></value></fault></methodResponse>
`;

const WP_USERS = `[{"id":1,"name":"admin","url":"","description":"","link":"/author/admin/","slug":"admin"}]`;

const NOT_FOUND = `<div class="card"><h1>Oops! That page can&rsquo;t be found.</h1><p>It looks like nothing was found at this location.</p><p><a href="/">Back to the home page</a></p></div>`;

function respond(status, body, type, extra = {}, method = "GET") {
  const headers = new Headers({ ...BASE_HEADERS, "content-type": type, ...extra });
  return new Response(method === "HEAD" || status === 204 || status === 302 ? null : body, { status, headers });
}

const HTML = "text/html; charset=utf-8";
const TEXT = "text/plain; charset=utf-8";

/**
 * Picks the fake response for a trap request. Only the method and the path are used.
 * @param {string} method
 * @param {string} path  raw pathname
 * @param {string} search raw query string (only used to pick a variant, never echoed)
 * @param {string} siteName
 */
export function fakeResponse(method, path, search, siteName) {
  const p = path.toLowerCase();
  const isPost = method === "POST" || method === "PUT" || method === "PATCH";
  const m = method === "HEAD" ? "HEAD" : "GET";

  const bait = lure(method, path, search || "");
  if (bait) return respond(bait.status, bait.body, bait.type, bait.headers, m);

  if (p === "/" || p === "/index.html" || p === "/index.php") return isPost ? respond(405, page("Not allowed", NOT_FOUND, siteName), HTML) : respond(200, page("Home", HOME, siteName), HTML, {}, m);
  if (p === "/blog/hello-world/" || p === "/blog/hello-world" || p === "/?p=1") return respond(200, page("Hello world!", POST, siteName), HTML, {}, m);
  const shopPage = SHOP[p.replace(/(.)\/+$/, "$1")];
  if (shopPage) return respond(200, page(shopPage[0], shopPage[1], siteName), HTML, {}, m);
  const message = MESSAGES[p];
  if (message) return respond(200, page(message[0], `<div class="card"><h1>${message[0]}</h1><p>${message[1]}</p></div>`, siteName), HTML, {}, m);
  if (p === "/produto.php" || p.startsWith("/produto/")) return respond(200, page("Produto", PRODUCT, siteName), HTML, {}, m);
  if (p === "/minha-conta/" || p === "/minha-conta") return respond(200, page("Minha conta", account(isPost), siteName), HTML, {}, m);
  if (p === "/contact/" || p === "/contact") return respond(200, page(isPost ? "Thank you" : "Contact", isPost ? THANKS : CONTACT, siteName), HTML, {}, m);
  if (p === "/wp-comments-post.php") return isPost ? respond(200, page("Comment submitted", COMMENT_HELD, siteName), HTML) : respond(405, "", TEXT, { allow: "POST" }, m);
  if (p === "/wp-login.php") return respond(200, wpLogin(isPost, siteName), HTML, {}, m);
  if (p === "/wp-admin" || p.startsWith("/wp-admin/")) return respond(302, "", TEXT, { location: "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1" });
  if (p === "/xmlrpc.php") return isPost ? respond(200, XMLRPC_FAULT, "text/xml; charset=UTF-8") : respond(405, "XML-RPC server accepts POST requests only.", TEXT, { allow: "POST" }, m);
  if (p === "/wp-json/wp/v2/users" || p === "/wp-json/wp/v2/users/") return respond(200, WP_USERS, "application/json; charset=UTF-8", {}, m);
  if (/^\/(phpmyadmin|pma|myadmin|phpmyadmin2|mysqladmin|dbadmin)(\/|\/index\.php)?$/i.test(path)) return respond(200, pmaLogin(isPost), HTML, {}, m);
  if (p === "/robots.txt") return respond(200, ROBOTS, TEXT, {}, m);
  if (p === "/sitemap.xml" || p === "/wp-sitemap.xml") return respond(200, SITEMAP, "application/xml; charset=utf-8", {}, m);
  if (p === "/favicon.ico") return respond(204, null, "image/x-icon");
  if (p === "/login" || p === "/login/" || p === "/admin" || p === "/admin/" || p === "/user/login") return respond(302, "", TEXT, { location: "/wp-login.php" });
  return respond(404, page("Page not found", NOT_FOUND, siteName), HTML, {}, m);
}
