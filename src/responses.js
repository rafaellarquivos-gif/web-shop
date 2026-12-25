// Static fake responses. Nothing here is ever built from request data:
// the trap never reflects input and never executes anything.

const FAKE = "FAKE_TRAP_VALUE";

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
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="generator" content="WordPress 6.4.2">
<title>${title} | ${siteName}</title>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1d2327}
header,footer{background:#fff;padding:18px 24px;border-bottom:1px solid #e2e4e7}
footer{border-top:1px solid #e2e4e7;border-bottom:0;margin-top:48px;font-size:13px;color:#646970}
main{max-width:720px;margin:32px auto;padding:0 20px}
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
<header><strong>${siteName}</strong> <nav style="display:inline;margin-left:24px"><a href="/">Home</a><a href="/blog/hello-world/">Blog</a><a href="/contact/">Contact</a></nav></header>
<main>${body}</main>
<footer>&copy; ${siteName}. Proudly powered by WordPress. <a href="/wp-login.php">Log in</a></footer>
</body>
</html>`;
}

const HOME = `<div class="card"><h1>Something new is coming</h1>
<p>We are a small studio working on our new website. It will be ready soon.</p>
<p>Read our first post: <a href="/blog/hello-world/">Hello world!</a> or <a href="/contact/">get in touch</a>.</p></div>`;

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

const ENV_FILE = `# Honeypot file. Every value below is fake.
APP_NAME=Northwind
APP_ENV=production
APP_KEY=${FAKE}
APP_DEBUG=false
APP_URL=https://example.invalid

DB_CONNECTION=mysql
DB_HOST=db.example.invalid
DB_PORT=3306
DB_DATABASE=northwind
DB_USERNAME=${FAKE}
DB_PASSWORD=${FAKE}

MAIL_MAILER=smtp
MAIL_HOST=smtp.example.invalid
MAIL_USERNAME=${FAKE}
MAIL_PASSWORD=${FAKE}

AWS_ACCESS_KEY_ID=${FAKE}
AWS_SECRET_ACCESS_KEY=${FAKE}
AWS_DEFAULT_REGION=us-east-1
STRIPE_SECRET=${FAKE}
`;

const GIT_CONFIG = `[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = https://git.example.invalid/${FAKE}/website.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
`;

const ROBOTS = `User-agent: *
Disallow: /wp-admin/
Allow: /wp-admin/admin-ajax.php
Disallow: /private/
Disallow: /backup/

Sitemap: /sitemap.xml
`;

const SITEMAP = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>/</loc></url>
<url><loc>/blog/hello-world/</loc></url>
<url><loc>/contact/</loc></url>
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

const ENV_PATHS = /^\/(?:[a-z0-9_-]+\/){0,3}\.env(?:\.(?:local|production|prod|dev|development|backup|bak|old|save|example|staging|live))?$/i;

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

  if (p === "/" || p === "/index.html" || p === "/index.php") return isPost ? respond(405, page("Not allowed", NOT_FOUND, siteName), HTML) : respond(200, page("Home", HOME, siteName), HTML, {}, m);
  if (p === "/blog/hello-world/" || p === "/blog/hello-world" || p === "/?p=1") return respond(200, page("Hello world!", POST, siteName), HTML, {}, m);
  if (p === "/contact/" || p === "/contact") return respond(200, page(isPost ? "Thank you" : "Contact", isPost ? THANKS : CONTACT, siteName), HTML, {}, m);
  if (p === "/wp-comments-post.php") return isPost ? respond(200, page("Comment submitted", COMMENT_HELD, siteName), HTML) : respond(405, "", TEXT, { allow: "POST" }, m);
  if (p === "/wp-login.php") return respond(200, wpLogin(isPost, siteName), HTML, {}, m);
  if (p === "/wp-admin" || p.startsWith("/wp-admin/")) return respond(302, "", TEXT, { location: "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1" });
  if (p === "/xmlrpc.php") return isPost ? respond(200, XMLRPC_FAULT, "text/xml; charset=UTF-8") : respond(405, "XML-RPC server accepts POST requests only.", TEXT, { allow: "POST" }, m);
  if (p === "/wp-json/wp/v2/users" || p === "/wp-json/wp/v2/users/") return respond(200, WP_USERS, "application/json; charset=UTF-8", {}, m);
  if (/^\/(phpmyadmin|pma|myadmin|phpmyadmin2|mysqladmin|dbadmin)(\/|\/index\.php)?$/i.test(path)) return respond(200, pmaLogin(isPost), HTML, {}, m);
  if (ENV_PATHS.test(path)) return respond(200, ENV_FILE, TEXT, {}, m);
  if (p === "/.git/config") return respond(200, GIT_CONFIG, TEXT, {}, m);
  if (p === "/.git/head") return respond(200, "ref: refs/heads/main\n", TEXT, {}, m);
  if (p === "/robots.txt") return respond(200, ROBOTS, TEXT, {}, m);
  if (p === "/sitemap.xml" || p === "/wp-sitemap.xml") return respond(200, SITEMAP, "application/xml; charset=utf-8", {}, m);
  if (p === "/favicon.ico") return respond(204, null, "image/x-icon");
  if (p === "/login" || p === "/login/" || p === "/admin" || p === "/admin/" || p === "/user/login") return respond(302, "", TEXT, { location: "/wp-login.php" });
  return respond(404, page("Page not found", NOT_FOUND, siteName), HTML, {}, m);
}

export const FAKE_VALUE = FAKE;
