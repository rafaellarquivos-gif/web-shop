import { test } from "node:test";
import assert from "node:assert/strict";
import rules from "../rules/rules.json" with { type: "json" };
import { fakeResponse } from "../src/responses.js";
import { compileRules, classify } from "../src/classify.js";
import { makeFormMatchers, summarizeForm } from "../src/forms.js";

const get = (path, method = "GET") => {
  const u = new URL("https://x.test" + path);
  return fakeResponse(method, u.pathname, u.search, "Loja");
};

test("iscas respondem com o status e o conteúdo esperados", async () => {
  const cases = [
    ["/.env", 200, /DB_PASSWORD=/], ["/api/.env.bak", 200, /AWS_SECRET/], ["/wp-config.php.bak", 200, /DB_NAME/], ["/wp-config.php", 200, /^$/],
    ["/backup/", 200, /Index of/], ["/backup/db_backup.sql", 200, /INSERT INTO/], ["/backup.zip", 403, /Forbidden/], ["/.git/config", 200, /git\.internal/], ["/.git/HEAD", 200, /refs/],
    ["/.aws/credentials", 200, /aws_access/], ["/id_rsa", 200, /PRIVATE KEY/], ["/phpinfo.php", 200, /PHP Version/], ["/actuator/env", 200, /datasource/],
    ["/api/v1/users", 401, /unauthorized/], ["/manager/html", 401, /Unauthorized/], ["/cgi-bin/test", 500, /nginx/], ["/swagger.json", 200, /openapi/],
    ["/?file=../../../../etc/passwd", 200, /root:x:0/], ["/?file=..%2f..%2fetc%2fpasswd", 200, /root:x:0/], ["/produto.php?id=1'", 500, /SQL syntax/], ["/produto.php?id=1+union+select+1,2", 500, /SQL syntax/],
    ["/shell?cmd=id", 200, /uid=33/], ["/x?a=1;id", 200, /uid=33/], ["/painel/", 200, /name="senha"/], ["/loja/", 200, /R\$/], ["/checkout/", 200, /manuten/],
    // Tráfego normal e ficheiros canário não caem nas iscas de ataque.
    ["/produto.php?id=1", 200, /Camiseta/], ["/busca?q=id", 200, /busca/], ["/zzcanary-81f3.env", 404, /Oops/], ["/", 200, /Novidades/],
  ];
  for (const [path, status, body] of cases) {
    const r = get(path);
    assert.equal(r.status, status, path);
    assert.match(await r.text(), body, path);
    assert.match(r.headers.get("x-robots-tag"), /noindex/, path);
    assert.equal(await get(path, "HEAD").text(), "", path);
  }
});

test("a loja falsa nunca pede dados de cartão nem revela a armadilha", async () => {
  for (const p of ["/", "/loja/", "/produto.php", "/carrinho/", "/checkout/", "/minha-conta/", "/contact/", "/.env", "/phpinfo.php", "/painel/"]) {
    const body = await get(p).text();
    assert.doesNotMatch(body, /cvv|cart[aã]o|name="card|honeypot|FAKE_|undefined/i, p);
  }
});

test("os logins falsos novos escondem usuário e senha e contam como ataque de credenciais", () => {
  const m = makeFormMatchers(rules);
  const c = compileRules(rules, null);
  for (const [path, u, s] of [["/painel/", "usuario", "senha"], ["/minha-conta/", "username", "password"], ["/administrator/index.php", "username", "passwd"], ["/adminer.php", "auth[username]", "auth[password]"], ["/jenkins/login", "j_username", "j_password"], ["/webmail/", "_user", "_pass"]]) {
    const bodyText = new URLSearchParams([[u, "fulana.ficticia"], [s, "Segredo-Ficticio-1"]]).toString();
    const contentType = "application/x-www-form-urlencoded";
    const form = summarizeForm({ method: "POST", path, query: "", contentType, bodyText }, m, 4096);
    assert.doesNotMatch(form.body, /fulana|Segredo/, path);
    assert.equal(classify({ method: "POST", path, query: "", ua: "x", headers: [], bodyText }, form, c).category, "credential_stuffer", path);
  }
});
