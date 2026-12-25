// Parsing of what bots submit into the fake forms.
// Passwords are never stored: only their length and whether they are a common default.
// Usernames are kept only when they are a well known default (admin, root, ...).

import { redactText, truncate } from "./redact.js";

// Card data and personal data are hidden by field name, whatever the value looks like.
const CARD_FIELD = /^(cc|card|creditcard|ccard)|^(cvv2?|cvc2?|csc|pan|exp|expiry|expires|expiration|expdate|expirydate|expirationdate|expmonth|expyear|securitycode|validade|numerocartao|cartao)$/;
const PERSONAL_FIELD = /^(first|last|full|middle|sur|family|given)name$|^(nome|sobrenome|apelido|nomecompleto|phone|telephone|tel|mobile|telefone|celular|telemovel|address\d?|street|endereco|morada|city|cidade|zip|zipcode|postcode|postalcode|cep|cpf|cnpj|nif|ssn|passport|passaporte|dob|birthdate|birthday|datanascimento)$/;
const NAME_FIELD = /^(name|yourname|author|company|empresa)$/;
const fieldKey = (name) => lastKey(name).replace(/[-_\s]/g, "");
const isPrivateField = (name) => CARD_FIELD.test(fieldKey(name)) || PERSONAL_FIELD.test(fieldKey(name));

export function parseBody(contentType, text) {
  const ct = (contentType || "").toLowerCase();
  const fields = [];
  if (!text) return { fields, kind: "empty" };
  try {
    if (ct.includes("application/x-www-form-urlencoded")) {
      for (const [k, v] of new URLSearchParams(text)) fields.push([k, v]);
      return { fields, kind: "form" };
    }
    if (ct.includes("application/json")) {
      const obj = JSON.parse(text);
      flattenJson(obj, "", fields, 0);
      return { fields, kind: "json" };
    }
    if (ct.includes("multipart/form-data")) {
      const re = /name="([^"]{1,100})"(?:; filename="([^"]{0,200})")?[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n([\s\S]*?)\r?\n--/g;
      let m;
      while ((m = re.exec(text)) && fields.length < 50) {
        fields.push([m[1], m[2] !== undefined ? `[file ${m[2] ? "named" : "unnamed"}, ${m[3].length} bytes]` : m[3]]);
      }
      return { fields, kind: "multipart" };
    }
    if (ct.includes("xml") || /^\s*<\?xml|^\s*<methodCall/i.test(text)) {
      // XML-RPC: wp.getUsersBlogs and friends carry username and password as the first <string> params.
      const method = /<methodName>([^<]{1,80})<\/methodName>/i.exec(text);
      if (method) fields.push(["methodName", method[1]]);
      const strings = [...text.matchAll(/<string>([^<]{0,200})<\/string>/gi)].map((x) => x[1]);
      if (strings[0] !== undefined) fields.push(["username", strings[0]]);
      if (strings[1] !== undefined) fields.push(["password", strings[1]]);
      return { fields, kind: "xml" };
    }
    // Many bots post form data without the right content type.
    if (/^[\w.%[\]-]{1,60}=[^&\s]*(&[\w.%[\]-]{1,60}=[^&\s]*)*$/.test(text.trim())) {
      for (const [k, v] of new URLSearchParams(text.trim())) fields.push([k, v]);
      return { fields, kind: "form" };
    }
  } catch {
    // fall through to raw
  }
  return { fields, kind: "raw" };
}

function flattenJson(v, prefix, out, depth) {
  if (out.length >= 50 || depth > 4) return;
  if (v && typeof v === "object") {
    for (const [k, val] of Object.entries(v)) flattenJson(val, prefix ? `${prefix}.${k}` : k, out, depth + 1);
  } else {
    out.push([prefix || "value", v === null ? "null" : String(v)]);
  }
}

function lastKey(name) {
  return String(name).split(/[.[\]]/).filter(Boolean).pop()?.toLowerCase() || "";
}

export function makeFormMatchers(rules) {
  const f = rules.forms;
  return {
    loginPath: new RegExp(f.login.paths, "i"),
    contactPath: new RegExp(f.contact.paths, "i"),
    commentPath: new RegExp(f.comment.paths, "i"),
    userField: new RegExp(f.login.userFields, "i"),
    passField: new RegExp(f.login.passFields, "i"),
    defaultUsers: new Set(rules.defaultUsernames.map((x) => x.toLowerCase())),
    defaultPasswords: new Set(rules.defaultPasswords.map((x) => x.toLowerCase())),
    spam: new RegExp(rules.spam.pattern, "i"),
    maxLinks: rules.spam.maxLinksBeforeSpam,
  };
}

// Last line of defence for bodies we could not parse: hide anything that looks like a password value.
export function scrubRawSecrets(s) {
  return s.replace(/((?:pass(?:word|wd)?|pwd|pw|secret|passphrase|senha|cvv2?|cvc2?|csc|security[_-]?code|exp(?:iry|iration)?(?:[_-]?(?:date|month|year))?|validade|(?:first|last|full|your)?[_-]?name|nome|cpf|nif|phone|telefone|address)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s&,;}]+)/gi, "$1[hidden]");
}

export function maskUsername(u, m) {
  const v = String(u || "").trim();
  if (!v) return "(empty)";
  if (m.defaultUsers.has(v.toLowerCase())) return v.toLowerCase();
  return `[hidden, ${v.length} chars]`;
}

// Turns a parsed body into a safe summary.
// Returns null when the request carries no form data worth recording.
export function summarizeForm({ method, path, query, contentType, bodyText }, m, maxBytes) {
  const parsed = parseBody(contentType, bodyText || "");
  let fields = parsed.fields;
  // Credential stuffing over GET, for example /login?user=admin&pass=123
  if (!fields.length && query) {
    for (const [k, v] of new URLSearchParams(query)) {
      if (m.passField.test(lastKey(k))) fields.push([k, v]);
      else if (m.userField.test(lastKey(k))) fields.push([k, v]);
    }
    if (!fields.some(([k]) => m.passField.test(lastKey(k)))) fields = [];
  }
  if (method === "GET" && !fields.length) return null;
  if (!fields.length && !bodyText) return null;

  let user = null;
  let pwLen = null;
  let pwCommon = false;
  const safeFields = [];
  let links = 0;
  let spamWords = false;
  for (const [k, v] of fields.slice(0, 40)) {
    const key = truncate(redactText(k), 60);
    const lk = lastKey(k);
    if (m.passField.test(lk)) {
      pwLen = String(v).length;
      pwCommon = m.defaultPasswords.has(String(v).toLowerCase());
      safeFields.push([key, `[password, ${pwLen} chars${pwCommon ? ", common default" : ""}]`]);
      continue;
    }
    if (m.userField.test(lk)) {
      user = maskUsername(v, m);
      safeFields.push([key, user]);
      continue;
    }
    const sv = String(v);
    const hidden = isPrivateField(k) || NAME_FIELD.test(fieldKey(k));
    links += (sv.match(/https?:\/\/|www\.|\[url=|<a\s+href/gi) || []).length;
    if (m.spam.test(sv)) spamWords = true;
    safeFields.push([key, hidden ? `[hidden, ${sv.length} chars]` : truncate(redactText(sv), 400)]);
  }

  let kind = "other";
  if (/xmlrpc\.php$/i.test(path)) kind = "xmlrpc";
  else if (pwLen !== null || (user && m.loginPath.test(path))) kind = "login";
  else if (m.commentPath.test(path)) kind = "comment";
  else if (m.contactPath.test(path)) kind = "contact";

  let body = safeFields.map(([k, v]) => `${k}=${v}`).join("\n");
  if (!safeFields.length && bodyText) body = scrubRawSecrets(redactText(bodyText));
  body = truncate(body, maxBytes);

  return {
    kind,
    user,
    pwLen,
    pwCommon,
    links,
    spam: spamWords || links > m.maxLinks,
    fieldCount: fields.length,
    body,
  };
}

// Query strings are kept for analysis, but credentials sent over GET are hidden
// the same way as form fields.
export function sanitizeQuery(query, m) {
  if (!query) return "";
  const pieces = query.split("&");
  // Usernames are hidden only next to a password, so payloads in fields like name= stay visible.
  const hasPassword = pieces.some((piece) => {
    const eq = piece.indexOf("=");
    if (eq < 0) return false;
    try {
      return m.passField.test(lastKey(decodeURIComponent(piece.slice(0, eq).replace(/\+/g, " "))));
    } catch {
      return m.passField.test(lastKey(piece.slice(0, eq)));
    }
  });
  return pieces
    .slice(0, 60)
    .map((piece) => {
      const eq = piece.indexOf("=");
      if (eq < 0) return redactText(piece);
      const rawKey = piece.slice(0, eq);
      let key = rawKey;
      let value = piece.slice(eq + 1);
      try {
        key = decodeURIComponent(rawKey.replace(/\+/g, " "));
        value = decodeURIComponent(value.replace(/\+/g, " "));
      } catch {
        // keep raw
      }
      const lk = lastKey(key);
      if (m.passField.test(lk)) return `${redactText(rawKey)}=[password, ${value.length} chars${m.defaultPasswords.has(value.toLowerCase()) ? ", common default" : ""}]`;
      if (isPrivateField(key)) return `${redactText(rawKey)}=[hidden, ${value.length} chars]`;
      if (hasPassword && m.userField.test(lk)) return `${redactText(rawKey)}=${maskUsername(value, m)}`;
      return redactText(piece);
    })
    .join("&");
}
