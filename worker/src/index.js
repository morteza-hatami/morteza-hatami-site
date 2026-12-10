/**
 * MH CMS — Cloudflare Worker
 * - ورود/تغییر رمز ادمین با هش واقعی سمت سرور (ذخیره در KV، ماندگار بین دستگاه‌ها)
 * - انتشار مقاله: کامیت خودکار index.html و articles.html روی GitHub (GitHub Pages خودش بیلد می‌شود)
 * - آپلود تصویر گالری: data URL به فایل images/upload-*.jpg در ریپو تبدیل می‌شود
 *
 * Secrets / Variables لازم:
 *   GH_TOKEN        (secret) توکن fine-grained با دسترسی Contents: Read and write روی همین ریپو
 *   SESSION_SECRET  (secret) یک رشتهٔ تصادفی بلند برای امضای نشست
 *   ADMIN_USER      (var)    نام کاربری اولیه (فقط بار اول)
 *   ADMIN_PASS      (var)    رمز اولیه (فقط بار اول؛ بعد از اولین ورود از پنل عوض کنید)
 * Bindings:
 *   ARTICLES_KV     (KV namespace)
 */

const OWNER = "morteza-hatami";
const REPO = "morteza-hatami-site";
const BRANCH = "main";

const ALLOWED_ORIGINS = [
  "https://mortezahatami.ir",
  "https://www.mortezahatami.ir",
  "https://morteza-hatami.github.io",
  "http://127.0.0.1:8322",
  "http://localhost:8322",
];

const SESSION_TTL_MS = 2 * 60 * 60 * 1000;
const MAX_FAILED_ATTEMPTS = 8;
const LOCK_MS = 15 * 60 * 1000;
const MAX_ARTICLES = 2000;
const MAX_PAGE_OPS = 20;

const enc = new TextEncoder();
const dec = new TextDecoder();

/* ------------------------------ helpers ------------------------------ */

function corsHeaders(origin) {
  return {
    "access-control-allow-origin": origin,
    "access-control-allow-headers": "content-type, authorization",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-max-age": "86400",
    vary: "Origin",
  };
}

function json(data, status, origin) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...corsHeaders(origin),
    },
  });
}

function httpError(status, code) {
  const err = new Error(code);
  err.status = status;
  err.code = code;
  return err;
}

function b64urlFromBytes(bytes) {
  let bin = "";
  for (const b of new Uint8Array(bytes)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function bytesFromB64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function b64encodeUtf8(str) {
  const bytes = enc.encode(str);
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function b64FromBytes(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function b64decodeUtf8(value) {
  const bin = atob(String(value || "").replace(/\s/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return dec.decode(bytes);
}

function hexFromBytes(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomHex(byteLength) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return hexFromBytes(bytes);
}

function timingSafeEqual(a, b) {
  const left = String(a || "");
  const right = String(b || "");
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return diff === 0;
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(value));
  return hexFromBytes(new Uint8Array(digest));
}

async function hmacB64url(secret, data) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return b64urlFromBytes(await crypto.subtle.sign("HMAC", key, enc.encode(data)));
}

/* --------------------------- credentials ---------------------------- */

// رمز با PBKDF2 (۱۰۰٬۰۰۰ دور، SHA-256) هش می‌شود. هش قدیمی SHA-256 هنگام
// ورود موفق به‌صورت خودکار به همین قالب ارتقا می‌یابد.
const PBKDF2_ITERATIONS = 100000;
const MAX_PASSWORD_LENGTH = 200;

async function hashPassword(password, saltHex, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: enc.encode(saltHex),
      iterations: Number(iterations) || PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    key,
    256
  );
  return hexFromBytes(new Uint8Array(bits));
}

function legacyHash(salt, username, password) {
  return sha256Hex(`${salt}:${username}:${password}`);
}

async function loadCredential(env) {
  const raw = await env.ARTICLES_KV.get("admin_cred");
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && parsed.username && parsed.salt && parsed.hash) return parsed;
    } catch (e) {}
  }
  const username = env.ADMIN_USER || "";
  const password = env.ADMIN_PASS || "";
  if (!username || !password) return null;
  return saveCredential(env, username, password);
}

async function saveCredential(env, username, password) {
  const salt = randomHex(16);
  const credential = {
    v: 2,
    username,
    salt,
    iterations: PBKDF2_ITERATIONS,
    hash: await hashPassword(password, salt, PBKDF2_ITERATIONS),
  };
  await env.ARTICLES_KV.put("admin_cred", JSON.stringify(credential));
  await bumpSessionEpoch(env);
  return credential;
}

async function verifyPassword(credential, password) {
  if (credential.v === 2) {
    const hash = await hashPassword(password, credential.salt, credential.iterations);
    return { ok: timingSafeEqual(hash, credential.hash), needsUpgrade: false };
  }
  const hash = await legacyHash(credential.salt, credential.username, password);
  return { ok: timingSafeEqual(hash, credential.hash), needsUpgrade: true };
}

function validatePassword(password) {
  const value = String(password || "");
  if (value.length < 12) return "رمز عبور باید حداقل ۱۲ کاراکتر باشد.";
  if (value.length > MAX_PASSWORD_LENGTH) return "رمز عبور بیش از حد بلند است.";
  if (!/[A-Za-z]/.test(value) || !/[0-9]/.test(value)) {
    return "رمز عبور باید ترکیبی از حرف و رقم باشد.";
  }
  return null;
}

function validateUsername(username) {
  const value = String(username || "").trim();
  if (value.length < 3 || value.length > 40) return "نام کاربری باید بین ۳ تا ۴۰ کاراکتر باشد.";
  if (!/^[A-Za-z0-9_.@-]+$/.test(value)) return "نام کاربری فقط می‌تواند شامل حروف، رقم و _ . @ - باشد.";
  return null;
}

function hasSessionSecret(env) {
  return typeof env.SESSION_SECRET === "string" && env.SESSION_SECRET.length >= 32;
}

async function readSessionEpoch(env) {
  const value = Number(await env.ARTICLES_KV.get("admin_epoch"));
  return Number.isFinite(value) ? value : 0;
}

// با هر تغییر رمز، شمارهٔ نسل نشست بالا می‌رود و همهٔ نشست‌های قبلی باطل می‌شوند.
async function bumpSessionEpoch(env) {
  const next = (await readSessionEpoch(env)) + 1;
  await env.ARTICLES_KV.put("admin_epoch", String(next));
  return next;
}

async function makeSessionToken(env, username) {
  const payload = b64urlFromBytes(
    enc.encode(JSON.stringify({ u: username, e: await readSessionEpoch(env), exp: Date.now() + SESSION_TTL_MS }))
  );
  return `${payload}.${await hmacB64url(env.SESSION_SECRET, payload)}`;
}

async function readSession(env, request) {
  const header = request.headers.get("authorization") || "";
  const token = header.replace(/^Bearer\s+/i, "").trim();
  if (!token || token.indexOf(".") === -1) return null;
  const [payload, signature] = token.split(".");
  if (!payload || !signature) return null;
  const expected = await hmacB64url(env.SESSION_SECRET, payload);
  if (!timingSafeEqual(signature, expected)) return null;
  try {
    const data = JSON.parse(dec.decode(bytesFromB64url(payload)));
    if (!data || typeof data.exp !== "number" || data.exp < Date.now()) return null;
    if (Number(data.e) !== (await readSessionEpoch(env))) return null;
    return data;
  } catch (e) {
    return null;
  }
}

/* ---------------------------- rate limit ---------------------------- */

async function readAttempts(env, key) {
  const raw = await env.ARTICLES_KV.get(key);
  if (!raw) return { count: 0, until: 0 };
  try {
    const parsed = JSON.parse(raw);
    return { count: Number(parsed.count) || 0, until: Number(parsed.until) || 0 };
  } catch (e) {
    return { count: 0, until: 0 };
  }
}

async function writeAttempts(env, key, state) {
  await env.ARTICLES_KV.put(key, JSON.stringify(state), { expirationTtl: 3600 });
}

// قفل روی ترکیب IP و نام کاربری، و هم‌زمان روی خود IP.
async function loginAttemptKeys(ip, username) {
  const keys = [`rl:ip:${ip}`];
  if (username) {
    const userKey = (await sha256Hex(username.toLowerCase())).slice(0, 24);
    keys.push(`rl:u:${ip}:${userKey}`);
  }
  return keys;
}

async function clearAttempts(env, keys) {
  for (const key of keys) await writeAttempts(env, key, { count: 0, until: 0 });
}

async function noteFailure(env, keys) {
  for (const key of keys) {
    const state = await readAttempts(env, key);
    const count = state.count + 1;
    const until = count >= MAX_FAILED_ATTEMPTS ? Date.now() + LOCK_MS : 0;
    await writeAttempts(env, key, { count: until ? 0 : count, until });
  }
}

/* ------------------------- GitHub publishing ------------------------ */

function githubHeaders(env) {
  return {
    authorization: `Bearer ${env.GH_TOKEN}`,
    accept: "application/vnd.github+json",
    "user-agent": "mh-cms-worker",
    "x-github-api-version": "2022-11-28",
  };
}

async function getRepoFile(env, path) {
  const res = await fetch(
    `https://api.github.com/repos/${OWNER}/${REPO}/contents/${encodeURI(path)}?ref=${BRANCH}`,
    { headers: githubHeaders(env) }
  );
  if (res.status === 404) return null;
  if (!res.ok) {
    const detail = await res.text();
    throw httpError(502, `github_read_failed_${res.status}:${detail.slice(0, 160)}`);
  }
  const payload = await res.json();
  return { sha: payload.sha, text: b64decodeUtf8(payload.content) };
}

async function putRepoFile(env, path, text, message, knownSha) {
  // knownSha: undefined = look it up, null = file is new (no lookup), string = use it
  let sha = knownSha;
  if (sha === undefined) sha = ((await getRepoFile(env, path)) || {}).sha;
  const res = await fetch(`https://api.github.com/repos/${OWNER}/${REPO}/contents/${encodeURI(path)}`, {
    method: "PUT",
    headers: { ...githubHeaders(env), "content-type": "application/json" },
    body: JSON.stringify({
      message,
      content: b64encodeUtf8(text),
      branch: BRANCH,
      ...(sha ? { sha } : {}),
    }),
  });
  if (!res.ok) {
    const detail = await res.text();
    throw httpError(502, `github_write_failed_${res.status}:${detail.slice(0, 160)}`);
  }
  return res.json();
}

async function commitDataImage(env, dataUrl) {
  const match = /^data:image\/(jpeg|jpg|png|webp);base64,(.+)$/i.exec(dataUrl);
  if (!match) return "images/img-09.jpg";
  const ext = match[1].toLowerCase() === "jpg" ? "jpeg" : match[1].toLowerCase();
  const bytes = bytesFromB64url(match[2].replace(/\+/g, "-").replace(/\//g, "_"));
  if (bytes.length > 6 * 1024 * 1024) throw httpError(413, "image_too_large");
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const name = [...new Uint8Array(digest)].slice(0, 8).map((b) => b.toString(16).padStart(2, "0")).join("");
  const path = `images/upload-${name}.${ext}`;
  const existing = await getRepoFile(env, path);
  if (existing) return path;
  const res = await fetch(`https://api.github.com/repos/${OWNER}/${REPO}/contents/${encodeURI(path)}`, {
    method: "PUT",
    headers: { ...githubHeaders(env), "content-type": "application/json" },
    body: JSON.stringify({
      message: `add gallery image ${name}`,
      content: b64FromBytes(bytes),
      branch: BRANCH,
    }),
  });
  if (!res.ok) {
    const detail = await res.text();
    throw httpError(502, `github_image_failed_${res.status}:${detail.slice(0, 160)}`);
  }
  return path;
}

async function normalizeArticle(env, art) {
  const source = art && typeof art === "object" ? art : {};
  const image = String(source.image || "images/img-09.jpg");
  return {
    id: String(source.id || `art-${Date.now()}`).slice(0, 80),
    title: String(source.title || "").slice(0, 300),
    slug: String(source.slug || "").slice(0, 140),
    category: String(source.category || "").slice(0, 80),
    keywords: Array.isArray(source.keywords)
      ? source.keywords.map((k) => String(k).slice(0, 60)).slice(0, 20)
      : [],
    metaDescription: String(source.metaDescription || "").slice(0, 400),
    image: image.startsWith("data:image/") ? await commitDataImage(env, image) : image.slice(0, 300),
    date: String(source.date || "").slice(0, 40),
    publishedAt: Number(source.publishedAt) || Date.now(),
    readTime: String(source.readTime || "").slice(0, 40),
    content: String(source.content || "").slice(0, 80000),
  };
}

async function listRepoDir(env, path) {
  const suffix = path ? `contents/${encodeURI(path)}` : "contents";
  const res = await fetch(`https://api.github.com/repos/${OWNER}/${REPO}/${suffix}?ref=${BRANCH}`, {
    headers: githubHeaders(env),
  });
  if (res.status === 404) return [];
  if (!res.ok) {
    const detail = await res.text();
    throw httpError(502, `github_list_failed_${res.status}:${detail.slice(0, 160)}`);
  }
  const payload = await res.json();
  if (!Array.isArray(payload)) return [];
  return payload.map((item) => ({ name: item.name, path: item.path, sha: item.sha, type: item.type }));
}

async function deleteRepoFile(env, path, sha, message) {
  const res = await fetch(`https://api.github.com/repos/${OWNER}/${REPO}/contents/${encodeURI(path)}`, {
    method: "DELETE",
    headers: { ...githubHeaders(env), "content-type": "application/json" },
    body: JSON.stringify({ message, sha, branch: BRANCH }),
  });
  if (!res.ok) {
    const detail = await res.text();
    throw httpError(502, `github_delete_failed_${res.status}:${detail.slice(0, 160)}`);
  }
}

/* --------------------------- article pages -------------------------- */

const SITE_URL = "https://mortezahatami.ir";

function escHtml(value) {
  return String(value === undefined || value === null ? "" : value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function articleSlug(art) {
  const raw = String(art.slug || "").trim().toLowerCase();
  const clean = raw.replace(/[^a-z0-9-]+/g, "-").replace(/-+/g, "-").replace(/^-|-$/g, "");
  if (clean.length >= 3) return clean.slice(0, 90);
  return String(art.id || "article").replace(/[^a-zA-Z0-9-]+/g, "-").slice(0, 90);
}

function articleUrl(art) {
  return `${SITE_URL}/articles/${articleSlug(art)}.html`;
}

function renderArticleBody(content) {
  const lines = String(content || "").split(/\n+/);
  const out = [];
  let list = [];
  const flushList = () => {
    if (list.length) {
      out.push(`<ul>${list.map((li) => `<li>${escHtml(li)}</li>`).join("")}</ul>`);
      list = [];
    }
  };
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) {
      flushList();
      continue;
    }
    if (line.startsWith("## ")) {
      flushList();
      out.push(`<h2>${escHtml(line.slice(3))}</h2>`);
      continue;
    }
    if (/^[-•]\s+/.test(line)) {
      list.push(line.replace(/^[-•]\s+/, ""));
      continue;
    }
    flushList();
    out.push(`<p>${escHtml(line)}</p>`);
  }
  flushList();
  return out.join("\n");
}

function renderArticlePage(art, allArticles) {
  const url = articleUrl(art);
  const title = `${art.title} | مرتضی حاتمی`;
  const image = art.image && /^images\//.test(art.image) ? `${SITE_URL}/${art.image}` : "";
  const related = allArticles
    .filter((item) => item !== art && item.slug !== art.slug)
    .slice(0, 3)
    .map(
      (item) =>
        `<li><a href="${articleUrl(item)}">${escHtml(item.title)}</a></li>`
    )
    .join("");

  const jsonLd = JSON.stringify({
    "@context": "https://schema.org",
    "@type": "Article",
    headline: art.title,
    description: art.metaDescription,
    image: image ? [image] : [],
    datePublished: new Date(Number(art.publishedAt) || Date.now()).toISOString(),
    dateModified: new Date(Number(art.publishedAt) || Date.now()).toISOString(),
    inLanguage: "fa-IR",
    articleSection: art.category,
    keywords: (art.keywords || []).join(", "),
    mainEntityOfPage: { "@type": "WebPage", "@id": url },
    author: { "@type": "Person", name: "مرتضی حاتمی", jobTitle: "کارشناس رسمی صنایع چوب و کاغذ", url: SITE_URL + "/" },
    publisher: { "@type": "Person", name: "مرتضی حاتمی", url: SITE_URL + "/" },
  });

  const breadcrumbLd = JSON.stringify({
    "@context": "https://schema.org",
    "@type": "BreadcrumbList",
    itemListElement: [
      { "@type": "ListItem", position: 1, name: "صفحه اصلی", item: SITE_URL + "/" },
      { "@type": "ListItem", position: 2, name: "مقالات", item: SITE_URL + "/articles.html" },
      { "@type": "ListItem", position: 3, name: art.title, item: url },
    ],
  });

  return `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>${escHtml(title)}</title>
<meta name="description" content="${escHtml(art.metaDescription)}" />
<meta name="keywords" content="${escHtml((art.keywords || []).join(", "))}" />
<link rel="canonical" href="${url}" />
<meta property="og:type" content="article" />
<meta property="og:title" content="${escHtml(art.title)}" />
<meta property="og:description" content="${escHtml(art.metaDescription)}" />
<meta property="og:url" content="${url}" />
<meta property="og:site_name" content="مرتضی حاتمی" />
${image ? `<meta property="og:image" content="${image}" />` : ""}
<meta name="twitter:card" content="summary_large_image" />
<link rel="stylesheet" href="../fonts/fonts.css" />
<script type="application/ld+json">${jsonLd}</script>
<script type="application/ld+json">${breadcrumbLd}</script>
<style>
  :root { --forest:#182a1e; --forest-2:#20341f; --gold:#b7893f; --paper:#f7f4ee; --line:#e2dbcd; --text:#2a2f28; --muted:#6b7268; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--paper); color:var(--text); font-family:Vazirmatn, system-ui, sans-serif; line-height:1.95; font-size:17px; }
  a { color:var(--forest); }
  header.site { background:var(--forest); color:#fff; padding:16px 0; }
  .wrap { max-width:820px; margin:0 auto; padding:0 20px; }
  header.site .wrap { display:flex; justify-content:space-between; align-items:center; gap:10px 16px; flex-wrap:wrap; }
  header.site a { color:#fff; text-decoration:none; font-weight:700; }
  header.site nav { display:flex; align-items:center; gap:8px; }
  header.site nav a { font-weight:500; font-size:.85rem; line-height:1; opacity:1; margin:0; padding:7px 12px; border:1px solid rgba(255,255,255,.28); border-radius:999px; white-space:nowrap; transition:background .2s ease, border-color .2s ease; }
  header.site nav a:hover { background:rgba(255,255,255,.12); border-color:rgba(255,255,255,.5); }
  main { padding:26px 0 40px; }
  .crumbs { font-size:.82rem; color:var(--muted); margin-bottom:14px; }
  .crumbs a { color:var(--muted); text-decoration:none; }
  .badge { display:inline-block; background:#e9e2d3; color:#5b4a2c; border-radius:999px; padding:3px 12px; font-size:.78rem; }
  h1 { font-size:1.85rem; line-height:1.6; margin:12px 0; color:var(--forest); }
  .meta { color:var(--muted); font-size:.85rem; margin-bottom:18px; }
  figure { margin:0 0 22px; }
  figure img { width:100%; height:auto; max-width:100%; object-fit:cover; border-radius:14px; display:block; }
  article h2 { font-size:1.25rem; margin:26px 0 10px; color:var(--forest); }
  article p { margin:0 0 14px; text-align:justify; }
  article ul { margin:0 0 14px; padding-inline-start:22px; }
  article li { margin-bottom:6px; }
  .cta { background:#fff; border:1px solid var(--line); border-radius:14px; padding:18px; margin-top:30px; }
  .cta a { display:inline-block; margin-top:8px; background:var(--forest); color:#fff; text-decoration:none; padding:10px 18px; border-radius:10px; font-size:.9rem; }
  .related { margin-top:30px; background:#fff; border:1px solid var(--line); border-radius:14px; padding:16px 20px; }
  .related h2 { font-size:1.05rem; margin:0 0 10px; }
  .related ul { margin:0; padding-inline-start:20px; }
  footer.site { background:var(--forest); color:#dfe5db; padding:22px 0; font-size:.85rem; }
  @media (max-width:600px){ h1{font-size:1.45rem;} body{font-size:16px;} header.site{padding:12px 0;} header.site .wrap{gap:8px 12px;} header.site a{font-size:.95rem;} header.site nav{gap:6px;} header.site nav a{font-size:.78rem; padding:6px 10px;} }
</style>
</head>
<body>
<header class="site">
  <div class="wrap">
    <a href="${SITE_URL}/">مرتضی حاتمی</a>
    <nav><a href="${SITE_URL}/">صفحه اصلی</a><a href="${SITE_URL}/articles.html">همه مقالات</a></nav>
  </div>
</header>
<main class="wrap">
  <div class="crumbs"><a href="${SITE_URL}/">صفحه اصلی</a> › <a href="${SITE_URL}/articles.html">مقالات و دانشنامه</a></div>
  <span class="badge">${escHtml(art.category || "مقاله تخصصی")}</span>
  <h1>${escHtml(art.title)}</h1>
  <div class="meta">${escHtml(art.date || "")} • ${escHtml(art.readTime || "")}</div>
  ${image ? `<figure><img src="${image}" alt="${escHtml(art.title)}" width="1248" height="832" loading="eager" /></figure>` : ""}
  <article>
${renderArticleBody(art.content)}
  </article>
  <div class="cta">
    <strong>نیاز به مشاوره تخصصی دارید؟</strong>
    <p>مرتضی حاتمی، کارشناس رسمی صنایع چوب و کاغذ — مشاوره، بازرسی محموله و کارشناسی پرونده‌های قضایی.</p>
    <a href="tel:09120203587">تماس با کارشناس</a>
  </div>
  ${related ? `<div class="related"><h2>مقالات مرتبط</h2><ul>${related}</ul></div>` : ""}
</main>
<footer class="site"><div class="wrap">تمامی حقوق مادی و معنوی این وبسایت متعلق به مرتضی حاتمی می‌باشد.</div></footer>
</body>
</html>
`;
}

function renderSitemap(articles) {
  const urls = [
    `  <url><loc>${SITE_URL}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>`,
    `  <url><loc>${SITE_URL}/articles.html</loc><changefreq>weekly</changefreq><priority>0.9</priority></url>`,
  ];
  for (const art of articles) {
    const ts = Number(art.publishedAt) || Date.now();
    urls.push(
      `  <url><loc>${articleUrl(art)}</loc><lastmod>${new Date(ts).toISOString().slice(0, 10)}</lastmod><changefreq>monthly</changefreq><priority>0.8</priority></url>`
    );
  }
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join("\n")}\n</urlset>\n`;
}

function renderRobots() {
  return `User-agent: *\nAllow: /\n\nSitemap: ${SITE_URL}/sitemap.xml\n`;
}

async function commitPublishedData(env, articles) {
  const root = await listRepoDir(env, "");
  const rootSha = new Map(root.filter((item) => item.type === "file").map((item) => [item.name, item.sha]));

  await putRepoFile(env, "articles.json", JSON.stringify(articles), "update articles data", rootSha.get("articles.json"));
  await putRepoFile(env, "sitemap.xml", renderSitemap(articles), "update sitemap", rootSha.get("sitemap.xml"));
  await putRepoFile(env, "robots.txt", renderRobots(), "update robots.txt", rootSha.get("robots.txt"));

  return ["articles.json", "sitemap.xml", "robots.txt"];
}

async function readQueue(env, key) {
  const raw = await env.ARTICLES_KV.get(key);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (e) {
    return [];
  }
}

async function loadArticleList(env) {
  const raw = await env.ARTICLES_KV.get("articles_snapshot");
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (e) {
    return [];
  }
}

// Writes or deletes at most MAX_PAGE_OPS files per call, so one request never
// runs out of subrequests even with thousands of articles.
async function syncPagesBatch(env) {
  const articles = await loadArticleList(env);
  const byId = new Map(articles.map((art) => [art.id, art]));
  const dirty = await readQueue(env, "pages_dirty");
  const remove = await readQueue(env, "pages_remove");

  const existing = await listRepoDir(env, "articles");
  const shaByName = new Map(existing.filter((item) => item.type === "file").map((item) => [item.name, item.sha]));
  const present = new Set(shaByName.keys());

  let written = 0;
  let removed = 0;

  while (dirty.length && written < MAX_PAGE_OPS) {
    const id = dirty.shift();
    const art = byId.get(id);
    if (!art) continue;
    const name = articleSlug(art) + ".html";
    const sha = shaByName.has(name) ? shaByName.get(name) : null;
    await putRepoFile(env, "articles/" + name, renderArticlePage(art, articles), "article page " + name, sha);
    present.add(name);
    written += 1;
  }

  while (remove.length && removed < MAX_PAGE_OPS) {
    const name = remove.shift();
    const sha = shaByName.get(name);
    if (sha) await deleteRepoFile(env, "articles/" + name, sha, "remove stale article page " + name);
    present.delete(name);
    removed += 1;
  }

  let missing = 0;
  for (const art of articles) {
    const name = articleSlug(art) + ".html";
    if (present.has(name)) continue;
    if (written >= MAX_PAGE_OPS) {
      missing += 1;
      continue;
    }
    await putRepoFile(env, "articles/" + name, renderArticlePage(art, articles), "article page " + name, null);
    present.add(name);
    written += 1;
  }

  await env.ARTICLES_KV.put("pages_dirty", JSON.stringify(dirty));
  await env.ARTICLES_KV.put("pages_remove", JSON.stringify(remove));

  const pending = dirty.length + remove.length;
  return {
    ok: true,
    written,
    removed,
    pending,
    missing,
    total: articles.length,
    done: pending === 0 && missing === 0,
  };
}

/* ------------------------------ routes ------------------------------ */

async function handleLogin(env, body, ip, origin) {
  const username = String(body.username || "").trim().slice(0, 60);
  const password = String(body.password || "").slice(0, MAX_PASSWORD_LENGTH);
  const keys = await loginAttemptKeys(ip, username);

  let lockedUntil = 0;
  for (const key of keys) {
    const state = await readAttempts(env, key);
    if (state.until > lockedUntil) lockedUntil = state.until;
  }
  if (lockedUntil && Date.now() < lockedUntil) {
    const seconds = Math.ceil((lockedUntil - Date.now()) / 1000);
    return json({ error: "locked", seconds }, 429, origin);
  }

  const credential = await loadCredential(env);
  if (!credential) return json({ error: "not_configured" }, 500, origin);

  const userOk = timingSafeEqual(username, credential.username);
  const check = await verifyPassword(credential, password);

  if (userOk && check.ok) {
    await clearAttempts(env, keys);
    if (check.needsUpgrade) await saveCredential(env, credential.username, password);
    const token = await makeSessionToken(env, credential.username);
    return json({ ok: true, token, username: credential.username, expiresInMs: SESSION_TTL_MS }, 200, origin);
  }

  await noteFailure(env, keys);
  const state = await readAttempts(env, keys[0]);
  const attemptsLeft = state.until ? 0 : Math.max(0, MAX_FAILED_ATTEMPTS - state.count);
  return json({ error: "bad_credentials", attemptsLeft }, 401, origin);
}

async function handleChangeCredential(env, body, origin) {
  const username = String(body.username || "").trim();
  const password = String(body.password || "").slice(0, MAX_PASSWORD_LENGTH);
  const usernameError = validateUsername(username);
  if (usernameError) return json({ error: "invalid_username", message: usernameError }, 400, origin);
  const passwordError = validatePassword(password);
  if (passwordError) return json({ error: "invalid_password", message: passwordError }, 400, origin);
  await saveCredential(env, username, password);
  const token = await makeSessionToken(env, username);
  return json({ ok: true, token, username }, 200, origin);
}

async function handlePublish(env, body, origin) {
  let articles = await loadArticleList(env);
  const dirtyQueue = await readQueue(env, "pages_dirty");
  const removeQueue = await readQueue(env, "pages_remove");

  let mode = "";
  let changedIds = [];
  let removeNames = [];

  if (Array.isArray(body.articles)) {
    if (body.articles.length === 0) return json({ error: "articles_required" }, 400, origin);
    if (body.articles.length > MAX_ARTICLES) {
      return json({ error: "too_many_articles", max: MAX_ARTICLES, count: body.articles.length }, 413, origin);
    }
    const prepared = [];
    for (const art of body.articles) prepared.push(await normalizeArticle(env, art));
    const previousNames = articles.map((art) => articleSlug(art) + ".html");
    const nextNames = new Set(prepared.map((art) => articleSlug(art) + ".html"));
    removeNames = previousNames.filter((name) => !nextNames.has(name));
    articles = prepared;
    changedIds = prepared.map((art) => art.id);
    mode = "replace";
  } else if (body.article && body.article.id) {
    const item = await normalizeArticle(env, body.article);
    const index = articles.findIndex((art) => art.id === item.id);
    const next = articles.slice();
    if (index === -1) next.unshift(item);
    else next[index] = item;
    articles = next;
    changedIds = [item.id];
    mode = index === -1 ? "create" : "update";
  } else if (body.removeId) {
    const target = articles.find((art) => art.id === body.removeId);
    if (!target) return json({ error: "article_not_found" }, 404, origin);
    articles = articles.filter((art) => art.id !== body.removeId);
    removeNames = [articleSlug(target) + ".html"];
    mode = "delete";
  } else {
    return json({ error: "nothing_to_publish" }, 400, origin);
  }

  if (articles.length > MAX_ARTICLES) {
    return json({ error: "too_many_articles", max: MAX_ARTICLES, count: articles.length }, 413, origin);
  }

  let queue = dirtyQueue.slice();
  if (mode === "replace") {
    queue = articles.map((art) => art.id);
  } else {
    for (const id of changedIds) if (queue.indexOf(id) === -1) queue.push(id);
  }

  const files = await commitPublishedData(env, articles);
  await env.ARTICLES_KV.put("articles_snapshot", JSON.stringify(articles));
  await env.ARTICLES_KV.put("pages_dirty", JSON.stringify(queue));
  if (removeNames.length) {
    await env.ARTICLES_KV.put("pages_remove", JSON.stringify(removeQueue.concat(removeNames)));
  }

  return json(
    {
      ok: true,
      mode,
      count: articles.length,
      files,
      pendingPages: queue.length + removeNames.length + removeQueue.length,
      maxArticles: MAX_ARTICLES,
    },
    200,
    origin
  );
}

async function handleArticles(env, origin) {
  const raw = await env.ARTICLES_KV.get("articles_snapshot");
  if (!raw) return json({ articles: [] }, 200, origin);
  let articles = [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) articles = parsed;
  } catch (e) {}
  return new Response(JSON.stringify({ articles }), {
    status: 200,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "public, max-age=60",
      ...corsHeaders(origin),
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("origin") || "";

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(origin) });
    }

    if (origin && !ALLOWED_ORIGINS.includes(origin)) {
      return new Response(JSON.stringify({ error: "origin_not_allowed" }), {
        status: 403,
        headers: { "content-type": "application/json; charset=utf-8" },
      });
    }

    const ip = request.headers.get("cf-connecting-ip") || "local";

    try {
      if (url.pathname === "/api/health") {
        return json({ ok: true, time: new Date().toISOString() }, 200, origin);
      }

      if (!hasSessionSecret(env)) {
        return json({ error: "not_configured" }, 500, origin);
      }

      if (url.pathname === "/api/login" && request.method === "POST") {
        return await handleLogin(env, await request.json(), ip, origin);
      }

      if (url.pathname === "/api/articles" && request.method === "GET") {
        return await handleArticles(env, origin);
      }

      const session = await readSession(env, request);
      const needsAuth =
        url.pathname === "/api/publish" ||
        url.pathname === "/api/sync-pages" ||
        url.pathname === "/api/credential";
      if (needsAuth && !session) {
        return json({ error: "unauthorized" }, 401, origin);
      }

      if (url.pathname === "/api/credential" && request.method === "POST") {
        return await handleChangeCredential(env, await request.json(), origin);
      }

      if (url.pathname === "/api/publish" && request.method === "POST") {
        return await handlePublish(env, await request.json(), origin);
      }

      if (url.pathname === "/api/sync-pages" && request.method === "POST") {
        return json(await syncPagesBatch(env), 200, origin);
      }

      return json({ error: "not_found" }, 404, origin);
    } catch (error) {
      const status = error && error.status ? error.status : 500;
      return json({ error: "server_error", message: String((error && error.message) || error) }, status, origin);
    }
  },
};
