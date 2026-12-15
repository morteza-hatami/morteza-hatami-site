// Upload the static site to Arvan Object Storage with SigV4 signing.
// Runs in CI: AK and SK come from repository secrets.
import { createHash, createHmac } from "node:crypto";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

const ACCESS = process.env.AK;
const SECRET = process.env.SK;
const REGION = process.env.REGION || "ir-central1";
const HOST = `s3.${REGION}.arvanstorage.ir`;
const BUCKET = process.env.BUCKET || "mortezahatami-site";
const ROOT = process.env.ROOT || process.cwd();
const SKIP = new Set(["CNAME", "worker", "scripts", "node_modules"]);

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".woff2": "font/woff2",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const hmac = (k, s) => createHmac("sha256", k).update(s).digest();

function fail(message) {
  // ASCII-only annotation so GitHub always shows it, plus readable console output.
  const hex = Buffer.from(message, "utf8").toString("hex").slice(0, 900);
  console.log(`::error::ARVAN_SYNC_FAILED hex=${hex}`);
  console.error(message);
  process.exit(1);
}

if (!ACCESS || !SECRET) {
  fail("ARVAN_ACCESS_KEY یا ARVAN_SECRET_KEY تنظیم نشده است (Secret مخزن را چک کنید).");
}

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (SKIP.has(name) || name === ".git" || name.startsWith(".")) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

function sign(key, body, type) {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const date = amzDate.slice(0, 8);
  const payloadHash = sha256(body);
  const canonicalUri = "/" + [BUCKET, ...key.split("/")].map(encodeURIComponent).join("/");
  const signedHeaders = "content-type;host;x-amz-content-sha256;x-amz-date";
  const canonicalHeaders =
    `content-type:${type}\n` +
    `host:${HOST}\n` +
    `x-amz-content-sha256:${payloadHash}\n` +
    `x-amz-date:${amzDate}\n`;
  const canonicalRequest = [
    "PUT",
    canonicalUri,
    "",
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");
  const scope = `${date}/${REGION}/s3/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    scope,
    sha256(canonicalRequest),
  ].join("\n");
  let k = hmac("AWS4" + SECRET, date);
  k = hmac(k, REGION);
  k = hmac(k, "s3");
  k = hmac(k, "aws4_request");
  const signature = createHmac("sha256", k).update(stringToSign).digest("hex");
  return {
    amzDate,
    payloadHash,
    auth: `AWS4-HMAC-SHA256 Credential=${ACCESS}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

// CORS لازم است تا پنل ادمین بتواند مستقیم از مرورگر در باکت آپلود کند.
async function setBucketCors() {
  const xml = '<?xml version="1.0" encoding="UTF-8"?><CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod><AllowedMethod>HEAD</AllowedMethod><AllowedMethod>PUT</AllowedMethod><AllowedHeader>*</AllowedHeader><ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>3600</MaxAgeSeconds></CORSRule></CORSConfiguration>';
  const body = Buffer.from(xml, "utf8");
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const date = amzDate.slice(0, 8);
  const payloadHash = sha256(body);
  const canonicalUri = "/" + BUCKET;
  const signedHeaders = "content-type;host;x-amz-content-sha256;x-amz-date";
  const canonicalHeaders =
    "content-type:application/xml\n" +
    `host:${HOST}\n` +
    `x-amz-content-sha256:${payloadHash}\n` +
    `x-amz-date:${amzDate}\n`;
  const canonicalRequest = [
    "PUT",
    canonicalUri,
    "cors=",
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");
  const scope = `${date}/${REGION}/s3/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256(canonicalRequest)].join("\n");
  let k = hmac("AWS4" + SECRET, date);
  k = hmac(k, REGION);
  k = hmac(k, "s3");
  k = hmac(k, "aws4_request");
  const signature = createHmac("sha256", k).update(stringToSign).digest("hex");
  const auth = `AWS4-HMAC-SHA256 Credential=${ACCESS}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  const res = await fetch(`https://${HOST}/${BUCKET}?cors=`, {
    method: "PUT",
    headers: {
      Authorization: auth,
      "content-type": "application/xml",
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate,
    },
    body,
  });
  if (res.ok) console.log("bucket CORS updated");
  else console.log(`bucket CORS failed: ${res.status} ${(await res.text()).slice(0, 200)}`);
}
try {
  await setBucketCors();
} catch (e) {
  console.log("bucket CORS error: " + e.message);
}

const files = walk(ROOT);
let ok = 0;
const failed = [];
for (const file of files) {
  const rel = relative(ROOT, file).split(sep).join("/");
  const ext = rel.slice(rel.lastIndexOf("."));
  const type = TYPES[ext] || "application/octet-stream";
  const body = readFileSync(file);
  const { amzDate, payloadHash, auth } = sign(rel, body, type);
  const url = `https://${HOST}/${[BUCKET, ...rel.split("/")].map(encodeURIComponent).join("/")}`;
  const res = await fetch(url, {
    method: "PUT",
    headers: {
      Authorization: auth,
      "content-type": type,
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate,
      "cache-control":
        rel.startsWith("images/") || rel.startsWith("fonts/")
          ? "public, max-age=31536000, immutable"
          : "public, max-age=600",
    },
    body,
  });
  if (res.ok) ok++;
  else failed.push(`${rel} -> ${res.status} ${(await res.text()).slice(0, 300)}`);
}
console.log(`uploaded ${ok}/${files.length}`);
if (failed.length) fail("آپلود ناموفق:\n" + failed.join("\n"));
