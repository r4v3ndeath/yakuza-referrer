#!/usr/bin/env node
import "dotenv/config";
import crypto from "crypto";
import fs from "node:fs";
import path from "node:path";
import { URL } from "node:url";

const args = process.argv.slice(2);
let targetUrl;
let expiresIn;
let expiresAt;
let permanent = false;
let imageFilePath;
let imageBase64;
let imageMime;

for (let i = 0; i < args.length; i += 1) {
  const arg = args[i];
  if (!arg.startsWith("--") && !targetUrl) {
    targetUrl = arg;
    continue;
  }

  if (arg === "--no-expiration" || arg === "--permanent") {
    permanent = true;
    continue;
  }

  if (arg === "--expires-in") {
    const value = Number(args[i + 1]);
    if (!Number.isFinite(value) || value <= 0) {
      console.error("`--expires-in` expects an integer > 0 (seconds).");
      process.exit(1);
    }
    expiresIn = value;
    i += 1;
    continue;
  }

  if (arg === "--expires-at") {
    const value = Number(args[i + 1]);
    if (!Number.isFinite(value) || value <= Math.floor(Date.now() / 1000)) {
      console.error("`--expires-at` expects a future Unix timestamp (seconds).");
      process.exit(1);
    }
    expiresAt = value;
    i += 1;
    continue;
  }

  if (arg === "--image-file") {
    imageFilePath = args[i + 1];
    if (!imageFilePath) {
      console.error("`--image-file` expects a path to an image.");
      process.exit(1);
    }
    i += 1;
    continue;
  }

  if (arg === "--image-base64") {
    imageBase64 = args[i + 1];
    if (!imageBase64) {
      console.error("`--image-base64` expects a base64 string.");
      process.exit(1);
    }
    i += 1;
    continue;
  }

  if (arg === "--image-mime") {
    imageMime = args[i + 1];
    if (!imageMime) {
      console.error("`--image-mime` expects a MIME type (e.g. image/png).");
      process.exit(1);
    }
    i += 1;
    continue;
  }

  console.error(`Unknown argument: ${arg}`);
  process.exit(1);
}

if (!targetUrl) {
  console.error(
    "Usage: npm run hash \"https://your-url\" [--expires-in 3600 | --expires-at 1734650000 | --no-expiration]"
  );
  process.exit(1);
}

try {
  // Throws if targetUrl is not a valid absolute URL
  new URL(targetUrl);
} catch {
  console.error("Invalid URL. Provide an absolute URL.");
  process.exit(1);
}

const secret = process.env.SECRET_REFERRER;
if (!secret) {
  console.error("SECRET_REFERRER is not defined. Set it in .env or export it.");
  process.exit(1);
}

if (permanent && (expiresIn || expiresAt)) {
  console.error("Do not combine --no-expiration with --expires-in/--expires-at.");
  process.exit(1);
}

if (imageFilePath && imageBase64) {
  console.error("Choose either --image-file or --image-base64, not both.");
  process.exit(1);
}

const mimeFromExtension = (filename) => {
  const ext = path.extname(filename).toLowerCase();
  switch (ext) {
    case ".png":
      return "image/png";
    case ".jpg":
    case ".jpeg":
      return "image/jpeg";
    case ".gif":
      return "image/gif";
    case ".webp":
      return "image/webp";
    case ".svg":
      return "image/svg+xml";
    default:
      return null;
  }
};

let finalImageBase64 = imageBase64 ? imageBase64.trim() : null;
let finalImageMime = imageMime ? imageMime.trim() : null;

if (finalImageBase64?.startsWith("data:")) {
  const match = /^data:([^;]+);base64,(.+)$/i.exec(finalImageBase64);
  if (!match) {
    console.error("Invalid data URL passed to --image-base64.");
    process.exit(1);
  }
  finalImageMime = finalImageMime || match[1];
  finalImageBase64 = match[2];
}

if (imageFilePath) {
  const resolved = path.resolve(imageFilePath);
  if (!fs.existsSync(resolved)) {
    console.error(`Image file not found: ${resolved}`);
    process.exit(1);
  }
  const buffer = fs.readFileSync(resolved);
  finalImageBase64 = buffer.toString("base64");
  if (!finalImageMime) {
    finalImageMime = mimeFromExtension(resolved) || "application/octet-stream";
  }
}

if (finalImageBase64 && !finalImageMime) {
  finalImageMime = "image/png";
}

const finalExpiresAt =
  permanent ? null : expiresAt || Math.floor(Date.now() / 1000) + (expiresIn || 3600);

function encryptPayload(payload) {
  const key = crypto.createHash("sha256").update(secret).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(payload, "utf8"),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();
  const combined = Buffer.concat([iv, encrypted, authTag]);
  return combined
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

const expiresPayload = permanent ? "permanent" : finalExpiresAt;
const payload = {
  url: targetUrl,
  expiresAt: expiresPayload,
};

if (finalImageBase64) {
  payload.image = {
    data: finalImageBase64,
    mime: finalImageMime,
  };
}

const hash = encryptPayload(JSON.stringify(payload));

console.log(`Hash: ${hash}`);
console.log(`Target: http://localhost:${process.env.PORT || 3000}/url/${hash}`);
if (permanent) {
  console.log("Expires: never");
} else {
  const expiresIso = new Date(finalExpiresAt * 1000).toISOString();
  console.log(`Expires (unix): ${finalExpiresAt}`);
  console.log(`Expires (ISO):  ${expiresIso}`);
}
if (finalImageBase64) {
  console.log(`Image attached (${finalImageMime}, ${Math.ceil(finalImageBase64.length / 1024)} KB encoded).`);
}
