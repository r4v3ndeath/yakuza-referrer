import crypto from "crypto";
import { BadPayload, ExpiredUrl, InvalidHash } from "../errors/CryptoErrors.js";

const SECRET = process.env.SECRET_REFERRER;

function b64urlDecode(input) {
  const pad = "=".repeat((4 - (input.length % 4)) % 4);
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/") + pad;
  return Buffer.from(b64, "base64");
}

function parsePayload(rawPayload) {
  try {
    const parsed = JSON.parse(rawPayload);
    if (typeof parsed !== "object" || parsed === null) {
      throw new Error("not an object");
    }
    if (typeof parsed.url !== "string") {
      throw new BadPayload("INVALID HASH URL!");
    }
    return parsed;
  } catch (err) {
    if (err instanceof BadPayload) {
      throw err;
    }
    // fallback to legacy `url|expires`
    const sep = rawPayload.lastIndexOf("|");
    if (sep === -1) throw new BadPayload("INVALID HASH URL!");
    return {
      url: rawPayload.slice(0, sep),
      expiresAt: rawPayload.slice(sep + 1),
    };
  }
}

export function decryptUrl(hash) {
  try {
    const raw = b64urlDecode(hash);

    if (raw.length < 12 + 16) {
      throw new BadPayload("INVALID HASH URL!");
    }

    const iv = raw.subarray(0, 12);
    const data = raw.subarray(12);

    const key = crypto.createHash("sha256").update(SECRET).digest();

    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);

    const ciphertext = data.subarray(0, data.length - 16);
    const authTag = data.subarray(data.length - 16);

    if (authTag.length !== 16) {
      throw new BadPayload("INVALID HASH URL!");
    }

    decipher.setAuthTag(authTag);

    const decrypted = decipher.update(ciphertext, undefined, "utf8") + decipher.final("utf8");
    const payload = parsePayload(decrypted);

    const expiresRaw =
      payload.expiresAt ?? payload.expires ?? payload.expire ?? payload.expiration;
    const isPermanent = expiresRaw === "permanent" || payload.permanent === true;

    if (!isPermanent) {
      const expiresAt = Number(expiresRaw);
      if (!Number.isFinite(expiresAt)) {
        throw new BadPayload("INVALID HASH URL!");
      }
      if (Date.now() / 1000 > expiresAt) {
        throw new ExpiredUrl("INVALID HASH URL!");
      }
    }

    const sanitized = {
      url: payload.url,
      permanent: isPermanent,
      expiresAt: isPermanent ? null : Number(expiresRaw),
      image: undefined,
    };

    if (payload.image) {
      if (typeof payload.image === "string") {
        sanitized.image = {
          data: payload.image,
          mime: "image/png",
        };
      } else if (
        typeof payload.image === "object" &&
        typeof payload.image.data === "string"
      ) {
        sanitized.image = {
          data: payload.image.data,
          mime:
            typeof payload.image.mime === "string" && payload.image.mime.length > 0
              ? payload.image.mime
              : "image/png",
        };
      }
    }

    return sanitized;
  } catch (err) {
    const msg = String(err?.message || "");
    if (
      msg.includes("Invalid authentication tag") ||
      msg.includes("unable to authenticate") ||
      msg.includes("Unsupported state")
    ) {
      throw new InvalidHash("INVALID HASH URL!");
    }
    throw err;
  }
}
