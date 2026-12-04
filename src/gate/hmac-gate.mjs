/**
 * Timing-safe HMAC-SHA256 PreToolUse human-approval gate.
 *
 * Cryptographically binds:
 *   (action, scope, artifactSha256, approverId, expiresAtIso, nonce)
 *
 * Enforces:
 * - Domain-separated length-prefixed canonical signing payload (no delimiter ambiguity)
 * - Constant-time signature comparison via crypto.timingSafeEqual
 * - Strict ISO-8601 expiration check with explicit timezone offset
 * - Single-use nonce replay-cache enforcement
 */

import crypto from "node:crypto";

const DOMAIN_TAG = "dmg:pretooluse:hmac-sha256:v1";
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const EXPLICIT_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/;

export class ReplayCache {
  constructor() {
    this._used = new Map();
  }

  /**
   * Removes entries whose token expiration has passed.
   */
  prune(nowMs = Date.now()) {
    for (const [key, expMs] of this._used.entries()) {
      if (expMs <= nowMs) {
        this._used.delete(key);
      }
    }
  }

  /**
   * Returns true if the nonce was newly recorded; false if already consumed (replay).
   */
  consume(nonce, expiresAtMs, nowMs = Date.now()) {
    this.prune(nowMs);
    if (this._used.has(nonce)) {
      return false;
    }
    this._used.set(nonce, expiresAtMs);
    return true;
  }

  has(nonce) {
    return this._used.has(nonce);
  }

  get size() {
    return this._used.size;
  }
}

export function computeArtifactSha256(content) {
  return crypto.createHash("sha256").update(content).digest("hex");
}

function encodeLengthPrefixed(fieldName, value) {
  const bytes = Buffer.from(String(value), "utf8");
  return `${fieldName}:${bytes.length}:${value}`;
}

/**
 * Produces an unambiguous, domain-separated canonical signing payload for the
 * 6-tuple (action, scope, artifactSha256, approverId, expiresAtIso, nonce).
 */
export function canonicalizeApprovalPayload({
  action,
  scope,
  artifactSha256,
  approverId,
  expiresAtIso,
  nonce
}) {
  return [
    DOMAIN_TAG,
    encodeLengthPrefixed("action", action),
    encodeLengthPrefixed("scope", scope),
    encodeLengthPrefixed("artifactSha256", artifactSha256),
    encodeLengthPrefixed("approverId", approverId),
    encodeLengthPrefixed("expiresAtIso", expiresAtIso),
    encodeLengthPrefixed("nonce", nonce)
  ].join("\n");
}

function validateSecret(secret) {
  if (typeof secret === "string") {
    return secret.length >= 16;
  }
  if (Buffer.isBuffer(secret)) {
    return secret.length >= 16;
  }
  return false;
}

function validateFields(fields) {
  if (!fields || typeof fields !== "object") {
    return "Approval payload must be an object.";
  }
  const requiredNonEmpty = ["action", "scope", "approverId", "nonce"];
  for (const key of requiredNonEmpty) {
    if (typeof fields[key] !== "string" || fields[key].trim().length === 0) {
      return `Field "${key}" must be a non-empty string.`;
    }
  }
  if (typeof fields.artifactSha256 !== "string" || !SHA256_HEX_RE.test(fields.artifactSha256)) {
    return 'Field "artifactSha256" must be a 64-character lowercase hex SHA-256 digest.';
  }
  if (typeof fields.expiresAtIso !== "string" || !EXPLICIT_ISO_RE.test(fields.expiresAtIso)) {
    return 'Field "expiresAtIso" must be a valid ISO-8601 timestamp with explicit UTC Z or offset.';
  }
  const expMs = Date.parse(fields.expiresAtIso);
  if (Number.isNaN(expMs)) {
    return 'Field "expiresAtIso" is not a parseable date.';
  }
  return null;
}

function signCanonical(canonicalPayload, secret) {
  return crypto.createHmac("sha256", secret).update(canonicalPayload, "utf8").digest("hex");
}

/**
 * Mints a signed HMAC-SHA256 PreToolUse human-approval token.
 */
export function mintApprovalToken(
  { action, scope, artifactSha256, approverId, expiresAtIso, nonce },
  secret
) {
  if (!validateSecret(secret)) {
    throw new Error("HMAC signing secret must be a string or Buffer of at least 16 bytes.");
  }

  const resolvedNonce =
    typeof nonce === "string" && nonce.trim().length > 0
      ? nonce
      : crypto.randomBytes(16).toString("hex");

  const payload = {
    action,
    scope,
    artifactSha256,
    approverId,
    expiresAtIso,
    nonce: resolvedNonce
  };

  const validationError = validateFields(payload);
  if (validationError) {
    throw new Error(validationError);
  }

  const canonical = canonicalizeApprovalPayload(payload);
  const signature = signCanonical(canonical, secret);

  return {
    version: 1,
    algorithm: "HMAC-SHA256",
    payload,
    signature
  };
}

/**
 * Verifies an HMAC-SHA256 PreToolUse approval token against the expected
 * (action, scope, artifactSha256), enforces strict expiration, performs constant-time
 * HMAC comparison, and consumes the single-use nonce in replayCache.
 */
export function verifyApprovalGate({
  token,
  expectedAction,
  expectedScope,
  expectedArtifactSha256,
  secret,
  replayCache,
  nowIso
} = {}) {
  const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
  if (Number.isNaN(nowMs)) {
    return {
      allowed: false,
      reason: "INVALID_CLOCK",
      message: "Verification clock timestamp is invalid."
    };
  }

  if (!validateSecret(secret)) {
    return {
      allowed: false,
      reason: "INVALID_SECRET",
      message: "Verification secret is missing or below minimum 16-byte length."
    };
  }

  if (!token || typeof token !== "object" || !token.payload || typeof token.signature !== "string") {
    return {
      allowed: false,
      reason: "MALFORMED_TOKEN",
      message: "Approval token must contain payload object and hex signature string."
    };
  }

  const fieldError = validateFields(token.payload);
  if (fieldError) {
    return {
      allowed: false,
      reason: "MALFORMED_PAYLOAD",
      message: fieldError
    };
  }

  if (!SHA256_HEX_RE.test(token.signature)) {
    return {
      allowed: false,
      reason: "MALFORMED_SIGNATURE",
      message: "Signature must be a 64-character lowercase hex HMAC-SHA256 digest."
    };
  }

  // Verify timing-safe HMAC signature before checking binding or consuming replay cache.
  const canonical = canonicalizeApprovalPayload(token.payload);
  const expectedSigHex = signCanonical(canonical, secret);
  const expectedBuf = Buffer.from(expectedSigHex, "hex");
  const providedBuf = Buffer.from(token.signature, "hex");

  if (
    expectedBuf.length !== providedBuf.length ||
    !crypto.timingSafeEqual(expectedBuf, providedBuf)
  ) {
    return {
      allowed: false,
      reason: "INVALID_SIGNATURE",
      message: "HMAC-SHA256 signature verification failed."
    };
  }

  // Enforce strict binding to the requested tool call parameters.
  if (expectedAction !== undefined && token.payload.action !== expectedAction) {
    return {
      allowed: false,
      reason: "ACTION_MISMATCH",
      message: `Token action "${token.payload.action}" does not match expected "${expectedAction}".`
    };
  }
  if (expectedScope !== undefined && token.payload.scope !== expectedScope) {
    return {
      allowed: false,
      reason: "SCOPE_MISMATCH",
      message: `Token scope "${token.payload.scope}" does not match expected "${expectedScope}".`
    };
  }
  if (
    expectedArtifactSha256 !== undefined &&
    token.payload.artifactSha256 !== expectedArtifactSha256
  ) {
    return {
      allowed: false,
      reason: "ARTIFACT_HASH_MISMATCH",
      message: "Token artifactSha256 does not match the target artifact digest."
    };
  }

  // Enforce strict expiration (token is invalid at or after expiresAtIso).
  const expiresAtMs = Date.parse(token.payload.expiresAtIso);
  if (nowMs >= expiresAtMs) {
    return {
      allowed: false,
      reason: "TOKEN_EXPIRED",
      message: `Approval token expired at ${token.payload.expiresAtIso}.`,
      expiresAtIso: token.payload.expiresAtIso
    };
  }

  // Enforce single-use replay protection.
  if (replayCache instanceof ReplayCache) {
    const fresh = replayCache.consume(token.payload.nonce, expiresAtMs, nowMs);
    if (!fresh) {
      return {
        allowed: false,
        reason: "TOKEN_REPLAYED",
        message: `Nonce "${token.payload.nonce}" has already been consumed.`
      };
    }
  } else {
    return {
      allowed: false,
      reason: "MISSING_REPLAY_CACHE",
      message: "ReplayCache instance is required for fail-closed single-use enforcement."
    };
  }

  return {
    allowed: true,
    reason: "APPROVED",
    verifiedAt: new Date(nowMs).toISOString(),
    approverId: token.payload.approverId,
    action: token.payload.action,
    scope: token.payload.scope,
    artifactSha256: token.payload.artifactSha256,
    nonce: token.payload.nonce,
    expiresAtIso: token.payload.expiresAtIso
  };
}
