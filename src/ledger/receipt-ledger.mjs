/**
 * Append-only hash-chained SHA-256 JSONL receipt ledger and synchronous
 * PostToolUse compliance verdict compiler.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const GENESIS_HASH = "0".repeat(64);
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/**
 * Deterministic canonical JSON serialization with sorted object keys.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const key of keys) {
    if (value[key] === undefined) {
      continue;
    }
    pairs.push(`${JSON.stringify(key)}:${canonicalJson(value[key])}`);
  }
  return `{${pairs.join(",")}}`;
}

export function sha256Hex(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function computeEntryHash({ seq, timestamp, kind, data, prevHash }) {
  return sha256Hex(canonicalJson({ seq, timestamp, kind, data, prevHash }));
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  if (!SHA256_HEX_RE.test(a) || !SHA256_HEX_RE.test(b)) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

/**
 * Verifies a hash-chained JSONL ledger string from genesis to head.
 */
export function verifyChainFromText(jsonlText) {
  if (typeof jsonlText !== "string") {
    return {
      valid: false,
      count: 0,
      headHash: GENESIS_HASH,
      errors: [{ line: 0, seq: null, reason: "INVALID_INPUT", message: "Ledger content must be a string." }]
    };
  }

  const rawLines = jsonlText.split(/\r?\n/);
  const errors = [];
  let expectedSeq = 0;
  let expectedPrevHash = GENESIS_HASH;
  let headHash = GENESIS_HASH;

  for (let i = 0; i < rawLines.length; i += 1) {
    const raw = rawLines[i];
    if (raw.trim().length === 0) {
      continue;
    }
    const lineNum = i + 1;
    let entry;
    try {
      entry = JSON.parse(raw);
    } catch (err) {
      errors.push({
        line: lineNum,
        seq: expectedSeq,
        reason: "MALFORMED_JSON",
        message: `Line ${lineNum} is not valid JSON: ${err.message}`
      });
      continue;
    }

    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      errors.push({
        line: lineNum,
        seq: expectedSeq,
        reason: "INVALID_ENTRY_SHAPE",
        message: `Line ${lineNum} must be a JSON object.`
      });
      continue;
    }

    if (entry.seq !== expectedSeq) {
      errors.push({
        line: lineNum,
        seq: entry.seq ?? null,
        reason: "SEQUENCE_MISMATCH",
        message: `Expected seq ${expectedSeq}, found ${String(entry.seq)}.`
      });
    }

    if (!timingSafeHexEqual(entry.prevHash, expectedPrevHash)) {
      errors.push({
        line: lineNum,
        seq: entry.seq ?? expectedSeq,
        reason: "PREV_HASH_MISMATCH",
        message: `Entry seq ${expectedSeq} prevHash does not match previous entryHash.`
      });
    }

    if (typeof entry.timestamp !== "string" || typeof entry.kind !== "string") {
      errors.push({
        line: lineNum,
        seq: entry.seq ?? expectedSeq,
        reason: "MISSING_REQUIRED_FIELDS",
        message: `Line ${lineNum} is missing string timestamp or kind.`
      });
    } else {
      const recomputed = computeEntryHash({
        seq: entry.seq,
        timestamp: entry.timestamp,
        kind: entry.kind,
        data: entry.data ?? null,
        prevHash: entry.prevHash
      });
      if (!timingSafeHexEqual(entry.entryHash, recomputed)) {
        errors.push({
          line: lineNum,
          seq: entry.seq ?? expectedSeq,
          reason: "ENTRY_HASH_MISMATCH",
          message: `Entry seq ${String(entry.seq)} entryHash failed SHA-256 verification (tamper detected).`
        });
      }
    }

    if (typeof entry.entryHash === "string" && SHA256_HEX_RE.test(entry.entryHash)) {
      expectedPrevHash = entry.entryHash;
      headHash = entry.entryHash;
    }
    expectedSeq += 1;
  }

  return {
    valid: errors.length === 0,
    count: expectedSeq,
    headHash,
    errors
  };
}

/**
 * Verifies a hash-chained JSONL ledger file on disk.
 */
export function verifyChain(ledgerPath) {
  if (typeof ledgerPath !== "string" || ledgerPath.trim().length === 0) {
    return {
      valid: false,
      count: 0,
      headHash: GENESIS_HASH,
      errors: [{ line: 0, seq: null, reason: "INVALID_PATH", message: "Ledger path must be a non-empty string." }]
    };
  }
  if (!fs.existsSync(ledgerPath)) {
    return {
      valid: false,
      count: 0,
      headHash: GENESIS_HASH,
      errors: [{ line: 0, seq: null, reason: "LEDGER_NOT_FOUND", message: `Ledger file not found: ${ledgerPath}` }]
    };
  }
  const text = fs.readFileSync(ledgerPath, "utf8");
  return verifyChainFromText(text);
}

/**
 * Appends a new hash-chained receipt entry to a JSONL file.
 * Fails closed if the existing file fails chain verification.
 */
export function appendReceipt(ledgerPath, { kind, data = null, timestamp } = {}) {
  if (typeof ledgerPath !== "string" || ledgerPath.trim().length === 0) {
    throw new Error("ledgerPath must be a non-empty string.");
  }
  if (typeof kind !== "string" || kind.trim().length === 0) {
    throw new Error("Receipt kind must be a non-empty string.");
  }

  let seq = 0;
  let prevHash = GENESIS_HASH;

  if (fs.existsSync(ledgerPath)) {
    const existingText = fs.readFileSync(ledgerPath, "utf8");
    const status = verifyChainFromText(existingText);
    if (!status.valid) {
      throw new Error(
        `Refusing to append to corrupted ledger (${status.errors[0]?.reason ?? "UNKNOWN_ERROR"}): ${status.errors[0]?.message ?? ""}`
      );
    }
    seq = status.count;
    prevHash = status.headHash;
  } else {
    fs.mkdirSync(path.dirname(ledgerPath), { recursive: true });
  }

  const resolvedTimestamp = timestamp ?? new Date().toISOString();
  const entryHash = computeEntryHash({
    seq,
    timestamp: resolvedTimestamp,
    kind,
    data,
    prevHash
  });

  const entry = {
    seq,
    timestamp: resolvedTimestamp,
    kind,
    data,
    prevHash,
    entryHash
  };

  fs.appendFileSync(ledgerPath, `${canonicalJson(entry)}\n`, "utf8");
  return entry;
}

const PRIVILEGED_VERDICTS = new Set([
  "approved",
  "ready_to_merge",
  "allow",
  "allowed",
  "pass",
  "passed",
  "merge"
]);

const KNOWN_VERDICTS = new Set([
  ...PRIVILEGED_VERDICTS,
  "rejected",
  "blocked",
  "changes_requested",
  "needs_review"
]);

/**
 * Synchronous PostToolUse compliance compiler.
 *
 * Mechanically rejects any privileged verdict ("approved", "ready_to_merge", etc.)
 * whenever ANY guardrail violation, failed check, missing/rejected approval gate,
 * blocked quiet-hours result, or invalid receipt ledger is present.
 */
export function compileVerdict({
  requestedVerdict,
  guardrailReports = [],
  checks = [],
  approvalVerification = null,
  requireApproval = true,
  quietHoursCheck = null,
  ledgerVerification = null
} = {}) {
  const normalizedRequested =
    typeof requestedVerdict === "string" ? requestedVerdict.trim().toLowerCase() : "";

  const reasons = [];

  if (!normalizedRequested || !KNOWN_VERDICTS.has(normalizedRequested)) {
    reasons.push({
      code: "UNKNOWN_REQUESTED_VERDICT",
      message: `Unrecognized requestedVerdict: ${String(requestedVerdict)}`
    });
  }

  // 1. Inspect guardrail reports (fail closed on malformed report or any violation)
  let totalViolations = 0;
  if (!Array.isArray(guardrailReports)) {
    reasons.push({
      code: "INVALID_GUARDRAIL_REPORTS",
      message: "guardrailReports must be an array."
    });
  } else {
    for (let i = 0; i < guardrailReports.length; i += 1) {
      const report = guardrailReports[i];
      if (!report || typeof report !== "object") {
        reasons.push({
          code: "MALFORMED_GUARDRAIL_REPORT",
          message: `Guardrail report at index ${i} is malformed.`
        });
        continue;
      }
      const violationList = Array.isArray(report.violations) ? report.violations : null;
      if (violationList === null) {
        reasons.push({
          code: "MALFORMED_GUARDRAIL_REPORT",
          message: `Guardrail report at index ${i} is missing violations array.`
        });
        continue;
      }
      if (violationList.length > 0 || report.passed !== true) {
        totalViolations += violationList.length;
        const ruleIds = [...new Set(violationList.map((v) => v.ruleId ?? "UNKNOWN"))];
        reasons.push({
          code: "GUARDRAIL_VIOLATION",
          message: `Guardrail scan failed with ${violationList.length} violation(s): ${ruleIds.join(", ") || "passed=false"}.`,
          ruleIds
        });
      }
    }
  }

  // 2. Inspect engineering checks (tests, lint, typecheck, build, etc.)
  let failedChecks = 0;
  if (!Array.isArray(checks)) {
    reasons.push({
      code: "INVALID_CHECKS",
      message: "checks must be an array."
    });
  } else {
    for (let i = 0; i < checks.length; i += 1) {
      const check = checks[i];
      if (!check || typeof check !== "object") {
        failedChecks += 1;
        reasons.push({
          code: "FAILED_CHECK",
          message: `Check entry at index ${i} is malformed.`
        });
        continue;
      }
      const name = check.name ?? `check_${i}`;
      const statusFailed =
        typeof check.status === "string" && check.status.toLowerCase() !== "passed";
      const exitFailed = typeof check.exitCode === "number" && check.exitCode !== 0;
      const explicitFailed = check.passed !== true;

      if (explicitFailed || statusFailed || exitFailed) {
        failedChecks += 1;
        reasons.push({
          code: "FAILED_CHECK",
          message: `Check "${name}" failed (passed=${String(check.passed)}, status=${String(check.status ?? "n/a")}, exitCode=${String(check.exitCode ?? "n/a")}).`,
          checkName: name
        });
      }
    }
  }

  // 3. Enforce PreToolUse HMAC approval verification when required
  if (requireApproval) {
    if (!approvalVerification || typeof approvalVerification !== "object") {
      reasons.push({
        code: "MISSING_APPROVAL_TOKEN",
        message: "Human approval verification result is missing."
      });
    } else if (approvalVerification.allowed !== true) {
      reasons.push({
        code: "APPROVAL_GATE_REJECTED",
        message: `Approval gate rejected request: ${approvalVerification.reason ?? "UNKNOWN"}.`
      });
    }
  }

  // 4. Enforce quiet hours result if supplied
  if (quietHoursCheck !== null && quietHoursCheck !== undefined) {
    if (typeof quietHoursCheck !== "object" || quietHoursCheck.allowed !== true) {
      reasons.push({
        code: "QUIET_HOURS_BLOCKED",
        message: `Quiet hours gate blocked action: ${quietHoursCheck?.reason ?? "INVALID_RESULT"}.`
      });
    }
  }

  // 5. Enforce receipt ledger verification if supplied
  if (ledgerVerification !== null && ledgerVerification !== undefined) {
    if (typeof ledgerVerification !== "object" || ledgerVerification.valid !== true) {
      reasons.push({
        code: "INVALID_RECEIPT_LEDGER",
        message: "Receipt ledger hash chain verification failed."
      });
    }
  }

  const isPrivilegedRequest = PRIVILEGED_VERDICTS.has(normalizedRequested);
  const blocked = reasons.length > 0;

  let finalVerdict;
  let allowed;
  if (blocked) {
    finalVerdict = "rejected";
    allowed = false;
  } else if (isPrivilegedRequest) {
    finalVerdict = normalizedRequested;
    allowed = true;
  } else {
    finalVerdict = normalizedRequested;
    allowed = false;
  }

  const summary = {
    guardrailReportsChecked: Array.isArray(guardrailReports) ? guardrailReports.length : 0,
    totalViolations,
    checksEvaluated: Array.isArray(checks) ? checks.length : 0,
    failedChecks,
    approvalVerified: Boolean(approvalVerification && approvalVerification.allowed === true),
    rejectionCount: reasons.length
  };

  const verdictPayload = {
    verdict: finalVerdict,
    requestedVerdict: normalizedRequested || String(requestedVerdict ?? ""),
    allowed,
    reasons,
    summary
  };

  return {
    ...verdictPayload,
    verdictSha256: sha256Hex(canonicalJson(verdictPayload))
  };
}
