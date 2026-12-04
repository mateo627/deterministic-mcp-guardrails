import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import { checkQuietHours, extractAreaCode } from "../src/engine/quiet-hours.mjs";
import {
  scanSqlMigration,
  scanJsSource,
  scanHtmlSource
} from "../src/engine/static-guardrails.mjs";
import {
  ReplayCache,
  computeArtifactSha256,
  mintApprovalToken,
  verifyApprovalGate
} from "../src/gate/hmac-gate.mjs";
import {
  GENESIS_HASH,
  appendReceipt,
  verifyChain,
  verifyChainFromText,
  compileVerdict
} from "../src/ledger/receipt-ledger.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SERVER_PATH = path.resolve(__dirname, "../src/mcp/server.mjs");

// Assemble synthetic test patterns dynamically so secret scanners never flag test fixtures.
const SYNTHETIC_GH_TOKEN = ["ghp", "FakeToken0123456789abcd"].join("_");
const SYNTHETIC_SK_TOKEN = ["sk", "fake0123456789abcdef0123"].join("-");
const SYNTHETIC_AWS_KEY = ["AKIA", "0000000000000000"].join("");
const SYNTHETIC_PEM_HEADER = ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ");

test("quiet-hours: allows calling during 08:00-20:59 local time and blocks outside", () => {
  // 2026-06-15T13:00:00Z -> 09:00 EDT in New York (212) -> allowed
  const nyAllowed = checkQuietHours({
    areaCode: "212",
    timestampIso: "2026-06-15T13:00:00Z"
  });
  assert.equal(nyAllowed.allowed, true);
  assert.equal(nyAllowed.reason, "ALLOWED_CALLING_WINDOW");
  assert.equal(nyAllowed.timezone, "America/New_York");
  assert.equal(nyAllowed.localHour, 9);

  // Exact lower boundary 08:00:00 EDT -> 12:00:00Z -> allowed
  const lowerAllowed = checkQuietHours({
    areaCode: "212",
    timestampIso: "2026-06-15T12:00:00Z"
  });
  assert.equal(lowerAllowed.allowed, true);

  // One second before lower boundary 07:59:59 EDT -> 11:59:59Z -> blocked
  const lowerBlocked = checkQuietHours({
    areaCode: "212",
    timestampIso: "2026-06-15T11:59:59Z"
  });
  assert.equal(lowerBlocked.allowed, false);
  assert.equal(lowerBlocked.reason, "QUIET_HOURS_BLOCKED");

  // One second before upper boundary 20:59:59 EDT -> 2026-06-16T00:59:59Z -> allowed
  const upperAllowed = checkQuietHours({
    areaCode: "212",
    timestampIso: "2026-06-16T00:59:59Z"
  });
  assert.equal(upperAllowed.allowed, true);

  // Exact upper boundary 21:00:00 EDT -> 2026-06-16T01:00:00Z -> blocked
  const upperBlocked = checkQuietHours({
    areaCode: "212",
    timestampIso: "2026-06-16T01:00:00Z"
  });
  assert.equal(upperBlocked.allowed, false);
  assert.equal(upperBlocked.reason, "QUIET_HOURS_BLOCKED");
});

test("quiet-hours: handles Hawaii, Alaska, Puerto Rico, Arizona no-DST, and DST transitions", () => {
  // Hawaii (808, UTC-10 year-round): 2026-06-15T18:00:00Z -> 08:00 local -> allowed
  const hi = checkQuietHours({ phoneNumber: "+1 (808) 555-0101", timestampIso: "2026-06-15T18:00:00Z" });
  assert.equal(hi.allowed, true);
  assert.equal(hi.timezone, "Pacific/Honolulu");
  assert.equal(hi.localHour, 8);

  // Alaska (907, AKDT UTC-8 in summer): 2026-06-15T15:30:00Z -> 07:30 local -> blocked
  const ak = checkQuietHours({ areaCode: "907", timestampIso: "2026-06-15T15:30:00Z" });
  assert.equal(ak.allowed, false);
  assert.equal(ak.timezone, "America/Anchorage");
  assert.equal(ak.localHour, 7);

  // Puerto Rico (787, AST UTC-4 year-round): 2026-01-15T12:00:00Z -> 08:00 local -> allowed
  const pr = checkQuietHours({ areaCode: "787", timestampIso: "2026-01-15T12:00:00Z" });
  assert.equal(pr.allowed, true);
  assert.equal(pr.timezone, "America/Puerto_Rico");
  assert.equal(pr.localHour, 8);

  // Arizona (602, MST UTC-7 no DST): in July, 14:30Z is 07:30 in Phoenix (blocked) vs 08:30 in Denver (303, allowed)
  const az = checkQuietHours({ areaCode: "602", timestampIso: "2026-07-10T14:30:00Z" });
  const co = checkQuietHours({ areaCode: "303", timestampIso: "2026-07-10T14:30:00Z" });
  assert.equal(az.allowed, false);
  assert.equal(az.localHour, 7);
  assert.equal(co.allowed, true);
  assert.equal(co.localHour, 8);

  // DST Spring-Forward (2026-03-08 in America/New_York: 02:00 jumps to 03:00, UTC-5 -> UTC-4)
  // At 12:30Z on 2026-03-08 it is 08:30 EDT (allowed), whereas on 2026-03-07 at 12:30Z it is 07:30 EST (blocked)
  const beforeSpring = checkQuietHours({ areaCode: "212", timestampIso: "2026-03-07T12:30:00Z" });
  const afterSpring = checkQuietHours({ areaCode: "212", timestampIso: "2026-03-08T12:30:00Z" });
  assert.equal(beforeSpring.allowed, false);
  assert.equal(beforeSpring.localHour, 7);
  assert.equal(afterSpring.allowed, true);
  assert.equal(afterSpring.localHour, 8);

  // DST Fall-Back (2026-11-01 in America/New_York: UTC-4 -> UTC-5)
  // At 12:30Z on 2026-10-31 it is 08:30 EDT (allowed), whereas on 2026-11-01 at 12:30Z it is 07:30 EST (blocked)
  const beforeFall = checkQuietHours({ areaCode: "212", timestampIso: "2026-10-31T12:30:00Z" });
  const afterFall = checkQuietHours({ areaCode: "212", timestampIso: "2026-11-01T12:30:00Z" });
  assert.equal(beforeFall.allowed, true);
  assert.equal(beforeFall.localHour, 8);
  assert.equal(afterFall.allowed, false);
  assert.equal(afterFall.localHour, 7);
});

test("quiet-hours: fails closed on ambiguous, unknown, malformed inputs, and naive timestamps", () => {
  // Multi-TZ ambiguous area code (208 Idaho spans Boise and Los_Angeles)
  const ambiguous = checkQuietHours({ areaCode: "208", timestampIso: "2026-06-15T18:00:00Z" });
  assert.equal(ambiguous.allowed, false);
  assert.equal(ambiguous.reason, "AMBIGUOUS_AREA_CODE");
  assert.ok(ambiguous.candidateTimezones.length >= 2);

  // Explicit verified timezone override resolves ambiguity deterministically
  const resolved = checkQuietHours({
    areaCode: "208",
    timezone: "America/Boise",
    timestampIso: "2026-06-15T18:00:00Z"
  });
  assert.equal(resolved.allowed, true);
  assert.equal(resolved.resolutionSource, "explicit_timezone");

  // Unknown area code fails closed
  const unknown = checkQuietHours({ areaCode: "999", timestampIso: "2026-06-15T18:00:00Z" });
  assert.equal(unknown.allowed, false);
  assert.equal(unknown.reason, "UNKNOWN_AREA_CODE");

  // Naive timestamp without Z or offset fails closed
  const naive = checkQuietHours({ areaCode: "212", timestampIso: "2026-06-15T12:00:00" });
  assert.equal(naive.allowed, false);
  assert.equal(naive.reason, "INVALID_TIMESTAMP");

  // Malformed phone string fails closed
  assert.equal(extractAreaCode("12"), null);
  const badPhone = checkQuietHours({ phoneNumber: "abc", timestampIso: "2026-06-15T18:00:00Z" });
  assert.equal(badPhone.allowed, false);
  assert.equal(badPhone.reason, "INVALID_AREA_CODE");
});

test("static-guardrails: SQL-001, SQL-002, SQL-003 positive detection and clean negatives", () => {
  const cleanSql = `
-- @idempotent: safe deterministic upsert helper
CREATE OR REPLACE FUNCTION public.get_account_count(p_org_id uuid)
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT COUNT(*)
  FROM public.accounts
  WHERE org_id = p_org_id;
$$;

-- @idempotent: checks table presence before adding column
DO $$
BEGIN
  PERFORM 1;
END
$$;
`;
  const cleanRes = scanSqlMigration(cleanSql);
  assert.equal(cleanRes.passed, true);
  assert.equal(cleanRes.violations.length, 0);

  // SQL-001: SECURITY DEFINER missing SET search_path (commented-out search_path must not fool scanner)
  const badSql001 = `
-- @idempotent
CREATE OR REPLACE FUNCTION public.unsafe_fn()
RETURNS void
LANGUAGE sql
SECURITY DEFINER
-- SET search_path = pg_catalog
AS $$
  SELECT 1;
$$;
`;
  const res001 = scanSqlMigration(badSql001);
  assert.equal(res001.passed, false);
  assert.deepEqual(res001.violations.map((v) => v.ruleId), ["SQL-001"]);

  // SQL-002: CREATE OR REPLACE FUNCTION and DO $$ missing idempotency comment
  const badSql002 = `
CREATE OR REPLACE FUNCTION public.no_guard()
RETURNS integer
LANGUAGE sql
AS $$ SELECT 1; $$;

DO $$
BEGIN
  RAISE NOTICE 'unannotated';
END
$$;
`;
  const res002 = scanSqlMigration(badSql002);
  assert.equal(res002.passed, false);
  assert.deepEqual(res002.violations.map((v) => v.ruleId), ["SQL-002", "SQL-002"]);

  // SQL-003: SELECT * and SELECT DISTINCT *
  const badSql003 = `
SELECT id, name FROM public.users;
SELECT * FROM public.orders;
SELECT DISTINCT u.* FROM public.users u;
`;
  const res003 = scanSqlMigration(badSql003);
  assert.equal(res003.passed, false);
  assert.deepEqual(res003.violations.map((v) => v.ruleId), ["SQL-003", "SQL-003"]);
});

test("static-guardrails: JS-001, JS-002, JS-003, HTML-001 positive detection and clean negatives", () => {
  const cleanJs = `
export function parseSafe(raw) {
  // Mentions eval( and catch {} only inside comments and strings: "new Function('x')"
  const note = "do not use eval(input)";
  try {
    return JSON.parse(raw);
  } catch (err) {
    return { error: err.message, note };
  }
}
export const safeFrame = '<iframe src="/embed" sandbox="allow-scripts"></iframe>';
export const safeFrame2 = '<iframe src="/embed" sandbox="allow-same-origin"></iframe>';
`;
  const cleanRes = scanJsSource(cleanJs);
  assert.equal(cleanRes.passed, true);
  assert.equal(cleanRes.violations.length, 0);

  // JS-001: empty catch blocks (bare, named param, comment-only)
  const badJs001 = `
try { a(); } catch {}
try { b(); } catch (e) { /* ignored */ }
`;
  const res001 = scanJsSource(badJs001);
  assert.equal(res001.passed, false);
  assert.deepEqual(res001.violations.map((v) => v.ruleId), ["JS-001", "JS-001"]);

  // JS-002: eval( and new Function(
  const badJs002 = `
const x = eval("1 + 1");
const fn = new Function("a", "return a * 2");
`;
  const res002 = scanJsSource(badJs002);
  assert.equal(res002.passed, false);
  assert.deepEqual(res002.violations.map((v) => v.ruleId), ["JS-002", "JS-002"]);

  // JS-003: hardcoded secrets across all 4 families
  const badJs003 = `
const a = "${SYNTHETIC_GH_TOKEN}";
const b = "${SYNTHETIC_SK_TOKEN}";
const c = "${SYNTHETIC_AWS_KEY}";
const d = "${SYNTHETIC_PEM_HEADER}";
`;
  const res003 = scanJsSource(badJs003);
  assert.equal(res003.passed, false);
  assert.deepEqual(res003.violations.map((v) => v.ruleId), ["JS-003", "JS-003", "JS-003", "JS-003"]);

  // HTML-001: iframe sandbox combining allow-scripts and allow-same-origin
  const badHtml = `<iframe src="https://example.com" sandbox="allow-same-origin allow-forms allow-scripts"></iframe>`;
  const resHtml = scanHtmlSource(badHtml);
  assert.equal(resHtml.passed, false);
  assert.deepEqual(resHtml.violations.map((v) => v.ruleId), ["HTML-001"]);

  // HTML-001 also caught inside JS/JSX templates
  const badJsx = `export const view = () => '<iframe sandbox="allow-scripts allow-same-origin"></iframe>';`;
  const resJsx = scanJsSource(badJsx);
  assert.equal(resJsx.passed, false);
  assert.deepEqual(resJsx.violations.map((v) => v.ruleId), ["HTML-001"]);
});

test("hmac-gate: mint, timing-safe verify, single-use replay rejection, tamper & expiry checks", () => {
  const secret = crypto.randomBytes(32);
  const cache = new ReplayCache();
  const artifactSha256 = computeArtifactSha256("CREATE TABLE demo (id int);");

  const token = mintApprovalToken(
    {
      action: "apply_migration",
      scope: "prod/schema",
      artifactSha256,
      approverId: "reviewer-42",
      expiresAtIso: "2026-12-01T12:00:00Z"
    },
    secret
  );

  // First use succeeds
  const first = verifyApprovalGate({
    token,
    expectedAction: "apply_migration",
    expectedScope: "prod/schema",
    expectedArtifactSha256: artifactSha256,
    secret,
    replayCache: cache,
    nowIso: "2026-12-01T11:55:00Z"
  });
  assert.equal(first.allowed, true);
  assert.equal(first.reason, "APPROVED");

  // Second use of same token fails closed as replay
  const replay = verifyApprovalGate({
    token,
    expectedAction: "apply_migration",
    expectedScope: "prod/schema",
    expectedArtifactSha256: artifactSha256,
    secret,
    replayCache: cache,
    nowIso: "2026-12-01T11:56:00Z"
  });
  assert.equal(replay.allowed, false);
  assert.equal(replay.reason, "TOKEN_REPLAYED");

  // Tampered payload rejected
  const tampered = structuredClone(token);
  tampered.payload.scope = "prod/other";
  const tamperRes = verifyApprovalGate({
    token: tampered,
    expectedAction: "apply_migration",
    expectedScope: "prod/other",
    expectedArtifactSha256: artifactSha256,
    secret,
    replayCache: new ReplayCache(),
    nowIso: "2026-12-01T11:55:00Z"
  });
  assert.equal(tamperRes.allowed, false);
  assert.equal(tamperRes.reason, "INVALID_SIGNATURE");

  // Scope mismatch rejected even with valid signature
  const scopeMismatch = verifyApprovalGate({
    token,
    expectedAction: "apply_migration",
    expectedScope: "staging/schema",
    expectedArtifactSha256: artifactSha256,
    secret,
    replayCache: new ReplayCache(),
    nowIso: "2026-12-01T11:55:00Z"
  });
  assert.equal(scopeMismatch.allowed, false);
  assert.equal(scopeMismatch.reason, "SCOPE_MISMATCH");

  // Expired token rejected at exact expiration instant
  const expired = verifyApprovalGate({
    token,
    expectedAction: "apply_migration",
    expectedScope: "prod/schema",
    expectedArtifactSha256: artifactSha256,
    secret,
    replayCache: new ReplayCache(),
    nowIso: "2026-12-01T12:00:00Z"
  });
  assert.equal(expired.allowed, false);
  assert.equal(expired.reason, "TOKEN_EXPIRED");
});

test("receipt-ledger: hash-chained JSONL append, verify, tamper detection, and fail-closed compileVerdict", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dmg-ledger-"));
  const ledgerPath = path.join(tmpDir, "receipts.jsonl");

  try {
    const e0 = appendReceipt(ledgerPath, {
      kind: "guardrail_scan",
      data: { passed: true, violations: [] },
      timestamp: "2026-12-01T10:00:00Z"
    });
    const e1 = appendReceipt(ledgerPath, {
      kind: "approval_verified",
      data: { approverId: "reviewer-42" },
      timestamp: "2026-12-01T10:01:00Z"
    });
    const e2 = appendReceipt(ledgerPath, {
      kind: "verdict_compiled",
      data: { verdict: "ready_to_merge" },
      timestamp: "2026-12-01T10:02:00Z"
    });

    assert.equal(e0.prevHash, GENESIS_HASH);
    assert.equal(e1.prevHash, e0.entryHash);
    assert.equal(e2.prevHash, e1.entryHash);

    const ok = verifyChain(ledgerPath);
    assert.equal(ok.valid, true);
    assert.equal(ok.count, 3);
    assert.equal(ok.headHash, e2.entryHash);

    // Mutate middle line data and verify tamper detection
    const originalText = fs.readFileSync(ledgerPath, "utf8");
    const tamperedText = originalText.replace("reviewer-42", "attacker-99");
    const tamperStatus = verifyChainFromText(tamperedText);
    assert.equal(tamperStatus.valid, false);
    assert.ok(tamperStatus.errors.some((e) => e.reason === "ENTRY_HASH_MISMATCH"));

    // Delete first line and verify chain break detection
    const lines = originalText.trim().split("\n");
    const deletedStatus = verifyChainFromText(lines.slice(1).join("\n"));
    assert.equal(deletedStatus.valid, false);
    assert.ok(deletedStatus.errors.some((e) => e.reason === "SEQUENCE_MISMATCH"));

    // compileVerdict approves only when all guardrails, checks, approval, and ledger pass
    const cleanVerdict = compileVerdict({
      requestedVerdict: "ready_to_merge",
      guardrailReports: [{ passed: true, violations: [] }],
      checks: [{ name: "unit-tests", passed: true, exitCode: 0 }],
      approvalVerification: { allowed: true, reason: "APPROVED" },
      ledgerVerification: ok
    });
    assert.equal(cleanVerdict.allowed, true);
    assert.equal(cleanVerdict.verdict, "ready_to_merge");

    // compileVerdict mechanically rejects approved/ready_to_merge on guardrail violation
    const rejectedGuardrail = compileVerdict({
      requestedVerdict: "approved",
      guardrailReports: [{ passed: false, violations: [{ ruleId: "SQL-001" }] }],
      checks: [{ name: "unit-tests", passed: true, exitCode: 0 }],
      approvalVerification: { allowed: true, reason: "APPROVED" }
    });
    assert.equal(rejectedGuardrail.allowed, false);
    assert.equal(rejectedGuardrail.verdict, "rejected");

    // compileVerdict rejects when approval is missing
    const rejectedApproval = compileVerdict({
      requestedVerdict: "ready_to_merge",
      guardrailReports: [{ passed: true, violations: [] }],
      checks: [{ name: "unit-tests", passed: true, exitCode: 0 }],
      approvalVerification: null
    });
    assert.equal(rejectedApproval.allowed, false);
    assert.equal(rejectedApproval.verdict, "rejected");
    assert.ok(rejectedApproval.reasons.some((r) => r.code === "MISSING_APPROVAL_TOKEN"));

    // compileVerdict rejects when a check fails
    const rejectedCheck = compileVerdict({
      requestedVerdict: "approved",
      guardrailReports: [{ passed: true, violations: [] }],
      checks: [{ name: "lint", passed: false, exitCode: 1 }],
      approvalVerification: { allowed: true, reason: "APPROVED" }
    });
    assert.equal(rejectedCheck.allowed, false);
    assert.equal(rejectedCheck.verdict, "rejected");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("mcp-server: live stdio JSON-RPC 2.0 initialize, tools/list, and tools/call round-trip", async () => {
  const child = spawn(process.execPath, [SERVER_PATH], {
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      DMG_HMAC_SECRET: crypto.randomBytes(32).toString("hex")
    }
  });

  const pending = new Map();
  let stdoutBuf = "";

  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    stdoutBuf += chunk;
    let idx;
    while ((idx = stdoutBuf.indexOf("\n")) !== -1) {
      const line = stdoutBuf.slice(0, idx).trim();
      stdoutBuf = stdoutBuf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      const resolver = pending.get(msg.id);
      if (resolver) {
        pending.delete(msg.id);
        resolver(msg);
      }
    }
  });

  let nextId = 1;
  function rpc(method, params) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Timed out waiting for response to ${method}`));
      }, 5000);
      pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  try {
    const init = await rpc("initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "test-client", version: "1.0.0" }
    });
    assert.equal(init.result.serverInfo.name, "deterministic-mcp-guardrails");

    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);

    const list = await rpc("tools/list", {});
    const toolNames = list.result.tools.map((t) => t.name);
    assert.deepEqual(toolNames, [
      "check_quiet_hours",
      "scan_sql_migration",
      "scan_js_source",
      "mint_approval_token",
      "verify_approval_gate",
      "compile_verdict",
      "verify_receipt_chain"
    ]);

    // 1. check_quiet_hours
    const qhRes = await rpc("tools/call", {
      name: "check_quiet_hours",
      arguments: { areaCode: "415", timestampIso: "2026-06-15T18:00:00Z" }
    });
    assert.equal(qhRes.result.structuredContent.allowed, true);
    assert.equal(qhRes.result.structuredContent.timezone, "America/Los_Angeles");

    // 2. scan_sql_migration
    const sqlRes = await rpc("tools/call", {
      name: "scan_sql_migration",
      arguments: { sql: "SELECT * FROM public.events;" }
    });
    assert.equal(sqlRes.result.structuredContent.passed, false);
    assert.equal(sqlRes.result.structuredContent.violations[0].ruleId, "SQL-003");

    // 3. scan_js_source
    const jsRes = await rpc("tools/call", {
      name: "scan_js_source",
      arguments: { source: "try { run(); } catch (e) {}" }
    });
    assert.equal(jsRes.result.structuredContent.passed, false);
    assert.equal(jsRes.result.structuredContent.violations[0].ruleId, "JS-001");

    // 4 & 5. mint_approval_token + verify_approval_gate + replay check
    const digest = computeArtifactSha256("SELECT id FROM public.events;");
    const mintRes = await rpc("tools/call", {
      name: "mint_approval_token",
      arguments: {
        action: "deploy_migration",
        scope: "prod/core",
        artifactSha256: digest,
        approverId: "ops-lead",
        expiresAtIso: "2026-12-31T23:59:59Z"
      }
    });
    const token = mintRes.result.structuredContent;
    assert.equal(token.algorithm, "HMAC-SHA256");

    const verifyOk = await rpc("tools/call", {
      name: "verify_approval_gate",
      arguments: {
        token,
        expectedAction: "deploy_migration",
        expectedScope: "prod/core",
        expectedArtifactSha256: digest,
        nowIso: "2026-12-01T12:00:00Z"
      }
    });
    assert.equal(verifyOk.result.structuredContent.allowed, true);

    const verifyReplay = await rpc("tools/call", {
      name: "verify_approval_gate",
      arguments: {
        token,
        expectedAction: "deploy_migration",
        expectedScope: "prod/core",
        expectedArtifactSha256: digest,
        nowIso: "2026-12-01T12:01:00Z"
      }
    });
    assert.equal(verifyReplay.result.structuredContent.allowed, false);
    assert.equal(verifyReplay.result.structuredContent.reason, "TOKEN_REPLAYED");

    // 6. compile_verdict
    const verdictRes = await rpc("tools/call", {
      name: "compile_verdict",
      arguments: {
        requestedVerdict: "ready_to_merge",
        guardrailReports: [sqlRes.result.structuredContent],
        checks: [{ name: "ci", passed: true, exitCode: 0 }],
        approvalVerification: verifyOk.result.structuredContent
      }
    });
    assert.equal(verdictRes.result.structuredContent.allowed, false);
    assert.equal(verdictRes.result.structuredContent.verdict, "rejected");

    // 7. verify_receipt_chain (in-memory JSONL)
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dmg-mcp-ledger-"));
    const ledgerFile = path.join(tmpDir, "chain.jsonl");
    try {
      appendReceipt(ledgerFile, {
        kind: "mcp_test",
        data: { ok: true },
        timestamp: "2026-12-01T12:00:00Z"
      });
      const jsonl = fs.readFileSync(ledgerFile, "utf8");
      const chainRes = await rpc("tools/call", {
        name: "verify_receipt_chain",
        arguments: { jsonl }
      });
      assert.equal(chainRes.result.structuredContent.valid, true);
      assert.equal(chainRes.result.structuredContent.count, 1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  } finally {
    child.stdin.end();
    child.kill();
  }
});
