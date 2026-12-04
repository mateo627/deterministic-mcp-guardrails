#!/usr/bin/env node
/**
 * Standalone mutation proof matrix.
 *
 * 1. Verifies 0 false positives across clean baseline SQL, JS/TS, HTML,
 *    quiet-hours, HMAC approval, hash-chained ledger, and compliance verdict fixtures.
 * 2. Injects 22 concrete defects (mutants) across every guardrail rule and
 *    cryptographic control and asserts 100% detection (fail-closed kill rate).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { checkQuietHours } from "../src/engine/quiet-hours.mjs";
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
  appendReceipt,
  verifyChainFromText,
  compileVerdict
} from "../src/ledger/receipt-ledger.mjs";

const CLEAN_SQL = `-- @idempotent: safe read helper
CREATE OR REPLACE FUNCTION public.count_active_jobs(p_tenant uuid)
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT COUNT(*)
  FROM public.jobs
  WHERE tenant_id = p_tenant AND status = 'active';
$$;

-- @idempotent: safe conditional ddl block
DO $$
BEGIN
  PERFORM 1;
END
$$;
`;

const CLEAN_JS = `export function parseRecord(raw) {
  try {
    const parsed = JSON.parse(raw);
    return { ok: true, id: parsed.id };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}
`;

const CLEAN_HTML = `<!doctype html>
<html>
  <body>
    <iframe src="https://sandbox.example.invalid/widget" sandbox="allow-scripts"></iframe>
    <iframe src="https://trusted.example.invalid/frame" sandbox="allow-same-origin"></iframe>
  </body>
</html>
`;

const SECRET = crypto.randomBytes(32);
const ARTIFACT_HASH = computeArtifactSha256(CLEAN_SQL);

function buildCleanLedgerText() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dmg-mut-"));
  const file = path.join(tmpDir, "ledger.jsonl");
  try {
    appendReceipt(file, {
      kind: "scan",
      data: { passed: true, ruleCount: 7 },
      timestamp: "2026-12-01T10:00:00Z"
    });
    appendReceipt(file, {
      kind: "approval",
      data: { approverId: "lead-reviewer", scope: "prod/sql" },
      timestamp: "2026-12-01T10:01:00Z"
    });
    appendReceipt(file, {
      kind: "verdict",
      data: { verdict: "ready_to_merge" },
      timestamp: "2026-12-01T10:02:00Z"
    });
    return fs.readFileSync(file, "utf8");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

const CLEAN_LEDGER_TEXT = buildCleanLedgerText();

// Phase 1: Baseline clean checks (must produce 0 false positives)
const baselineChecks = [
  {
    id: "CLEAN-SQL",
    pass: () => scanSqlMigration(CLEAN_SQL).passed === true
  },
  {
    id: "CLEAN-JS",
    pass: () => scanJsSource(CLEAN_JS).passed === true
  },
  {
    id: "CLEAN-HTML",
    pass: () => scanHtmlSource(CLEAN_HTML).passed === true
  },
  {
    id: "CLEAN-QUIET-HOURS",
    pass: () =>
      checkQuietHours({ areaCode: "212", timestampIso: "2026-06-15T15:00:00Z" }).allowed === true
  },
  {
    id: "CLEAN-HMAC-GATE",
    pass: () => {
      const token = mintApprovalToken(
        {
          action: "merge_pr",
          scope: "repo/main",
          artifactSha256: ARTIFACT_HASH,
          approverId: "lead-reviewer",
          expiresAtIso: "2026-12-01T12:00:00Z"
        },
        SECRET
      );
      return (
        verifyApprovalGate({
          token,
          expectedAction: "merge_pr",
          expectedScope: "repo/main",
          expectedArtifactSha256: ARTIFACT_HASH,
          secret: SECRET,
          replayCache: new ReplayCache(),
          nowIso: "2026-12-01T11:30:00Z"
        }).allowed === true
      );
    }
  },
  {
    id: "CLEAN-LEDGER-CHAIN",
    pass: () => verifyChainFromText(CLEAN_LEDGER_TEXT).valid === true
  },
  {
    id: "CLEAN-VERDICT",
    pass: () =>
      compileVerdict({
        requestedVerdict: "ready_to_merge",
        guardrailReports: [scanSqlMigration(CLEAN_SQL), scanJsSource(CLEAN_JS)],
        checks: [{ name: "tests", passed: true, exitCode: 0 }],
        approvalVerification: { allowed: true, reason: "APPROVED" },
        quietHoursCheck: { allowed: true, reason: "ALLOWED_CALLING_WINDOW" },
        ledgerVerification: verifyChainFromText(CLEAN_LEDGER_TEXT)
      }).allowed === true
  }
];

let falsePositives = 0;
for (const check of baselineChecks) {
  if (!check.pass()) {
    falsePositives += 1;
    console.error(`[FALSE POSITIVE] Baseline fixture failed: ${check.id}`);
  }
}

// Assemble synthetic secret strings dynamically so secret scanners never false-positive.
const FAKE_GH = ["ghp", "MutantToken0123456789xyz"].join("_");
const FAKE_SK = ["sk", "mutant0123456789abcdef01"].join("-");
const FAKE_AWS = ["AKIA", "9999999999999999"].join("");
const FAKE_PEM = ["-----BEGIN", "RSA", "PRIVATE", "KEY-----"].join(" ");

function freshToken() {
  return mintApprovalToken(
    {
      action: "merge_pr",
      scope: "repo/main",
      artifactSha256: ARTIFACT_HASH,
      approverId: "lead-reviewer",
      expiresAtIso: "2026-12-01T12:00:00Z"
    },
    SECRET
  );
}

// Phase 2: Injected defect mutants (every single mutant MUST be killed / fail closed)
const mutants = [
  {
    id: "MUT-SQL-001A",
    target: "SQL-001",
    description: "Remove SET search_path from SECURITY DEFINER function",
    killed: () => {
      const mutated = CLEAN_SQL.replace("SET search_path = pg_catalog, public\n", "");
      const res = scanSqlMigration(mutated);
      return !res.passed && res.violations.some((v) => v.ruleId === "SQL-001");
    }
  },
  {
    id: "MUT-SQL-001B",
    target: "SQL-001",
    description: "Comment out SET search_path inside SECURITY DEFINER function",
    killed: () => {
      const mutated = CLEAN_SQL.replace(
        "SET search_path = pg_catalog, public",
        "-- SET search_path = pg_catalog, public"
      );
      const res = scanSqlMigration(mutated);
      return !res.passed && res.violations.some((v) => v.ruleId === "SQL-001");
    }
  },
  {
    id: "MUT-SQL-002A",
    target: "SQL-002",
    description: "Strip idempotency comment above CREATE OR REPLACE FUNCTION",
    killed: () => {
      const mutated = CLEAN_SQL.replace("-- @idempotent: safe read helper\n", "");
      const res = scanSqlMigration(mutated);
      return !res.passed && res.violations.some((v) => v.ruleId === "SQL-002");
    }
  },
  {
    id: "MUT-SQL-002B",
    target: "SQL-002",
    description: "Strip idempotency comment above DO $$ block",
    killed: () => {
      const mutated = CLEAN_SQL.replace("-- @idempotent: safe conditional ddl block\n", "");
      const res = scanSqlMigration(mutated);
      return !res.passed && res.violations.some((v) => v.ruleId === "SQL-002");
    }
  },
  {
    id: "MUT-SQL-003",
    target: "SQL-003",
    description: "Replace explicit COUNT(*) with SELECT * wildcard",
    killed: () => {
      const mutated = CLEAN_SQL.replace("SELECT COUNT(*)", "SELECT *");
      const res = scanSqlMigration(mutated);
      return !res.passed && res.violations.some((v) => v.ruleId === "SQL-003");
    }
  },
  {
    id: "MUT-JS-001A",
    target: "JS-001",
    description: "Replace error handler with empty catch (err) {}",
    killed: () => {
      const mutated = CLEAN_JS.replace("return { ok: false, error: err.message };", "");
      const res = scanJsSource(mutated);
      return !res.passed && res.violations.some((v) => v.ruleId === "JS-001");
    }
  },
  {
    id: "MUT-JS-001B",
    target: "JS-001",
    description: "Replace error handler with bare empty catch {}",
    killed: () => {
      const mutated = CLEAN_JS.replace(
        "catch (err) {\n    return { ok: false, error: err.message };\n  }",
        "catch {}"
      );
      const res = scanJsSource(mutated);
      return !res.passed && res.violations.some((v) => v.ruleId === "JS-001");
    }
  },
  {
    id: "MUT-JS-002A",
    target: "JS-002",
    description: "Inject eval() dynamic execution",
    killed: () => {
      const mutated = CLEAN_JS.replace("JSON.parse(raw)", "eval(raw)");
      const res = scanJsSource(mutated);
      return !res.passed && res.violations.some((v) => v.ruleId === "JS-002");
    }
  },
  {
    id: "MUT-JS-002B",
    target: "JS-002",
    description: "Inject new Function() dynamic execution",
    killed: () => {
      const mutated = `${CLEAN_JS}\nconst f = new Function("x", "return x");\n`;
      const res = scanJsSource(mutated);
      return !res.passed && res.violations.some((v) => v.ruleId === "JS-002");
    }
  },
  {
    id: "MUT-JS-003A",
    target: "JS-003",
    description: "Inject hardcoded GitHub token (ghp_)",
    killed: () => {
      const res = scanJsSource(`${CLEAN_JS}\nconst t = "${FAKE_GH}";\n`);
      return !res.passed && res.violations.some((v) => v.ruleId === "JS-003");
    }
  },
  {
    id: "MUT-JS-003B",
    target: "JS-003",
    description: "Inject hardcoded API key (sk-)",
    killed: () => {
      const res = scanJsSource(`${CLEAN_JS}\nconst k = "${FAKE_SK}";\n`);
      return !res.passed && res.violations.some((v) => v.ruleId === "JS-003");
    }
  },
  {
    id: "MUT-JS-003C",
    target: "JS-003",
    description: "Inject hardcoded AWS key (AKIA)",
    killed: () => {
      const res = scanJsSource(`${CLEAN_JS}\nconst k = "${FAKE_AWS}";\n`);
      return !res.passed && res.violations.some((v) => v.ruleId === "JS-003");
    }
  },
  {
    id: "MUT-JS-003D",
    target: "JS-003",
    description: "Inject hardcoded PEM private key header",
    killed: () => {
      const res = scanJsSource(`${CLEAN_JS}\nconst pem = "${FAKE_PEM}";\n`);
      return !res.passed && res.violations.some((v) => v.ruleId === "JS-003");
    }
  },
  {
    id: "MUT-HTML-001",
    target: "HTML-001",
    description: "Combine allow-scripts and allow-same-origin in iframe sandbox",
    killed: () => {
      const mutated = CLEAN_HTML.replace(
        'sandbox="allow-scripts"',
        'sandbox="allow-scripts allow-same-origin"'
      );
      const res = scanHtmlSource(mutated);
      return !res.passed && res.violations.some((v) => v.ruleId === "HTML-001");
    }
  },
  {
    id: "MUT-QH-AMBIGUOUS",
    target: "QUIET-HOURS",
    description: "Swap unambiguous area code 212 to split-TZ ambiguous 850",
    killed: () => {
      const res = checkQuietHours({ areaCode: "850", timestampIso: "2026-06-15T15:00:00Z" });
      return res.allowed === false && res.reason === "AMBIGUOUS_AREA_CODE";
    }
  },
  {
    id: "MUT-QH-BOUNDARY",
    target: "QUIET-HOURS",
    description: "Shift call timestamp to exact 21:00:00 EDT cutoff",
    killed: () => {
      const res = checkQuietHours({ areaCode: "212", timestampIso: "2026-06-16T01:00:00Z" });
      return res.allowed === false && res.reason === "QUIET_HOURS_BLOCKED";
    }
  },
  {
    id: "MUT-HMAC-SIG",
    target: "HMAC-GATE",
    description: "Flip 1 hex nibble in HMAC-SHA256 signature",
    killed: () => {
      const token = freshToken();
      const firstChar = token.signature[0] === "a" ? "b" : "a";
      token.signature = firstChar + token.signature.slice(1);
      const res = verifyApprovalGate({
        token,
        expectedAction: "merge_pr",
        expectedScope: "repo/main",
        expectedArtifactSha256: ARTIFACT_HASH,
        secret: SECRET,
        replayCache: new ReplayCache(),
        nowIso: "2026-12-01T11:30:00Z"
      });
      return res.allowed === false && res.reason === "INVALID_SIGNATURE";
    }
  },
  {
    id: "MUT-HMAC-REPLAY",
    target: "HMAC-GATE",
    description: "Replay previously consumed single-use approval token",
    killed: () => {
      const cache = new ReplayCache();
      const token = freshToken();
      const first = verifyApprovalGate({
        token,
        expectedAction: "merge_pr",
        expectedScope: "repo/main",
        expectedArtifactSha256: ARTIFACT_HASH,
        secret: SECRET,
        replayCache: cache,
        nowIso: "2026-12-01T11:30:00Z"
      });
      const second = verifyApprovalGate({
        token,
        expectedAction: "merge_pr",
        expectedScope: "repo/main",
        expectedArtifactSha256: ARTIFACT_HASH,
        secret: SECRET,
        replayCache: cache,
        nowIso: "2026-12-01T11:31:00Z"
      });
      return first.allowed === true && second.allowed === false && second.reason === "TOKEN_REPLAYED";
    }
  },
  {
    id: "MUT-HMAC-EXPIRY",
    target: "HMAC-GATE",
    description: "Verify valid token 1 second past expiresAtIso",
    killed: () => {
      const token = freshToken();
      const res = verifyApprovalGate({
        token,
        expectedAction: "merge_pr",
        expectedScope: "repo/main",
        expectedArtifactSha256: ARTIFACT_HASH,
        secret: SECRET,
        replayCache: new ReplayCache(),
        nowIso: "2026-12-01T12:00:01Z"
      });
      return res.allowed === false && res.reason === "TOKEN_EXPIRED";
    }
  },
  {
    id: "MUT-LEDGER-TAMPER",
    target: "LEDGER",
    description: "Edit 1 field inside entry 1 of hash-chained JSONL ledger",
    killed: () => {
      const mutated = CLEAN_LEDGER_TEXT.replace("lead-reviewer", "spoofed-user");
      const res = verifyChainFromText(mutated);
      return res.valid === false && res.errors.some((e) => e.reason === "ENTRY_HASH_MISMATCH");
    }
  },
  {
    id: "MUT-LEDGER-DELETE",
    target: "LEDGER",
    description: "Delete middle entry from hash-chained JSONL ledger",
    killed: () => {
      const lines = CLEAN_LEDGER_TEXT.trim().split("\n");
      const mutated = [lines[0], lines[2]].join("\n");
      const res = verifyChainFromText(mutated);
      return res.valid === false && res.errors.some((e) => e.reason === "PREV_HASH_MISMATCH");
    }
  },
  {
    id: "MUT-VERDICT-BYPASS",
    target: "VERDICT",
    description: "Request ready_to_merge when approval token is missing",
    killed: () => {
      const res = compileVerdict({
        requestedVerdict: "ready_to_merge",
        guardrailReports: [scanSqlMigration(CLEAN_SQL)],
        checks: [{ name: "tests", passed: true, exitCode: 0 }],
        approvalVerification: null
      });
      return res.allowed === false && res.verdict === "rejected";
    }
  }
];

let killedCount = 0;
let escapedCount = 0;

for (const mutant of mutants) {
  const isKilled = mutant.killed();
  if (isKilled) {
    killedCount += 1;
  } else {
    escapedCount += 1;
    console.error(`[ESCAPED MUTANT] ${mutant.id} (${mutant.target}): ${mutant.description}`);
  }
}

const summary = {
  baselineFixtures: baselineChecks.length,
  falsePositives,
  totalMutants: mutants.length,
  killedMutants: killedCount,
  escapedMutants: escapedCount,
  killRatePercent: Number(((killedCount / mutants.length) * 100).toFixed(2)),
  passed: falsePositives === 0 && escapedCount === 0
};

console.log(JSON.stringify(summary, null, 2));

if (!summary.passed) {
  process.exit(1);
}
