#!/usr/bin/env node
/**
 * Thin zero-dependency stdio JSON-RPC 2.0 MCP server exposing the deterministic
 * compliance and engineering control plane.
 *
 * Supported MCP methods:
 * - initialize
 * - notifications/initialized
 * - ping
 * - tools/list
 * - tools/call
 *
 * Exposed tools (7):
 * - check_quiet_hours
 * - scan_sql_migration
 * - scan_js_source
 * - mint_approval_token
 * - verify_approval_gate
 * - compile_verdict
 * - verify_receipt_chain
 */

import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { checkQuietHours } from "../engine/quiet-hours.mjs";
import { scanSqlMigration, scanJsSource } from "../engine/static-guardrails.mjs";
import { ReplayCache, mintApprovalToken, verifyApprovalGate } from "../gate/hmac-gate.mjs";
import { compileVerdict, verifyChain, verifyChainFromText } from "../ledger/receipt-ledger.mjs";

export const SERVER_INFO = Object.freeze({
  name: "deterministic-mcp-guardrails",
  version: "1.0.0"
});

export const PROTOCOL_VERSION = "2024-11-05";

export const TOOL_DEFINITIONS = Object.freeze([
  {
    name: "check_quiet_hours",
    description:
      "Evaluates deterministic US FCC/TCPA quiet hours (08:00-21:00 local time) with strict fail-closed handling of ambiguous or unknown NANP area codes.",
    inputSchema: {
      type: "object",
      properties: {
        areaCode: { type: "string", description: "3-digit NANP area code (e.g. '212')." },
        phoneNumber: { type: "string", description: "10 or 11-digit US phone number." },
        timestampIso: {
          type: "string",
          description: "ISO-8601 timestamp with explicit UTC Z or timezone offset."
        },
        timezone: {
          type: "string",
          description: "Optional explicit IANA timezone override (e.g. 'America/New_York')."
        }
      },
      required: ["timestampIso"]
    }
  },
  {
    name: "scan_sql_migration",
    description:
      "Runs zero-LLM deterministic static guardrails on SQL migrations (SQL-001, SQL-002, SQL-003).",
    inputSchema: {
      type: "object",
      properties: {
        sql: { type: "string", description: "SQL migration source text to scan." }
      },
      required: ["sql"]
    }
  },
  {
    name: "scan_js_source",
    description:
      "Runs zero-LLM deterministic static guardrails on JS/TS/HTML source (JS-001, JS-002, JS-003, HTML-001).",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "JavaScript, TypeScript, or JSX/HTML source text." }
      },
      required: ["source"]
    }
  },
  {
    name: "mint_approval_token",
    description:
      "Mints an HMAC-SHA256 PreToolUse human-approval token bound to (action, scope, artifactSha256, approverId, expiresAtIso, nonce).",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string" },
        scope: { type: "string" },
        artifactSha256: { type: "string", description: "64-hex lowercase SHA-256 digest." },
        approverId: { type: "string" },
        expiresAtIso: { type: "string", description: "Explicit ISO-8601 expiry timestamp." },
        nonce: { type: "string", description: "Optional caller-provided nonce; random hex generated if omitted." }
      },
      required: ["action", "scope", "artifactSha256", "approverId", "expiresAtIso"]
    }
  },
  {
    name: "verify_approval_gate",
    description:
      "Verifies an HMAC-SHA256 PreToolUse approval token using timing-safe comparison, strict expiration, binding checks, and single-use replay protection.",
    inputSchema: {
      type: "object",
      properties: {
        token: { type: "object", description: "Token returned by mint_approval_token." },
        expectedAction: { type: "string" },
        expectedScope: { type: "string" },
        expectedArtifactSha256: { type: "string" },
        nowIso: { type: "string", description: "Optional evaluation clock timestamp." }
      },
      required: ["token", "expectedAction", "expectedScope", "expectedArtifactSha256"]
    }
  },
  {
    name: "compile_verdict",
    description:
      "Synchronous PostToolUse compliance compiler that mechanically rejects privileged verdicts when any violation, failed check, or missing approval exists.",
    inputSchema: {
      type: "object",
      properties: {
        requestedVerdict: { type: "string" },
        guardrailReports: { type: "array", items: { type: "object" } },
        checks: { type: "array", items: { type: "object" } },
        approvalVerification: { type: "object" },
        requireApproval: { type: "boolean" },
        quietHoursCheck: { type: "object" },
        ledgerVerification: { type: "object" }
      },
      required: ["requestedVerdict"]
    }
  },
  {
    name: "verify_receipt_chain",
    description:
      "Verifies an append-only SHA-256 hash-chained JSONL receipt ledger from a file path or raw JSONL text.",
    inputSchema: {
      type: "object",
      properties: {
        ledgerPath: { type: "string", description: "Path to a JSONL receipt ledger file." },
        jsonl: { type: "string", description: "Raw JSONL ledger content to verify in-memory." }
      }
    }
  }
]);

function makeJsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function makeJsonRpcError(id, code, message, data) {
  const error = { code, message };
  if (data !== undefined) {
    error.data = data;
  }
  return { jsonrpc: "2.0", id, error };
}

function formatToolSuccess(data) {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(data)
      }
    ],
    structuredContent: data,
    isError: false
  };
}

function formatToolError(message) {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify({ error: message })
      }
    ],
    isError: true
  };
}

/**
 * Creates a stateful MCP JSON-RPC 2.0 dispatcher with an isolated ReplayCache
 * and an HMAC signing secret (env var DMG_HMAC_SECRET or ephemeral 32-byte CSPRNG).
 */
export function createMcpDispatcher({ secret, replayCache } = {}) {
  const signingSecret =
    secret ??
    (process.env.DMG_HMAC_SECRET && process.env.DMG_HMAC_SECRET.length >= 16
      ? process.env.DMG_HMAC_SECRET
      : crypto.randomBytes(32));
  const cache = replayCache ?? new ReplayCache();

  function executeTool(name, args = {}) {
    switch (name) {
      case "check_quiet_hours":
        return formatToolSuccess(checkQuietHours(args));

      case "scan_sql_migration":
        return formatToolSuccess(scanSqlMigration(args.sql));

      case "scan_js_source":
        return formatToolSuccess(scanJsSource(args.source));

      case "mint_approval_token": {
        try {
          const token = mintApprovalToken(args, signingSecret);
          return formatToolSuccess(token);
        } catch (err) {
          return formatToolError(err.message);
        }
      }

      case "verify_approval_gate":
        return formatToolSuccess(
          verifyApprovalGate({
            token: args.token,
            expectedAction: args.expectedAction,
            expectedScope: args.expectedScope,
            expectedArtifactSha256: args.expectedArtifactSha256,
            secret: signingSecret,
            replayCache: cache,
            nowIso: args.nowIso
          })
        );

      case "compile_verdict":
        return formatToolSuccess(compileVerdict(args));

      case "verify_receipt_chain": {
        if (typeof args.jsonl === "string") {
          return formatToolSuccess(verifyChainFromText(args.jsonl));
        }
        if (typeof args.ledgerPath === "string") {
          return formatToolSuccess(verifyChain(args.ledgerPath));
        }
        return formatToolError('Provide either "jsonl" or "ledgerPath" to verify_receipt_chain.');
      }

      default:
        return null;
    }
  }

  function handleMessage(message) {
    if (!message || typeof message !== "object" || message.jsonrpc !== "2.0") {
      return makeJsonRpcError(message?.id ?? null, -32600, "Invalid Request: expected JSON-RPC 2.0 object.");
    }

    const { id, method, params } = message;
    const isNotification = id === undefined;

    if (typeof method !== "string") {
      if (isNotification) return null;
      return makeJsonRpcError(id, -32600, "Invalid Request: missing string method.");
    }

    if (method === "notifications/initialized" || method === "notifications/cancelled") {
      return null;
    }

    if (method === "initialize") {
      return makeJsonRpcResult(id, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false }
        },
        serverInfo: SERVER_INFO
      });
    }

    if (method === "ping") {
      return makeJsonRpcResult(id, {});
    }

    if (method === "tools/list") {
      return makeJsonRpcResult(id, { tools: TOOL_DEFINITIONS });
    }

    if (method === "tools/call") {
      const toolName = params?.name;
      const toolArgs = params?.arguments ?? {};
      if (typeof toolName !== "string") {
        return makeJsonRpcError(id, -32602, "Invalid params: tools/call requires string name.");
      }
      const toolResponse = executeTool(toolName, toolArgs);
      if (toolResponse === null) {
        return makeJsonRpcError(id, -32602, `Unknown tool: ${toolName}`);
      }
      return makeJsonRpcResult(id, toolResponse);
    }

    if (isNotification) {
      return null;
    }
    return makeJsonRpcError(id, -32601, `Method not found: ${method}`);
  }

  return { handleMessage, replayCache: cache };
}

/**
 * Starts the newline-delimited stdio JSON-RPC 2.0 server loop.
 */
export function startStdioServer(options = {}) {
  const dispatcher = createMcpDispatcher(options);
  let buffer = "";

  process.stdin.setEncoding("utf8");

  function writeMessage(msg) {
    process.stdout.write(`${JSON.stringify(msg)}\n`);
  }

  process.stdin.on("data", (chunk) => {
    buffer += chunk;
    let newlineIndex;
    while ((newlineIndex = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, newlineIndex).trim();
      buffer = buffer.slice(newlineIndex + 1);
      if (line.length === 0) {
        continue;
      }
      let parsed;
      try {
        parsed = JSON.parse(line);
      } catch (err) {
        writeMessage(makeJsonRpcError(null, -32700, `Parse error: ${err.message}`));
        continue;
      }
      const response = dispatcher.handleMessage(parsed);
      if (response !== null) {
        writeMessage(response);
      }
    }
  });

  process.stdin.resume();
  return dispatcher;
}

const isDirectEntry =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  startStdioServer();
}
