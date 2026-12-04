/**
 * Zero-LLM deterministic SQL migration and JS/TS/HTML static safety rule engine.
 *
 * Rules:
 * - SQL-001: SECURITY DEFINER function missing explicit SET search_path
 * - SQL-002: CREATE OR REPLACE FUNCTION / DO $$ redefinition hazard without explicit idempotency guard comment
 * - SQL-003: SELECT * in production queries
 * - JS-001: Empty fail-open catch {} or catch (e) {} blocks
 * - JS-002: eval( or new Function( dynamic code execution
 * - JS-003: Hardcoded secret/token patterns (ghp_, sk-, AKIA, BEGIN PRIVATE KEY)
 * - HTML-001: iframe sandbox combining allow-scripts and allow-same-origin
 */

export const RULES = Object.freeze({
  "SQL-001": Object.freeze({
    id: "SQL-001",
    severity: "critical",
    category: "sql",
    description: "SECURITY DEFINER routine missing explicit SET search_path"
  }),
  "SQL-002": Object.freeze({
    id: "SQL-002",
    severity: "high",
    category: "sql",
    description: "CREATE OR REPLACE FUNCTION or DO $$ block missing explicit idempotency guard comment"
  }),
  "SQL-003": Object.freeze({
    id: "SQL-003",
    severity: "medium",
    category: "sql",
    description: "SELECT * wildcard projection in SQL query"
  }),
  "JS-001": Object.freeze({
    id: "JS-001",
    severity: "high",
    category: "js",
    description: "Empty fail-open catch block swallows errors silently"
  }),
  "JS-002": Object.freeze({
    id: "JS-002",
    severity: "critical",
    category: "js",
    description: "Dynamic code execution via eval() or new Function()"
  }),
  "JS-003": Object.freeze({
    id: "JS-003",
    severity: "critical",
    category: "js",
    description: "Hardcoded secret or private key material detected"
  }),
  "HTML-001": Object.freeze({
    id: "HTML-001",
    severity: "critical",
    category: "html",
    description: "iframe sandbox combines allow-scripts and allow-same-origin"
  })
});

function lineNumberAt(source, index) {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) {
      line += 1;
    }
  }
  return line;
}

function getLineText(source, lineNumber) {
  const lines = source.split(/\r?\n/);
  return (lines[lineNumber - 1] ?? "").trim();
}

function makeViolation(ruleId, source, index, detail) {
  const rule = RULES[ruleId];
  const line = lineNumberAt(source, index);
  return {
    ruleId: rule.id,
    severity: rule.severity,
    category: rule.category,
    line,
    message: detail || rule.description,
    snippet: getLineText(source, line).slice(0, 160)
  };
}

/**
 * Strips SQL line/block comments and single-quoted string literals with spaces while
 * preserving newlines so line offsets remain exact. Dollar-quoted bodies are retained
 * so SQL inside function bodies is still inspectable for SELECT *.
 */
function stripSqlCommentsAndStrings(sql) {
  const out = new Array(sql.length);
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const ch = sql[i];
    const next = sql[i + 1];

    // Line comment --
    if (ch === "-" && next === "-") {
      while (i < n && sql[i] !== "\n") {
        out[i] = " ";
        i += 1;
      }
      if (i < n) {
        out[i] = "\n";
        i += 1;
      }
      continue;
    }

    // Block comment /* ... */
    if (ch === "/" && next === "*") {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      while (i < n && !(sql[i] === "*" && sql[i + 1] === "/")) {
        out[i] = sql[i] === "\n" ? "\n" : " ";
        i += 1;
      }
      if (i < n) {
        out[i] = " ";
        out[i + 1] = " ";
        i += 2;
      }
      continue;
    }

    // Single-quoted SQL string literal '...'
    if (ch === "'") {
      out[i] = " ";
      i += 1;
      while (i < n) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          out[i] = " ";
          out[i + 1] = " ";
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          out[i] = " ";
          i += 1;
          break;
        }
        out[i] = sql[i] === "\n" ? "\n" : " ";
        i += 1;
      }
      continue;
    }

    out[i] = ch;
    i += 1;
  }
  return out.join("");
}

/**
 * Splits cleaned SQL into top-level statements while keeping dollar-quoted blocks intact.
 */
function splitSqlStatements(cleanedSql) {
  const statements = [];
  let start = 0;
  let i = 0;
  const n = cleanedSql.length;

  while (i < n) {
    if (cleanedSql[i] === "$") {
      const rest = cleanedSql.slice(i);
      const tagMatch = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(rest);
      if (tagMatch) {
        const tag = tagMatch[0];
        const closeIdx = cleanedSql.indexOf(tag, i + tag.length);
        if (closeIdx !== -1) {
          i = closeIdx + tag.length;
          continue;
        }
      }
    }

    if (cleanedSql[i] === ";") {
      statements.push({
        start,
        end: i + 1,
        text: cleanedSql.slice(start, i + 1)
      });
      start = i + 1;
    }
    i += 1;
  }

  if (start < n && cleanedSql.slice(start).trim().length > 0) {
    statements.push({
      start,
      end: n,
      text: cleanedSql.slice(start, n)
    });
  }

  return statements;
}

const IDEMPOTENCY_GUARD_RE =
  /(?:--[^\n]*@?idempoten(?:t|cy)|\/\*[\s\S]*?@?idempoten(?:t|cy)[\s\S]*?\*\/)/i;

function hasIdempotencyGuardComment(rawSql, matchIndex) {
  const line = lineNumberAt(rawSql, matchIndex);
  const lines = rawSql.split(/\r?\n/);
  const currentLine = lines[line - 1] ?? "";
  if (IDEMPOTENCY_GUARD_RE.test(currentLine)) {
    return true;
  }
  // Check up to 3 preceding non-empty comment lines directly above the statement.
  let checked = 0;
  for (let idx = line - 2; idx >= 0 && checked < 3; idx -= 1) {
    const text = lines[idx].trim();
    if (text.length === 0) {
      continue;
    }
    if (text.startsWith("--") || text.startsWith("/*") || text.startsWith("*")) {
      if (IDEMPOTENCY_GUARD_RE.test(text)) {
        return true;
      }
      checked += 1;
      continue;
    }
    break;
  }
  return false;
}

/**
 * Scans SQL migration text for SQL-001, SQL-002, and SQL-003.
 */
export function scanSqlMigration(sql) {
  if (typeof sql !== "string") {
    return {
      passed: false,
      ruleSet: ["SQL-001", "SQL-002", "SQL-003"],
      violations: [
        {
          ruleId: "INPUT-INVALID",
          severity: "critical",
          category: "sql",
          line: 1,
          message: "SQL input must be a string (fail-closed).",
          snippet: ""
        }
      ]
    };
  }

  const violations = [];
  const cleaned = stripSqlCommentsAndStrings(sql);
  const statements = splitSqlStatements(cleaned);

  // SQL-001: SECURITY DEFINER without explicit SET search_path in the same statement
  for (const stmt of statements) {
    const secDefMatch = /\bSECURITY\s+DEFINER\b/i.exec(stmt.text);
    if (secDefMatch) {
      const hasSearchPath = /\bSET\s+search_path\s*(?:=|TO)\s*[^\s;]+/i.test(stmt.text);
      if (!hasSearchPath) {
        violations.push(
          makeViolation(
            "SQL-001",
            sql,
            stmt.start + secDefMatch.index,
            "SECURITY DEFINER routine is missing an explicit SET search_path clause."
          )
        );
      }
    }
  }

  // SQL-002: CREATE OR REPLACE FUNCTION or DO $$ without explicit idempotency guard comment
  const sql002Re = /\b(?:CREATE\s+OR\s+REPLACE\s+FUNCTION\b|DO\s+\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$)/gi;
  let match;
  while ((match = sql002Re.exec(cleaned)) !== null) {
    if (!hasIdempotencyGuardComment(sql, match.index)) {
      violations.push(
        makeViolation(
          "SQL-002",
          sql,
          match.index,
          `Redefinition hazard (${match[0].replace(/\s+/g, " ")}) without explicit idempotency guard comment (-- @idempotent).`
        )
      );
    }
  }

  // SQL-003: SELECT * (or SELECT DISTINCT * or SELECT alias.*) in production SQL
  const sql003Re = /\bSELECT\s+(?:DISTINCT\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)?\*(?!\s*\))/gi;
  while ((match = sql003Re.exec(cleaned)) !== null) {
    violations.push(
      makeViolation(
        "SQL-003",
        sql,
        match.index,
        "Avoid SELECT * wildcard projections; enumerate explicit column names."
      )
    );
  }

  violations.sort((a, b) => a.line - b.line || a.ruleId.localeCompare(b.ruleId));

  return {
    passed: violations.length === 0,
    ruleSet: ["SQL-001", "SQL-002", "SQL-003"],
    violations
  };
}

/**
 * Strips JS/TS comments and string/template literals into spaces (keeping newlines)
 * so structural JS checks (JS-001, JS-002) do not false-positive on comments or strings.
 */
function stripJsCommentsAndStrings(source) {
  const out = new Array(source.length);
  let i = 0;
  const n = source.length;

  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    // Line comment
    if (ch === "/" && next === "/") {
      while (i < n && source[i] !== "\n") {
        out[i] = " ";
        i += 1;
      }
      if (i < n) {
        out[i] = "\n";
        i += 1;
      }
      continue;
    }

    // Block comment
    if (ch === "/" && next === "*") {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) {
        out[i] = source[i] === "\n" ? "\n" : " ";
        i += 1;
      }
      if (i < n) {
        out[i] = " ";
        out[i + 1] = " ";
        i += 2;
      }
      continue;
    }

    // String / template literals
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out[i] = " ";
      i += 1;
      while (i < n) {
        if (source[i] === "\\") {
          out[i] = " ";
          i += 1;
          if (i < n) {
            out[i] = source[i] === "\n" ? "\n" : " ";
            i += 1;
          }
          continue;
        }
        if (source[i] === quote) {
          out[i] = " ";
          i += 1;
          break;
        }
        out[i] = source[i] === "\n" ? "\n" : " ";
        i += 1;
      }
      continue;
    }

    out[i] = ch;
    i += 1;
  }

  return out.join("");
}

/**
 * Scans HTML (or inline JSX/template HTML inside JS/TS) for HTML-001:
 * <iframe ... sandbox="... allow-scripts ... allow-same-origin ...">
 */
export function scanHtmlSource(html) {
  if (typeof html !== "string") {
    return {
      passed: false,
      ruleSet: ["HTML-001"],
      violations: [
        {
          ruleId: "INPUT-INVALID",
          severity: "critical",
          category: "html",
          line: 1,
          message: "HTML input must be a string (fail-closed).",
          snippet: ""
        }
      ]
    };
  }

  const violations = [];
  const iframeTagRe = /<iframe\b[^>]*>/gi;
  let tagMatch;
  while ((tagMatch = iframeTagRe.exec(html)) !== null) {
    const tag = tagMatch[0];
    const sandboxMatch = /\bsandbox\s*=\s*(?:"([^"]*)"|'([^']*)'|\{\s*(?:"([^"]*)"|'([^']*)'|`([^`]*)`)\s*\})/i.exec(
      tag
    );
    if (!sandboxMatch) {
      continue;
    }
    const sandboxValue =
      sandboxMatch[1] ??
      sandboxMatch[2] ??
      sandboxMatch[3] ??
      sandboxMatch[4] ??
      sandboxMatch[5] ??
      "";
    const tokens = new Set(
      sandboxValue
        .toLowerCase()
        .split(/\s+/)
        .filter(Boolean)
    );
    if (tokens.has("allow-scripts") && tokens.has("allow-same-origin")) {
      violations.push(
        makeViolation(
          "HTML-001",
          html,
          tagMatch.index,
          "iframe sandbox combines allow-scripts and allow-same-origin, enabling sandbox escape."
        )
      );
    }
  }

  return {
    passed: violations.length === 0,
    ruleSet: ["HTML-001"],
    violations
  };
}

const SECRET_PATTERNS = Object.freeze([
  Object.freeze({
    label: "GitHub personal access token (ghp_)",
    regex: /\bghp_[A-Za-z0-9]{12,}\b/g
  }),
  Object.freeze({
    label: "API secret key (sk-)",
    regex: /\bsk-[A-Za-z0-9_-]{16,}\b/g
  }),
  Object.freeze({
    label: "AWS access key ID (AKIA)",
    regex: /\bAKIA[0-9A-Z]{16}\b/g
  }),
  Object.freeze({
    label: "PEM private key header (BEGIN PRIVATE KEY)",
    regex: /BEGIN(?:\s+[A-Z0-9]+)*\s+PRIVATE\s+KEY/g
  })
]);

/**
 * Scans JS/TS (and inline HTML/JSX templates) for JS-001, JS-002, JS-003, and HTML-001.
 */
export function scanJsSource(source) {
  if (typeof source !== "string") {
    return {
      passed: false,
      ruleSet: ["JS-001", "JS-002", "JS-003", "HTML-001"],
      violations: [
        {
          ruleId: "INPUT-INVALID",
          severity: "critical",
          category: "js",
          line: 1,
          message: "Source input must be a string (fail-closed).",
          snippet: ""
        }
      ]
    };
  }

  const violations = [];
  const stripped = stripJsCommentsAndStrings(source);

  // JS-001: Empty fail-open catch {} or catch (e) {} (comments inside catch are stripped above,
  // so comment-only silent catch blocks are also flagged).
  const emptyCatchRe = /\bcatch\s*(?:\(\s*[^)]*\s*\))?\s*\{\s*\}/g;
  let match;
  while ((match = emptyCatchRe.exec(stripped)) !== null) {
    violations.push(
      makeViolation(
        "JS-001",
        source,
        match.index,
        "Empty fail-open catch block detected; handle, log, or rethrow the error."
      )
    );
  }

  // JS-002: eval( or new Function( dynamic code execution
  const dynamicExecRe =
    /(?:^|[^\w$.])(?:(?:globalThis|window|self)\s*\.\s*)?eval\s*\(|\(\s*0\s*,\s*eval\s*\)\s*\(|\bnew\s+Function\s*\(/g;
  while ((match = dynamicExecRe.exec(stripped)) !== null) {
    const rawMatched = match[0];
    const offsetAdjustment = /^[^\w$(]/.test(rawMatched) ? 1 : 0;
    violations.push(
      makeViolation(
        "JS-002",
        source,
        match.index + offsetAdjustment,
        "Dynamic code execution via eval() or new Function() is forbidden."
      )
    );
  }

  // JS-003: Hardcoded secret/token patterns (scanned on raw source since secrets live in strings)
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    while ((match = pattern.regex.exec(source)) !== null) {
      violations.push(
        makeViolation(
          "JS-003",
          source,
          match.index,
          `Hardcoded secret detected: ${pattern.label}.`
        )
      );
    }
  }

  // HTML-001: Also scan JSX / inline HTML template strings inside JS/TS files
  const htmlResult = scanHtmlSource(source);
  for (const v of htmlResult.violations) {
    violations.push(v);
  }

  violations.sort((a, b) => a.line - b.line || a.ruleId.localeCompare(b.ruleId));

  return {
    passed: violations.length === 0,
    ruleSet: ["JS-001", "JS-002", "JS-003", "HTML-001"],
    violations
  };
}
