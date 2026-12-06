import fs from "node:fs";
import path from "node:path";

const IGNORE_DIRS = new Set([".git", "node_modules", "dist", "build", ".next", "coverage", ".venv"]);
const CODE_EXTENSIONS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".go", ".rb", ".rs", ".java", ".yml", ".yaml", ".json", ".toml", ".sh", ".env", ".example"]);
const PUBLIC_PREFIXES = ["NEXT_PUBLIC_", "VITE_", "REACT_APP_", "EXPO_PUBLIC_", "PUBLIC_"];
const SENSITIVE_NAME_PATTERN = /(SECRET|PRIVATE|SERVICE_ROLE|DATABASE_URL|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|TOKEN|SIGNING_KEY|WEBHOOK_SECRET)/i;
const PLACEHOLDER_VALUE_PATTERN = /^(?:changeme|replace[-_]?me|your[-_a-z0-9]*|example[-_a-z0-9]*|placeholder|dummy|test[-_a-z0-9]*|mock|xxx+|<\s*[^>]+>|\$\{[^}]+\}|dev-insecure.*)$/i;
const SEVERITY_WEIGHT = { critical: 30, high: 20, medium: 10, low: 4 };
const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

const LIVE_TOKEN_PATTERNS = [
  { name: "Stripe live secret key", regex: /\b(?:sk_live|rk_live)_[A-Za-z0-9]{16,}\b/g },
  { name: "GitHub PAT", regex: /\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{20,}\b/g },
  { name: "GitHub fine-grained PAT", regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { name: "AWS access key ID", regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "Google/Firebase API key", regex: /\bAIza[0-9A-Za-z_-]{30,}\b/g },
  { name: "Private key block", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
  { name: "Database DSN with embedded password", regex: /\bpostgres(?:ql)?:\/\/[^:\s]+:[^@\s]{6,}@[^\s'"]+/gi },
];

export function maskValue(val) {
  const s = String(val ?? "").trim();
  if (!s) return "";
  if (s.length <= 6) return "***";
  return `${s.slice(0, 4)}***`;
}

function isPlaceholder(val) {
  const clean = String(val ?? "").trim().replace(/^["']|["']$/g, "");
  if (!clean) return true;
  if (PLACEHOLDER_VALUE_PATTERN.test(clean)) return true;
  if (/postgres(?:ql)?:\/\/user:pass(?:word)?@(?:localhost|127\.0\.0\.1|db)/i.test(clean)) return true;
  return false;
}

export function parseEnvFile(content) {
  const lines = String(content || "").split(/\r?\n/);
  const entries = new Map();
  const duplicates = [];

  lines.forEach((rawLine, idx) => {
    const lineNum = idx + 1;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) return;
    const match = trimmed.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!match) return;
    const key = match[1];
    let val = match[2].trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    } else {
      val = val.replace(/\s+#.*$/, "").trim();
    }

    const record = {
      key,
      line: lineNum,
      maskedValue: maskValue(val),
      length: val.length,
      isEmpty: val.length === 0,
      isPlaceholder: isPlaceholder(val),
      _rawLength: val.length,
      _hasWildcard: val === "*",
      _isTlsZero: val === "0" || val.toLowerCase() === "false",
      _hasSslDisable: /sslmode=disable/i.test(val),
      _hasLiveToken: LIVE_TOKEN_PATTERNS.some((p) => {
        p.regex.lastIndex = 0;
        return p.regex.test(val);
      }),
      _isWeakDefault: /^(?:dev|secret|changeme|password|123456|default|dev-insecure.*)$/i.test(val),
    };

    if (entries.has(key)) {
      duplicates.push({ key, line: lineNum, firstLine: entries.get(key).line });
    }
    entries.set(key, record);
  });

  return { entries, duplicates };
}

export function auditEnvText(content, fileName = ".env", options = {}) {
  const { entries, duplicates } = parseEnvFile(content);
  const findings = [];
  const isExampleFile = options.isExampleFile ?? /\.example$|\.sample$|\.template$/i.test(fileName);

  for (const dup of duplicates) {
    findings.push({
      ruleId: "ENV-010",
      severity: "low",
      file: fileName,
      line: dup.line,
      key: dup.key,
      message: `Duplicate key '${dup.key}' overrides earlier definition on line ${dup.firstLine}.`,
      recommendation: `Remove duplicate '${dup.key}' assignment to prevent silent config drift.`,
    });
  }

  for (const [key, item] of entries.entries()) {
    const publicPrefix = PUBLIC_PREFIXES.find((p) => key.startsWith(p));
    if (publicPrefix && SENSITIVE_NAME_PATTERN.test(key)) {
      findings.push({
        ruleId: "ENV-001",
        severity: "critical",
        file: fileName,
        line: item.line,
        key,
        maskedValue: item.maskedValue,
        message: `Client-bundled public env '${key}' uses sensitive suffix under '${publicPrefix}' and will be exposed in frontend JS.`,
        recommendation: `Rename without '${publicPrefix}' and access strictly on the server runtime.`,
      });
    }

    if (item._hasLiveToken) {
      findings.push({
        ruleId: isExampleFile ? "ENV-008" : "ENV-003",
        severity: "critical",
        file: fileName,
        line: item.line,
        key,
        maskedValue: item.maskedValue,
        message: isExampleFile
          ? `Live credential or non-placeholder secret detected inside committed template '${fileName}' for key '${key}' (${item.maskedValue}).`
          : `Live provider secret pattern detected for '${key}' (${item.maskedValue}). Ensure '${fileName}' is never committed.`,
        recommendation: isExampleFile
          ? `Replace '${key}' value in '${fileName}' with an empty string or placeholder and rotate the credential.`
          : `Rotate the credential if ever committed and store it strictly in your secret manager.`,
      });
    }

    if (!isExampleFile && /(?:AUTH_SECRET|JWT_SECRET|NEXTAUTH_SECRET|SESSION_SECRET)/i.test(key)) {
      if (item.isEmpty || item.length < 32 || item._isWeakDefault) {
        findings.push({
          ruleId: "ENV-004",
          severity: "high",
          file: fileName,
          line: item.line,
          key,
          maskedValue: item.maskedValue,
          message: `Signing secret '${key}' (${item.maskedValue || "empty"}) is missing, < 32 chars (${item.length}), or uses a dev default.`,
          recommendation: `Generate a random >= 32-byte secret (e.g. openssl rand -base64 32).`,
        });
      }
    }

    if (!isExampleFile && /^CORS_ORIGINS?$/i.test(key) && item._hasWildcard) {
      findings.push({
        ruleId: "ENV-005",
        severity: "high",
        file: fileName,
        line: item.line,
        key,
        maskedValue: "*",
        message: `Wildcard CORS origin '*' configured in '${key}'.`,
        recommendation: `Specify explicit allowlisted origin URLs separated by commas.`,
      });
    }

    if (!isExampleFile && ((/^NODE_TLS_REJECT_UNAUTHORIZED$/i.test(key) && item._isTlsZero) || item._hasSslDisable)) {
      findings.push({
        ruleId: "ENV-009",
        severity: "high",
        file: fileName,
        line: item.line,
        key,
        maskedValue: item.maskedValue,
        message: `TLS verification disabled via '${key}' (${item.maskedValue}).`,
        recommendation: `Enable strict TLS verification and remove NODE_TLS_REJECT_UNAUTHORIZED=0 / sslmode=disable.`,
      });
    }
  }

  return {
    fileName,
    keysCount: entries.size,
    findings,
  };
}

export function diffEnvFiles(envPath, examplePath) {
  const absEnv = path.resolve(envPath);
  const absEx = path.resolve(examplePath);
  if (!fs.existsSync(absEnv)) throw new Error(`Env file not found: ${envPath}`);
  if (!fs.existsSync(absEx)) throw new Error(`Example env file not found: ${examplePath}`);

  const envParsed = parseEnvFile(fs.readFileSync(absEnv, "utf8"));
  const exParsed = parseEnvFile(fs.readFileSync(absEx, "utf8"));

  const missingInEnv = [];
  const undocumentedInEnv = [];
  const emptyInEnv = [];
  const unchangedPlaceholders = [];

  for (const [key] of exParsed.entries.entries()) {
    if (!envParsed.entries.has(key)) {
      missingInEnv.push(key);
    } else {
      const val = envParsed.entries.get(key);
      if (val.isEmpty) emptyInEnv.push(key);
      else if (val.isPlaceholder) {
        unchangedPlaceholders.push({ key, maskedValue: val.maskedValue });
      }
    }
  }

  for (const [key, val] of envParsed.entries.entries()) {
    if (!exParsed.entries.has(key)) {
      undocumentedInEnv.push({ key, maskedValue: val.maskedValue });
    }
  }

  return {
    envFile: absEnv,
    exampleFile: absEx,
    inSync: missingInEnv.length === 0 && undocumentedInEnv.length === 0 && emptyInEnv.length === 0,
    missingInEnv,
    undocumentedInEnv,
    emptyInEnv,
    unchangedPlaceholders,
  };
}

function collectFiles(dirPath, out = []) {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      collectFiles(full, out);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (CODE_EXTENSIONS.has(ext) || entry.name.startsWith(".env") || entry.name === ".gitignore") {
        out.push(full);
      }
    }
  }
  return out;
}

function extractEnvReferences(content) {
  const refs = new Set();
  const patterns = [
    /\bprocess\.env\.([A-Z][A-Z0-9_]{1,63})\b/g,
    /\bimport\.meta\.env\.([A-Z][A-Z0-9_]{1,63})\b/g,
    /\bos\.(?:getenv|environ\.get)\(\s*["']([A-Z][A-Z0-9_]{1,63})["']/g,
    /\bos\.environ\[\s*["']([A-Z][A-Z0-9_]{1,63})["']\s*\]/g,
  ];
  for (const rx of patterns) {
    for (const m of content.matchAll(rx)) {
      refs.add(m[1]);
    }
  }
  return refs;
}

export function scanRepositoryEnv(directory = ".") {
  const absDir = path.resolve(directory);
  if (!fs.existsSync(absDir)) {
    throw new Error(`Directory does not exist: ${directory}`);
  }
  const files = collectFiles(absDir);
  const findings = [];
  const referencedKeys = new Set();

  // Check .gitignore for .env protection (ENV-002)
  const gitignorePath = path.join(absDir, ".gitignore");
  if (fs.existsSync(gitignorePath)) {
    const gi = fs.readFileSync(gitignorePath, "utf8");
    const coversEnv = /^\s*\.env\b/m.test(gi) || /^\s*\.env\.\*/m.test(gi);
    if (!coversEnv) {
      findings.push({
        ruleId: "ENV-002",
        severity: "critical",
        file: ".gitignore",
        line: 1,
        message: ".gitignore does not ignore .env files, risking accidental credential commits.",
        recommendation: "Add '.env' and '.env.*' (with '!.env.example') to .gitignore.",
      });
    }
  }

  // Locate and parse .env.example (ENV-007 / ENV-008)
  const exampleCandidates = [".env.example", ".env.template", ".env.sample"].map((n) =>
    path.join(absDir, n),
  );
  const foundExample = exampleCandidates.find((p) => fs.existsSync(p));
  const exampleKeys = new Set();

  if (foundExample) {
    const relEx = path.relative(absDir, foundExample).replace(/\\/g, "/");
    const exContent = fs.readFileSync(foundExample, "utf8");
    const exParsed = parseEnvFile(exContent);
    for (const k of exParsed.entries.keys()) exampleKeys.add(k);
    const exAudit = auditEnvText(exContent, relEx, { isExampleFile: true });
    findings.push(...exAudit.findings);
  }

  for (const filePath of files) {
    const rel = path.relative(absDir, filePath).replace(/\\/g, "/");
    const base = path.basename(filePath);
    const content = fs.readFileSync(filePath, "utf8");

    if (base.startsWith(".env") && !/example|template|sample/i.test(base)) {
      const envAudit = auditEnvText(content, rel, { isExampleFile: false });
      findings.push(...envAudit.findings);
      continue;
    }

    if (rel === ".gitignore" || /test\./i.test(base) || base.startsWith(".env")) continue;

    // Collect env references in source code
    for (const refKey of extractEnvReferences(content)) {
      referencedKeys.add(refKey);
      if (PUBLIC_PREFIXES.some((p) => refKey.startsWith(p)) && SENSITIVE_NAME_PATTERN.test(refKey)) {
        findings.push({
          ruleId: "ENV-001",
          severity: "critical",
          file: rel,
          line: 1,
          key: refKey,
          message: `Client-public env reference '${refKey}' with sensitive name detected in '${rel}'.`,
          recommendation: `Move secret usage to a server-only endpoint without client public prefix.`,
        });
      }
    }

    // Scan source code for live secret patterns (NEVER echo raw secret)
    const lines = content.split(/\r?\n/);
    lines.forEach((line, idx) => {
      for (const pat of LIVE_TOKEN_PATTERNS) {
        pat.regex.lastIndex = 0;
        const m = pat.regex.exec(line);
        if (m && !isPlaceholder(m[0])) {
          findings.push({
            ruleId: "ENV-003",
            severity: "critical",
            file: rel,
            line: idx + 1,
            maskedValue: maskValue(m[0]),
            message: `${pat.name} detected in source file '${rel}' (${maskValue(m[0])}).`,
            recommendation: "Remove hardcoded credential from source code and load via environment variable.",
          });
        }
      }
    });
  }

  if (referencedKeys.size > 0 && !foundExample) {
    findings.push({
      ruleId: "ENV-007",
      severity: "low",
      file: ".env.example",
      line: 1,
      message: `Codebase references ${referencedKeys.size} environment variable(s) but no .env.example file exists.`,
      recommendation: "Run generate_env_example to create a documented .env.example template.",
    });
  } else if (foundExample) {
    const relEx = path.relative(absDir, foundExample).replace(/\\/g, "/");
    for (const refKey of referencedKeys) {
      if (!exampleKeys.has(refKey) && refKey !== "NODE_ENV" && refKey !== "CI") {
        findings.push({
          ruleId: "ENV-006",
          severity: "medium",
          file: relEx,
          line: 1,
          key: refKey,
          message: `Environment variable '${refKey}' is referenced in code but missing from '${relEx}'.`,
          recommendation: `Add '${refKey}=' placeholder to '${relEx}'.`,
        });
      }
    }
  }

  const rawScore = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] || 5), 0);
  const riskScore = Math.min(100, rawScore);
  const maxRank = findings.reduce((max, f) => Math.max(max, SEVERITY_RANK[f.severity] || 0), 0);
  const riskLevel =
    maxRank >= 4 ? "critical" : maxRank === 3 ? "high" : maxRank === 2 ? "medium" : maxRank === 1 ? "low" : "safe";

  return {
    directory: absDir,
    filesScanned: files.length,
    referencedKeysCount: referencedKeys.size,
    riskScore,
    riskLevel,
    countsBySeverity: {
      critical: findings.filter((f) => f.severity === "critical").length,
      high: findings.filter((f) => f.severity === "high").length,
      medium: findings.filter((f) => f.severity === "medium").length,
      low: findings.filter((f) => f.severity === "low").length,
    },
    findings,
  };
}

export function generateEnvExample(directory = ".") {
  const absDir = path.resolve(directory);
  if (!fs.existsSync(absDir)) throw new Error(`Directory does not exist: ${directory}`);
  const files = collectFiles(absDir);
  const keys = new Set();
  for (const filePath of files) {
    const ext = path.extname(filePath).toLowerCase();
    if ([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py"].includes(ext)) {
      for (const k of extractEnvReferences(fs.readFileSync(filePath, "utf8"))) {
        if (k !== "NODE_ENV" && k !== "CI") keys.add(k);
      }
    }
  }

  const sorted = [...keys].sort();
  const lines = ["# Generated by env-guard-mcp (safe placeholders only)"];
  for (const k of sorted) {
    const placeholder = /URL|URI|ORIGIN/i.test(k)
      ? "http://localhost:3000"
      : /SECRET|TOKEN|KEY|PASSWORD/i.test(k)
        ? "replace-with-secret-value"
        : /PORT/i.test(k)
          ? "3000"
          : "";
    lines.push(`${k}=${placeholder}`);
  }
  return {
    directory: absDir,
    keysCount: sorted.length,
    keys: sorted,
    template: lines.join("\n") + "\n",
  };
}
