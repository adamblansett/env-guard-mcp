import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  auditEnvText,
  diffEnvFiles,
  generateEnvExample,
  maskValue,
  scanRepositoryEnv,
} from "../src/scanner.mjs";

test("maskValue hides secret payloads", () => {
  assert.equal(maskValue("abc"), "***");
  assert.equal(maskValue("sk_live_SuperSecretToken999"), "sk_l***");
});

test("auditEnvText flags leaks and NEVER echoes raw secrets", () => {
  const rawStripe = ["sk", "live", "TopSecret1234567890ABCDEF"].join("_");
  const rawPubSecret = "mega_private_service_role_value_xyz";
  const content = [
    `NEXT_PUBLIC_SERVICE_ROLE_KEY=${rawPubSecret}`,
    `STRIPE_KEY=${rawStripe}`,
    "JWT_SECRET=short123",
    "CORS_ORIGINS=*",
    "NODE_TLS_REJECT_UNAUTHORIZED=0",
    "PORT=3000",
    "PORT=4000",
  ].join("\n");

  const res = auditEnvText(content, ".env.production");
  const serialized = JSON.stringify(res);

  assert.doesNotMatch(serialized, new RegExp(rawStripe));
  assert.doesNotMatch(serialized, new RegExp(rawPubSecret));
  assert.doesNotMatch(serialized, /short123/);

  const ids = new Set(res.findings.map((f) => f.ruleId));
  for (const id of ["ENV-001", "ENV-003", "ENV-004", "ENV-005", "ENV-009", "ENV-010"]) {
    assert.ok(ids.has(id), `Expected ${id}`);
  }
});

test("scanRepositoryEnv catches missing .gitignore coverage and undocumented keys without leaking secrets", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "env-guard-"));
  const rawGhToken = ["ghp", "VerySecretGitHubToken9988776655"].join("_");
  try {
    fs.writeFileSync(path.join(tmpDir, ".gitignore"), "node_modules/\n");
    fs.writeFileSync(path.join(tmpDir, ".env.example"), "API_URL=http://localhost:3000\n");
    fs.writeFileSync(
      path.join(tmpDir, "config.ts"),
      `export const k = process.env.OPENAI_API_KEY;\nexport const leak = "${rawGhToken}";\n`,
    );

    const report = scanRepositoryEnv(tmpDir);
    const serialized = JSON.stringify(report);
    assert.doesNotMatch(serialized, new RegExp(rawGhToken));

    const ids = new Set(report.findings.map((f) => f.ruleId));
    assert.ok(ids.has("ENV-002"));
    assert.ok(ids.has("ENV-003"));
    assert.ok(ids.has("ENV-006"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("diffEnvFiles and generateEnvExample work cleanly with masked values", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "env-diff-"));
  const rawDbSecret = "super_secret_prod_db_password";
  try {
    const envPath = path.join(tmpDir, ".env");
    const exPath = path.join(tmpDir, ".env.example");
    fs.writeFileSync(envPath, `API_SECRET=${rawDbSecret}\nEXTRA_KEY=custom_val\n`);
    fs.writeFileSync(exPath, "API_SECRET=changeme\nMISSING_KEY=\n");
    fs.writeFileSync(path.join(tmpDir, "app.mjs"), "const u = process.env.DATABASE_URL;\n");

    const diff = diffEnvFiles(envPath, exPath);
    assert.equal(diff.inSync, false);
    assert.deepEqual(diff.missingInEnv, ["MISSING_KEY"]);
    assert.equal(diff.undocumentedInEnv[0].key, "EXTRA_KEY");
    assert.doesNotMatch(JSON.stringify(diff), new RegExp(rawDbSecret));

    const gen = generateEnvExample(tmpDir);
    assert.ok(gen.keys.includes("DATABASE_URL"));
    assert.match(gen.template, /DATABASE_URL=http:\/\/localhost:3000/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("stdio MCP server handles initialize, tools/list, and tools/call", async () => {
  const child = spawn(process.execPath, ["bin/mcp.mjs"], {
    cwd: process.cwd(),
    stdio: ["pipe", "pipe", "pipe"],
  });

  const responses = [];
  let buffer = "";
  child.stdout.on("data", (chunk) => {
    buffer += chunk.toString();
    let idx;
    while ((idx = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (line) responses.push(JSON.parse(line));
    }
  });

  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })}\n`);
  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })}\n`);
  child.stdin.write(
    `${JSON.stringify({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "audit_env_text", arguments: { content: "JWT_SECRET=tiny" } },
    })}\n`,
  );

  for (let i = 0; i < 40 && responses.length < 3; i += 1) {
    await new Promise((r) => setTimeout(r, 25));
  }
  child.kill();

  assert.equal(responses.length, 3);
  assert.equal(responses[0].result.serverInfo.name, "env-guard-mcp");
  assert.equal(responses[1].result.tools.length, 4);
  const toolOut = JSON.parse(responses[2].result.content[0].text);
  assert.ok(toolOut.findings.some((f) => f.ruleId === "ENV-004"));
});
