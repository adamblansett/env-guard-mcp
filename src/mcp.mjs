import readline from "node:readline";
import { formatMarkdown } from "./formatters.mjs";
import {
  auditEnvText,
  diffEnvFiles,
  generateEnvExample,
  scanRepositoryEnv,
} from "./scanner.mjs";

const SERVER_INFO = { name: "env-guard-mcp", version: "1.0.0" };
const PROTOCOL_VERSION = "2024-11-05";

const TOOLS = [
  {
    name: "scan_repo_env_security",
    description:
      "Scan a local repository for .env .gitignore gaps, NEXT_PUBLIC/VITE client secret exposures, hardcoded live API tokens, weak auth secrets, wildcard CORS, TLS bypasses, and undocumented .env.example variables (strictly masks all secret values).",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string", description: "Target directory (defaults to '.')." },
        format: { type: "string", enum: ["markdown", "json"], description: "Output format (default: markdown)." },
      },
    },
  },
  {
    name: "diff_env_files",
    description:
      "Compare a .env file against .env.example to identify missing keys, undocumented keys, empty values, and unchanged placeholders (all values masked).",
    inputSchema: {
      type: "object",
      properties: {
        envPath: { type: "string", description: "Path to .env file (default: '.env')." },
        examplePath: { type: "string", description: "Path to .env.example file (default: '.env.example')." },
      },
    },
  },
  {
    name: "audit_env_text",
    description:
      "Audit raw .env key=value text for client-public secret leaks, short signing secrets, wildcard CORS, TLS bypasses, duplicate keys, and live tokens without echoing raw secrets.",
    inputSchema: {
      type: "object",
      properties: {
        content: { type: "string", description: "Raw .env contents to audit." },
        fileName: { type: "string", description: "Optional virtual filename (e.g. .env.production)." },
      },
      required: ["content"],
    },
  },
  {
    name: "generate_env_example",
    description:
      "Scan source files for process.env, import.meta.env, and os.getenv references and generate a clean .env.example template with safe placeholders.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string", description: "Target repository directory (defaults to '.')." },
      },
    },
  },
];

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function textResult(data) {
  const text = typeof data === "string" ? data : JSON.stringify(data, null, 2);
  return { content: [{ type: "text", text }] };
}

function handleRequest(req) {
  const { id, method, params } = req;
  if (method === "notifications/initialized" || method === "$/cancelRequest") return;

  if (method === "initialize") {
    return send({
      jsonrpc: "2.0",
      id,
      result: { protocolVersion: PROTOCOL_VERSION, capabilities: { tools: {} }, serverInfo: SERVER_INFO },
    });
  }

  if (method === "ping") return send({ jsonrpc: "2.0", id, result: {} });
  if (method === "tools/list") return send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};

    try {
      if (toolName === "scan_repo_env_security") {
        const report = scanRepositoryEnv(args.directory || ".");
        const out = args.format === "json" ? report : formatMarkdown(report);
        return send({ jsonrpc: "2.0", id, result: textResult(out) });
      }
      if (toolName === "diff_env_files") {
        return send({
          jsonrpc: "2.0",
          id,
          result: textResult(diffEnvFiles(args.envPath || ".env", args.examplePath || ".env.example")),
        });
      }
      if (toolName === "audit_env_text") {
        return send({
          jsonrpc: "2.0",
          id,
          result: textResult(auditEnvText(args.content, args.fileName || ".env")),
        });
      }
      if (toolName === "generate_env_example") {
        return send({
          jsonrpc: "2.0",
          id,
          result: textResult(generateEnvExample(args.directory || ".")),
        });
      }
      return send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } });
    } catch (err) {
      return send({
        jsonrpc: "2.0",
        id,
        result: { isError: true, content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }] },
      });
    }
  }

  if (id !== undefined) {
    return send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
}

export function startMcpServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      handleRequest(JSON.parse(trimmed));
    } catch (err) {
      send({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: `Parse error: ${err instanceof Error ? err.message : String(err)}` },
      });
    }
  });
}
