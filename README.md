# env-guard-mcp

> Zero-dependency CLI and stdio MCP server that audits `.env` files, `.gitignore` coverage, client-bundle secret leaks (`NEXT_PUBLIC_` / `VITE_`), weak signing keys, leaked tokens, and generates `.env.example` templates without ever exposing raw secret values.

## Exposed MCP Tools (`stdio`)

| Tool | What it does |
|---|---|
| `scan_repo_env_security` | Audits `.gitignore`, `.env*`, `.env.example`, and source code env references across 10 rules (`ENV-001`..`ENV-010`) |
| `diff_env_files` | Diffs `.env` vs `.env.example` for missing keys, undocumented keys, empty vars, and stale placeholders (all values masked) |
| `audit_env_text` | Audits raw `.env` text for client secret leaks, short JWT/auth secrets, wildcard CORS, TLS bypasses, and duplicates |
| `generate_env_example` | Scans JS/TS/Python codebases and outputs a safe `.env.example` template with non-secret placeholders |

## Client Configuration (Claude Desktop / Cursor / Antigravity)

```json
{
  "mcpServers": {
    "env-guard": {
      "command": "npx",
      "args": ["-y", "@adamblansett/env-guard-mcp", "--mcp"]
    }
  }
}
```

Or run directly from GitHub:

```json
{
  "mcpServers": {
    "env-guard": {
      "command": "npx",
      "args": ["-y", "-p", "github:adamblansett/env-guard-mcp#v1.0.0", "env-guard-mcp"]
    }
  }
}
```

## CLI Usage

```bash
node bin/cli.mjs . --fail-on high
```

## License

MIT
