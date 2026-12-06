export function formatMarkdown(report) {
  const lines = ["# Env Guard Security Report", ""];
  lines.push(`- **Directory:** \`${report.directory}\``);
  lines.push(`- **Files scanned:** ${report.filesScanned}`);
  lines.push(`- **Risk level:** ${report.riskLevel.toUpperCase()} (score ${report.riskScore}/100)`);
  lines.push(
    `- **Findings:** critical=${report.countsBySeverity.critical}, high=${report.countsBySeverity.high}, medium=${report.countsBySeverity.medium}, low=${report.countsBySeverity.low}`,
  );
  lines.push("");

  if (report.findings.length === 0) {
    lines.push("No .env exposure, credential leak, or config drift issues detected.");
    return lines.join("\n");
  }

  lines.push("## Findings (raw secrets are strictly masked)");
  for (const f of report.findings) {
    lines.push(`- **[${f.ruleId}] (${f.severity.toUpperCase()})** \`${f.file}:${f.line}\` — ${f.message}`);
    lines.push(`  - Fix: ${f.recommendation}`);
  }
  return lines.join("\n");
}
