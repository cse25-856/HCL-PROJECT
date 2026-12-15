import fs from "node:fs";
import path from "node:path";

function formatUtcTimestampSlug(date) {
  return date.toISOString().replace(/[:.]/g, "-").replace("T", "_").slice(0, 19);
}

function escapeMdCell(value) {
  if (value === null || value === undefined || value === "") return "—";
  return String(value).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function renderFindingsSection(title, items, emptyMessage) {
  const lines = [`## ${title}`, ""];
  if (items.length === 0) {
    lines.push(`- ${emptyMessage}`, "");
    return lines.join("\n");
  }

  for (const item of items) {
    lines.push(`- **[${item.severity.toUpperCase()}] ${item.title}** (\`${item.id}\`)`);
    lines.push(`  - Details: ${item.details}`);
    if (item.recommendation) {
      lines.push(`  - Recommendation: ${item.recommendation}`);
    }
  }
  lines.push("");
  return lines.join("\n");
}

/**
 * Generates a beginner-friendly Markdown report from the structured scan result.
 */
export function buildMarkdownReport(report) {
  const { meta, authorization, dns, whois, analysis } = report;
  const lines = [];

  lines.push(`# DNS & WHOIS Reconnaissance Report: \`${meta.domain}\``);
  lines.push("");
  lines.push(`- **Generated (UTC):** ${meta.generatedAt}`);
  lines.push(`- **Mode:** \`${meta.mode}\``);
  lines.push(`- **Authorization Check:** ${authorization.method} — ${authorization.message}`);
  lines.push(
    `- **Summary:** ${analysis.summary.unavailableOrMissingCount} unavailable/missing/redacted note(s), ${analysis.summary.inconsistenciesCount} inconsistency/anomaly finding(s) (${analysis.summary.highSeverityCount} high severity)`
  );
  lines.push("");

  // DNS Records Table
  lines.push("## DNS Records");
  lines.push("");
  const recordOrder = ["A", "AAAA", "NS", "MX", "TXT", "CNAME", "DMARC", "WWW_CNAME"];
  const rows = [];

  for (const bucket of recordOrder) {
    for (const rec of dns.records[bucket] || []) {
      const displayType =
        bucket === "DMARC" ? "TXT (_dmarc)" : bucket === "WWW_CNAME" ? "CNAME (www)" : rec.type;
      const val =
        rec.priority !== undefined ? `${rec.priority} ${rec.value}` : rec.value;
      rows.push(
        `| \`${displayType}\` | \`${escapeMdCell(rec.name)}\` | ${
          rec.ttl !== null && rec.ttl !== undefined ? `${rec.ttl}s` : "N/A"
        } | \`${escapeMdCell(val)}\` | \`${rec.sourceTool}\` |`
      );
    }
  }

  if (rows.length > 0) {
    lines.push("| Type | Owner | TTL | Value | Source |");
    lines.push("| --- | --- | --- | --- | --- |");
    lines.push(...rows);
  } else {
    lines.push("_No DNS records were parsed._");
  }
  lines.push("");

  // Email Authentication Summary
  lines.push("## Email Authentication (SPF & DMARC)");
  lines.push("");
  lines.push(
    `- **SPF Records Found:** ${
      dns.emailAuth.spf.length > 0
        ? dns.emailAuth.spf.map((r) => `\`${r.value}\``).join("; ")
        : "None found"
    }`
  );
  lines.push(
    `- **DMARC Records Found (\`_dmarc.${meta.domain}\`):** ${
      dns.emailAuth.dmarc.length > 0
        ? dns.emailAuth.dmarc.map((r) => `\`${r.value}\``).join("; ")
        : "None found"
    }`
  );
  lines.push("");

  // WHOIS Details
  lines.push("## WHOIS Registration Information");
  lines.push("");
  if (!whois.available || whois.notFound) {
    lines.push(
      `_WHOIS data unavailable (missingTool=${whois.missingTool}, timedOut=${whois.timedOut}, notFound=${whois.notFound})._`
    );
    lines.push("");
  } else {
    const wf = whois.fields;
    lines.push("| Field | Value |");
    lines.push("| --- | --- |");
    lines.push(`| Registrar | ${escapeMdCell(wf.registrar)} |`);
    lines.push(`| Creation Date | ${escapeMdCell(wf.creationDate)} |`);
    lines.push(`| Updated Date | ${escapeMdCell(wf.updatedDate)} |`);
    lines.push(`| Expiration Date | ${escapeMdCell(wf.expirationDate)} |`);
    lines.push(
      `| Name Servers | ${
        wf.nameServers.length > 0 ? wf.nameServers.map((n) => `\`${n}\``).join(", ") : "—"
      } |`
    );
    lines.push(
      `| Domain Status | ${
        wf.domainStatus.length > 0 ? wf.domainStatus.map((s) => `\`${s}\``).join(", ") : "—"
      } |`
    );
    lines.push(`| Registrant Name | ${escapeMdCell(wf.registrant.name)} |`);
    lines.push(`| Registrant Organization | ${escapeMdCell(wf.registrant.organization)} |`);
    lines.push(`| Registrant Country | ${escapeMdCell(wf.registrant.country)} |`);
    lines.push(`| Privacy / Redaction Detected | ${whois.privacyProtected ? "Yes" : "No"} |`);
    lines.push("");
  }

  // Flagged Findings
  lines.push(
    renderFindingsSection(
      "Unavailable, Missing, or Redacted Information",
      analysis.unavailableOrMissing,
      "All expected DNS records and WHOIS fields were present and unredacted."
    )
  );

  lines.push(
    renderFindingsSection(
      "Inconsistencies & Anomalies",
      analysis.inconsistencies,
      "No cross-source mismatches or configuration anomalies detected."
    )
  );

  // Query Execution Diagnostics
  lines.push("## Utility Execution Status");
  lines.push("");
  lines.push("| Query | Type | Tool | Exit Code | Timed Out | Missing Tool | Records Parsed |");
  lines.push("| --- | --- | --- | --- | --- | --- | --- |");
  for (const q of dns.queryStatus) {
    lines.push(
      `| \`${q.queryName}\` | \`${q.recordType}\` | \`${q.tool}\` | ${
        q.exitCode ?? "N/A"
      } | ${q.timedOut} | ${q.missingTool} | ${q.recordCount} |`
    );
  }
  lines.push(
    `| \`${meta.domain}\` | \`WHOIS\` | \`whois\` | ${whois.exitCode ?? "N/A"} | ${
      whois.timedOut
    } | ${whois.missingTool} | ${whois.available && !whois.notFound ? "Parsed" : "0"} |`
  );
  lines.push("");

  return lines.join("\n");
}

/**
 * Writes JSON and Markdown reports into the target output directory.
 */
export function writeReports({ report, outputDir = "outputs", cwd = process.cwd() }) {
  const resolvedDir = path.resolve(cwd, outputDir);
  fs.mkdirSync(resolvedDir, { recursive: true });

  const stamp = formatUtcTimestampSlug(new Date(report.meta.generatedAt));
  const safeBase = `${report.meta.domain.replace(/[^a-z0-9.-]/gi, "_")}_${stamp}`;

  const jsonPath = path.join(resolvedDir, `${safeBase}.json`);
  const mdPath = path.join(resolvedDir, `${safeBase}.md`);

  fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2) + "\n", "utf8");
  fs.writeFileSync(mdPath, buildMarkdownReport(report), "utf8");

  return {
    outputDir: resolvedDir,
    jsonPath,
    mdPath,
  };
}
