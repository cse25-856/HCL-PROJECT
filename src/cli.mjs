#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";

import {
  ETHICAL_REMINDER,
  loadConfig,
  normalizeAndValidateDomain,
  verifyAuthorization,
} from "./authorization.mjs";
import { collectLiveDns, collectLiveWhois } from "./runner.mjs";
import { parseAllDnsExecutions } from "./parsers/dnsParser.mjs";
import { parseWhoisOutput } from "./parsers/whoisParser.mjs";
import { analyzeResults } from "./analyzer.mjs";
import { writeReports } from "./reporter.mjs";

const USAGE_TEXT = `
DNS and WHOIS Information Gathering Tool (Authorized Reconnaissance)

Usage:
  node src/cli.mjs --domain <domain> [options]
  node src/cli.mjs --fixture <fixture-name-or-path> [options]

Options:
  -d, --domain <domain>       Authorized target domain (e.g., example.com)
  -f, --fixture <name|path>   Run in safe offline fixture mode (e.g., discrepancy-acme, healthy-example)
  -c, --config <path>         Path to config JSON (defaults to config/authorized-targets.json if present)
      --authorized            Confirm explicit authorization to scan the target domain
      --dns-tool <tool>       DNS utility preference: auto | dig | host | nslookup (default: auto)
      --timeout <ms>          Command timeout in milliseconds (default: 8000)
      --out-dir <dir>         Directory to save JSON & Markdown reports (default: outputs)
      --no-www-cname          Skip auxiliary CNAME check on www.<domain>
  -q, --quiet                 Reduce console summary output
  -h, --help                  Show this help message
`.trim();

/**
 * Parses CLI arguments into a normalized options object.
 */
export function parseCliArgs(argv) {
  const opts = {
    domain: null,
    fixture: null,
    config: null,
    authorized: false,
    dnsTool: null,
    timeoutMs: null,
    outDir: null,
    checkWwwCname: true,
    quiet: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "--authorized") {
      opts.authorized = true;
    } else if (arg === "-q" || arg === "--quiet") {
      opts.quiet = true;
    } else if (arg === "--no-www-cname") {
      opts.checkWwwCname = false;
    } else if (arg === "-d" || arg === "--domain") {
      opts.domain = argv[++i] ?? null;
    } else if (arg === "-f" || arg === "--fixture") {
      opts.fixture = argv[++i] ?? null;
    } else if (arg === "-c" || arg === "--config") {
      opts.config = argv[++i] ?? null;
    } else if (arg === "--dns-tool") {
      opts.dnsTool = argv[++i] ?? null;
    } else if (arg === "--timeout") {
      const raw = Number.parseInt(argv[++i], 10);
      if (Number.isNaN(raw) || raw <= 0) {
        throw new Error("--timeout must be a positive integer (milliseconds).");
      }
      opts.timeoutMs = raw;
    } else if (arg === "--out-dir") {
      opts.outDir = argv[++i] ?? null;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return opts;
}

function resolveFixturePath(fixtureArg, cwd) {
  if (fs.existsSync(path.resolve(cwd, fixtureArg))) {
    return path.resolve(cwd, fixtureArg);
  }
  const byName = path.resolve(cwd, "fixtures", `${fixtureArg}.json`);
  if (fs.existsSync(byName)) {
    return byName;
  }
  throw new Error(
    `Fixture "${fixtureArg}" not found. Try "discrepancy-acme", "healthy-example", or a valid JSON path.`
  );
}

async function promptText(question) {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  try {
    return await rl.question(question);
  } finally {
    rl.close();
  }
}

/**
 * Orchestrates authorization check, data collection (fixture or live), parsing, analysis, and reporting.
 */
export async function executeScan(cliOpts, env = {}) {
  const cwd = env.cwd || process.cwd();
  const isTty = env.isTty ?? Boolean(process.stdin.isTTY);
  const askFn = env.promptFn || (isTty ? promptText : null);

  const config = loadConfig(cliOpts.config, cwd);
  const defaults = config.defaults || {};

  const mode = cliOpts.fixture ? "fixture" : "live";
  let fixtureData = null;

  if (mode === "fixture") {
    const fixturePath = resolveFixturePath(cliOpts.fixture, cwd);
    fixtureData = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
  }

  let rawDomain = cliOpts.domain || (fixtureData ? fixtureData.domain : null);
  if (!rawDomain) {
    if (!askFn) {
      throw new Error(
        "No target domain provided. Pass --domain <domain> or --fixture <name> (use --help for usage)."
      );
    }
    rawDomain = await askFn("Enter authorized target domain (e.g., example.com): ");
  }

  const domain = normalizeAndValidateDomain(rawDomain);

  const authResult = await verifyAuthorization({
    domain,
    mode,
    authorizedFlag: cliOpts.authorized,
    allowlist: config.authorized_domains,
    confirmCallback: askFn
      ? async (target) => {
          const answer = await askFn(
            `Confirm you own or have written authorization to inspect "${target}" [y/N]: `
          );
          return /^(y|yes)$/i.test(answer.trim());
        }
      : null,
  });

  if (!authResult.authorized) {
    const err = new Error(authResult.message);
    err.code = "AUTHORIZATION_REQUIRED";
    throw err;
  }

  const timeoutMs = cliOpts.timeoutMs ?? defaults.timeout_ms ?? 8000;
  const dnsTool = cliOpts.dnsTool ?? defaults.dns_tool ?? "auto";
  const outputDir = cliOpts.outDir ?? defaults.output_dir ?? "outputs";
  const checkWwwCname = cliOpts.checkWwwCname ?? defaults.check_www_cname ?? true;

  let rawDns;
  let rawWhois;

  if (mode === "fixture") {
    rawDns = fixtureData.dns;
    rawWhois = fixtureData.whois;
  } else {
    rawDns = collectLiveDns({
      domain,
      preferredTool: dnsTool,
      timeoutMs,
      checkWwwCname,
    });
    rawWhois = collectLiveWhois({ domain, timeoutMs });
  }

  const parsedDns = parseAllDnsExecutions(rawDns.executions || [], domain);
  const parsedWhois = parseWhoisOutput(rawWhois.stdout || "", rawWhois);

  const analysis = analyzeResults({
    dns: parsedDns,
    whois: parsedWhois,
    options: {
      lowTtlThreshold: defaults.low_ttl_threshold ?? 60,
      highTtlThreshold: defaults.high_ttl_threshold ?? 86400,
    },
  });

  const report = {
    meta: {
      domain,
      mode,
      generatedAt: (env.now || new Date()).toISOString(),
      dnsToolUsed: rawDns.selectedTool || "unknown",
      warnings: [...(rawDns.warnings || []), ...(rawWhois.warnings || [])],
    },
    authorization: authResult,
    dns: parsedDns,
    whois: parsedWhois,
    analysis,
  };

  const written = writeReports({ report, outputDir, cwd });
  return { report, written };
}

function printConsoleSummary(report, written) {
  const { meta, authorization, dns, whois, analysis } = report;
  console.log("");
  console.log(`Target Domain : ${meta.domain}`);
  console.log(`Mode          : ${meta.mode}`);
  console.log(`Authorization : ${authorization.method} (${authorization.message})`);
  console.log(`DNS Tool Used : ${meta.dnsToolUsed}`);
  console.log(
    `DNS Records   : A=${dns.records.A.length}, AAAA=${dns.records.AAAA.length}, NS=${dns.records.NS.length}, MX=${dns.records.MX.length}, TXT=${dns.records.TXT.length}, CNAME=${dns.records.CNAME.length}, SPF=${dns.emailAuth.spf.length}, DMARC=${dns.emailAuth.dmarc.length}`
  );
  console.log(
    `WHOIS Status  : ${
      whois.available && !whois.notFound
        ? `Registrar="${whois.fields.registrar || "N/A"}", NS=${whois.fields.nameServers.length}, Redacted=${whois.privacyProtected}`
        : "Unavailable / Timed Out / Missing Tool"
    }`
  );
  console.log(
    `Findings      : ${analysis.summary.unavailableOrMissingCount} unavailable/missing/redacted, ${analysis.summary.inconsistenciesCount} inconsistencies (${analysis.summary.highSeverityCount} high)`
  );

  if (meta.warnings.length > 0) {
    console.log("\nExecution Warnings:");
    for (const w of meta.warnings) console.log(`  - ${w}`);
  }

  if (analysis.unavailableOrMissing.length > 0) {
    console.log("\nUnavailable / Missing / Redacted:");
    for (const item of analysis.unavailableOrMissing) {
      console.log(`  - [${item.severity.toUpperCase()}] ${item.title}`);
    }
  }

  if (analysis.inconsistencies.length > 0) {
    console.log("\nInconsistencies & Anomalies:");
    for (const item of analysis.inconsistencies) {
      console.log(`  - [${item.severity.toUpperCase()}] ${item.title}`);
    }
  }

  console.log("\nSaved Reports:");
  console.log(`  JSON     : ${written.jsonPath}`);
  console.log(`  Markdown : ${written.mdPath}`);
}

async function main() {
  const cliOpts = parseCliArgs(process.argv.slice(2));
  if (cliOpts.help) {
    console.log(USAGE_TEXT);
    return;
  }

  if (!cliOpts.quiet) {
    console.log(ETHICAL_REMINDER);
  }

  const { report, written } = await executeScan(cliOpts);
  if (!cliOpts.quiet) {
    printConsoleSummary(report, written);
  }
}

const isDirectExecution =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  main().catch((err) => {
    console.error(`\n[ERROR] ${err.message}`);
    process.exitCode = 1;
  });
}
