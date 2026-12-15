import { spawnSync } from "node:child_process";

const CORE_DNS_TYPES = ["A", "AAAA", "NS", "MX", "TXT", "CNAME"];
const DNS_TOOL_PRIORITY = ["dig", "host", "nslookup"];

/**
 * Runs a single OS binary safely with shell=false to prevent command injection.
 */
export function runSystemCommand(command, args, timeoutMs = 8000, execFn = spawnSync) {
  const startedAt = Date.now();
  const result = execFn(command, args, {
    encoding: "utf8",
    timeout: timeoutMs,
    shell: false,
    windowsHide: true,
  });
  const durationMs = Date.now() - startedAt;

  const errCode = result.error?.code || null;
  const missingTool = errCode === "ENOENT";
  const timedOut = errCode === "ETIMEDOUT" || result.signal === "SIGTERM";

  return {
    command: `${command} ${args.join(" ")}`,
    tool: command,
    args,
    exitCode: typeof result.status === "number" ? result.status : null,
    stdout: result.stdout || "",
    stderr: result.stderr || (result.error && !missingTool && !timedOut ? result.error.message : ""),
    missingTool,
    timedOut,
    errorCode: errCode,
    durationMs,
  };
}

/**
 * Checks whether a CLI utility is installed by running a lightweight probe.
 */
export function detectAvailableTools(execFn = spawnSync) {
  const probeArgs = {
    dig: ["-v"],
    host: ["-V"],
    nslookup: ["-version"],
    whois: ["--version"],
  };

  const availability = {};
  for (const [tool, args] of Object.entries(probeArgs)) {
    const res = runSystemCommand(tool, args, 2500, execFn);
    // Note: some tools (like nslookup or whois) return non-zero on --version/-version,
    // so if errorCode !== ENOENT, the binary exists on PATH.
    availability[tool] = !res.missingTool;
  }
  return availability;
}

/**
 * Builds tool-specific CLI arguments for a given DNS record type.
 */
export function buildDnsCommandArgs(tool, target, recordType) {
  switch (tool) {
    case "dig":
      // +noall +answer keeps output concise; +comments/+stats omitted for clean parsing,
      // while standard answer lines still include TTL, class, type, and value.
      return ["+noall", "+answer", "+tries=1", "+time=4", target, recordType];
    case "host":
      return ["-W", "4", "-t", recordType, target];
    case "nslookup":
      return [`-type=${recordType}`, target];
    default:
      throw new Error(`Unsupported DNS utility: ${tool}`);
  }
}

/**
 * Selects the ordered list of DNS tools to attempt based on user preference and OS availability.
 */
export function resolveDnsToolOrder(preferredTool = "auto", availability = {}) {
  if (preferredTool && preferredTool !== "auto") {
    if (!DNS_TOOL_PRIORITY.includes(preferredTool)) {
      throw new Error(`Unknown --dns-tool "${preferredTool}". Choose auto, dig, host, or nslookup.`);
    }
    const fallbacks = DNS_TOOL_PRIORITY.filter((t) => t !== preferredTool && availability[t]);
    return [preferredTool, ...fallbacks];
  }

  const available = DNS_TOOL_PRIORITY.filter((t) => availability[t]);
  // If detection saw none, still try dig/nslookup so missingTool status gets recorded cleanly.
  return available.length > 0 ? available : [...DNS_TOOL_PRIORITY];
}

/**
 * Executes live DNS queries across core record types plus _dmarc and optional www CNAME,
 * with graceful fallback if a DNS utility is missing or fails completely.
 */
export function collectLiveDns({
  domain,
  preferredTool = "auto",
  timeoutMs = 8000,
  checkWwwCname = true,
  execFn = spawnSync,
}) {
  const availability = detectAvailableTools(execFn);
  const toolOrder = resolveDnsToolOrder(preferredTool, availability);

  const queries = [
    ...CORE_DNS_TYPES.map((type) => ({ queryName: domain, recordType: type, role: "core" })),
    { queryName: `_dmarc.${domain}`, recordType: "TXT", role: "dmarc" },
  ];

  if (checkWwwCname) {
    queries.push({ queryName: `www.${domain}`, recordType: "CNAME", role: "www_cname" });
  }

  const executions = [];
  const warnings = [];
  let selectedTool = null;

  for (const query of queries) {
    let queryResult = null;

    for (let idx = 0; idx < toolOrder.length; idx += 1) {
      const tool = toolOrder[idx];
      const args = buildDnsCommandArgs(tool, query.queryName, query.recordType);
      const res = runSystemCommand(tool, args, timeoutMs, execFn);

      if (res.missingTool) {
        if (idx === 0) {
          warnings.push(`DNS tool "${tool}" is not installed on this system; trying fallback.`);
        }
        continue;
      }

      // If this tool ran (even with non-zero exit like NXDOMAIN or timeout), keep it unless
      // there is a local binary failure, so we accurately report network/DNS timeouts too.
      selectedTool = selectedTool || tool;
      queryResult = {
        ...query,
        tool,
        ...res,
      };
      break;
    }

    if (!queryResult) {
      const attempted = toolOrder.join(", ");
      warnings.push(
        `No usable DNS utility found (tried: ${attempted}) for ${query.recordType} ${query.queryName}.`
      );
      queryResult = {
        ...query,
        tool: toolOrder[0] || "none",
        command: `${toolOrder[0] || "dns"} ${query.recordType} ${query.queryName}`,
        args: [],
        exitCode: null,
        stdout: "",
        stderr: "No supported DNS utility (dig, host, nslookup) was found on PATH.",
        missingTool: true,
        timedOut: false,
        errorCode: "ENOENT",
        durationMs: 0,
      };
    }

    executions.push(queryResult);
  }

  return {
    availability,
    selectedTool,
    executions,
    warnings,
  };
}

/**
 * Executes the system `whois` utility with timeout and missing-binary handling.
 */
export function collectLiveWhois({ domain, timeoutMs = 8000, execFn = spawnSync }) {
  const res = runSystemCommand("whois", [domain], timeoutMs, execFn);
  const warnings = [];

  if (res.missingTool) {
    warnings.push(
      'System "whois" utility is not installed on PATH. WHOIS fields will be marked unavailable.'
    );
  } else if (res.timedOut) {
    warnings.push(`WHOIS lookup for "${domain}" timed out after ${timeoutMs}ms.`);
  } else if (res.exitCode !== 0 && !res.stdout.trim()) {
    warnings.push(`WHOIS lookup exited with code ${res.exitCode}: ${res.stderr.trim() || "no output"}`);
  }

  return {
    ...res,
    warnings,
  };
}
