const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_REGEX = /^[0-9a-f:]+$/i;

function stripTrailingDot(value) {
  return typeof value === "string" ? value.trim().replace(/\.$/, "") : "";
}

function unquoteTxtSegments(rawValue) {
  const trimmed = rawValue.trim();
  const quotedParts = [];
  const quoteRegex = /"((?:\\.|[^"\\])*)"/g;
  let match;
  while ((match = quoteRegex.exec(trimmed)) !== null) {
    quotedParts.push(match[1].replace(/\\"/g, '"'));
  }
  if (quotedParts.length > 0) {
    // Per RFC 7208/DNS TXT specs, multiple character-strings in a single TXT RR concatenate directly.
    return quotedParts.join("");
  }
  return trimmed.replace(/^"|"$/g, "");
}

/**
 * Parses `dig +noall +answer` (or full dig answer section) output lines.
 */
export function parseDigOutput(stdout, expectedType) {
  const records = [];
  const lines = (stdout || "").split(/\r?\n/);

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith(";")) continue;

    const match = line.match(/^(\S+)\s+(\d+)\s+IN\s+([A-Z0-9]+)\s+(.+)$/i);
    if (!match) continue;

    const [, owner, ttlStr, rrType, rdata] = match;
    const type = rrType.toUpperCase();
    if (expectedType && type !== expectedType.toUpperCase()) continue;

    const ttl = Number.parseInt(ttlStr, 10);
    const name = stripTrailingDot(owner.toLowerCase());

    if (type === "MX") {
      const mxMatch = rdata.trim().match(/^(\d+)\s+(\S+)$/);
      if (mxMatch) {
        records.push({
          name,
          type,
          ttl,
          priority: Number.parseInt(mxMatch[1], 10),
          value: stripTrailingDot(mxMatch[2].toLowerCase()),
          sourceTool: "dig",
        });
      }
    } else if (type === "TXT") {
      records.push({
        name,
        type,
        ttl,
        value: unquoteTxtSegments(rdata),
        sourceTool: "dig",
      });
    } else if (type === "NS" || type === "CNAME") {
      records.push({
        name,
        type,
        ttl,
        value: stripTrailingDot(rdata.toLowerCase()),
        sourceTool: "dig",
      });
    } else {
      records.push({
        name,
        type,
        ttl,
        value: rdata.trim(),
        sourceTool: "dig",
      });
    }
  }

  return records;
}

/**
 * Parses `host -t <TYPE>` output lines.
 */
export function parseHostOutput(stdout, expectedType) {
  const records = [];
  const lines = (stdout || "").split(/\r?\n/);
  const targetType = expectedType.toUpperCase();

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || /has no \S+ record/i.test(line) || /not found/i.test(line)) continue;

    let match;
    if (targetType === "A" && (match = line.match(/^(\S+)\s+has address\s+(\S+)$/i))) {
      records.push({
        name: stripTrailingDot(match[1].toLowerCase()),
        type: "A",
        ttl: null,
        value: match[2],
        sourceTool: "host",
      });
    } else if (
      targetType === "AAAA" &&
      (match = line.match(/^(\S+)\s+has IPv6 address\s+(\S+)$/i))
    ) {
      records.push({
        name: stripTrailingDot(match[1].toLowerCase()),
        type: "AAAA",
        ttl: null,
        value: match[2],
        sourceTool: "host",
      });
    } else if (targetType === "NS" && (match = line.match(/^(\S+)\s+name server\s+(\S+)$/i))) {
      records.push({
        name: stripTrailingDot(match[1].toLowerCase()),
        type: "NS",
        ttl: null,
        value: stripTrailingDot(match[2].toLowerCase()),
        sourceTool: "host",
      });
    } else if (
      targetType === "MX" &&
      (match = line.match(/^(\S+)\s+mail is handled by\s+(\d+)\s+(\S+)$/i))
    ) {
      records.push({
        name: stripTrailingDot(match[1].toLowerCase()),
        type: "MX",
        ttl: null,
        priority: Number.parseInt(match[2], 10),
        value: stripTrailingDot(match[3].toLowerCase()),
        sourceTool: "host",
      });
    } else if (
      targetType === "TXT" &&
      (match = line.match(/^(\S+)\s+descriptive text\s+(.+)$/i))
    ) {
      records.push({
        name: stripTrailingDot(match[1].toLowerCase()),
        type: "TXT",
        ttl: null,
        value: unquoteTxtSegments(match[2]),
        sourceTool: "host",
      });
    } else if (
      targetType === "CNAME" &&
      (match = line.match(/^(\S+)\s+is an alias for\s+(\S+)$/i))
    ) {
      records.push({
        name: stripTrailingDot(match[1].toLowerCase()),
        type: "CNAME",
        ttl: null,
        value: stripTrailingDot(match[2].toLowerCase()),
        sourceTool: "host",
      });
    }
  }

  return records;
}

/**
 * Parses Windows and POSIX `nslookup -type=<TYPE>` outputs.
 * Skips the leading local resolver Server/Address header so resolver IPs are never confused with target A records.
 */
export function parseNslookupOutput(stdout, expectedType, queryName = "") {
  const records = [];
  const lines = (stdout || "").split(/\r?\n/);
  const targetType = expectedType.toUpperCase();
  const normalizedQuery = stripTrailingDot(queryName.toLowerCase());

  let inAnswerSection = false;
  let inAddressesList = false;
  let pendingTxtOwner = null;
  let currentName = normalizedQuery;

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const line = rawLine.trim();

    if (!line) {
      inAddressesList = false;
      continue;
    }

    // Detect transition from resolver header to actual DNS answer data.
    if (/^Non-authoritative answer:/i.test(line) || /^Authoritative answers can be found from:/i.test(line)) {
      inAnswerSection = true;
      inAddressesList = false;
      continue;
    }

    if (/^Name:\s+/i.test(line)) {
      inAnswerSection = true;
      inAddressesList = false;
      currentName = stripTrailingDot(line.replace(/^Name:\s+/i, "").toLowerCase());
      continue;
    }

    // Windows nslookup sometimes places TXT strings on indented lines right after `text =`.
    if (pendingTxtOwner) {
      if (/^"/.test(line)) {
        records.push({
          name: pendingTxtOwner,
          type: "TXT",
          ttl: null,
          value: unquoteTxtSegments(line),
          sourceTool: "nslookup",
        });
        continue;
      }
      pendingTxtOwner = null;
    }

    // NS records
    let match;
    if (targetType === "NS" && (match = line.match(/^(\S+)\s+nameserver\s*=\s*(\S+)$/i))) {
      inAnswerSection = true;
      records.push({
        name: stripTrailingDot(match[1].toLowerCase()),
        type: "NS",
        ttl: null,
        value: stripTrailingDot(match[2].toLowerCase()),
        sourceTool: "nslookup",
      });
      continue;
    }

    // MX records (Windows: "MX preference = 10, mail exchanger = mail.example.com" | POSIX: "mail exchanger = 10 mail.example.com.")
    if (targetType === "MX") {
      if ((match = line.match(/^(\S+)\s+MX preference\s*=\s*(\d+),\s*mail exchanger\s*=\s*(\S+)$/i))) {
        inAnswerSection = true;
        records.push({
          name: stripTrailingDot(match[1].toLowerCase()),
          type: "MX",
          ttl: null,
          priority: Number.parseInt(match[2], 10),
          value: stripTrailingDot(match[3].toLowerCase()),
          sourceTool: "nslookup",
        });
        continue;
      }
      if ((match = line.match(/^(\S+)\s+mail exchanger\s*=\s*(\d+)\s+(\S+)$/i))) {
        inAnswerSection = true;
        records.push({
          name: stripTrailingDot(match[1].toLowerCase()),
          type: "MX",
          ttl: null,
          priority: Number.parseInt(match[2], 10),
          value: stripTrailingDot(match[3].toLowerCase()),
          sourceTool: "nslookup",
        });
        continue;
      }
    }

    // TXT records
    if (targetType === "TXT" && (match = line.match(/^(\S+)\s+text\s*=\s*(.*)$/i))) {
      inAnswerSection = true;
      const owner = stripTrailingDot(match[1].toLowerCase());
      const rest = match[2].trim();
      if (rest) {
        records.push({
          name: owner,
          type: "TXT",
          ttl: null,
          value: unquoteTxtSegments(rest),
          sourceTool: "nslookup",
        });
      } else {
        pendingTxtOwner = owner;
      }
      continue;
    }

    // CNAME records
    if (targetType === "CNAME" && (match = line.match(/^(\S+)\s+canonical name\s*=\s*(\S+)$/i))) {
      inAnswerSection = true;
      records.push({
        name: stripTrailingDot(match[1].toLowerCase()),
        type: "CNAME",
        ttl: null,
        value: stripTrailingDot(match[2].toLowerCase()),
        sourceTool: "nslookup",
      });
      continue;
    }

    // A / AAAA records inside answer section
    if (!inAnswerSection) continue;

    if ((match = line.match(/^Addresses?:\s*(.+)$/i))) {
      inAddressesList = /^Addresses:/i.test(line);
      const addr = match[1].trim();
      if (targetType === "A" && IPV4_REGEX.test(addr)) {
        records.push({ name: currentName, type: "A", ttl: null, value: addr, sourceTool: "nslookup" });
      } else if (targetType === "AAAA" && addr.includes(":") && IPV6_REGEX.test(addr)) {
        records.push({ name: currentName, type: "AAAA", ttl: null, value: addr, sourceTool: "nslookup" });
      }
      continue;
    }

    if ((match = line.match(/^(\S+)\s+internet address\s*=\s*(\S+)$/i)) && targetType === "A") {
      records.push({
        name: stripTrailingDot(match[1].toLowerCase()),
        type: "A",
        ttl: null,
        value: match[2],
        sourceTool: "nslookup",
      });
      continue;
    }

    if ((match = line.match(/^(\S+)\s+AAAA IPv6 address\s*=\s*(\S+)$/i)) && targetType === "AAAA") {
      records.push({
        name: stripTrailingDot(match[1].toLowerCase()),
        type: "AAAA",
        ttl: null,
        value: match[2],
        sourceTool: "nslookup",
      });
      continue;
    }

    // Continuation lines under Windows "Addresses:" block
    if (inAddressesList) {
      if (targetType === "A" && IPV4_REGEX.test(line)) {
        records.push({ name: currentName, type: "A", ttl: null, value: line, sourceTool: "nslookup" });
      } else if (targetType === "AAAA" && line.includes(":") && IPV6_REGEX.test(line)) {
        records.push({ name: currentName, type: "AAAA", ttl: null, value: line, sourceTool: "nslookup" });
      }
    }
  }

  return records;
}

/**
 * Dispatches a raw command execution to the right DNS tool parser.
 */
export function parseDnsExecution(execution) {
  const { tool, stdout, recordType, queryName } = execution;
  if (!stdout || !stdout.trim()) return [];

  switch (tool) {
    case "dig":
      return parseDigOutput(stdout, recordType);
    case "host":
      return parseHostOutput(stdout, recordType);
    case "nslookup":
      return parseNslookupOutput(stdout, recordType, queryName);
    default:
      return [];
  }
}

/**
 * Parses and organizes all DNS query executions into structured record buckets,
 * including SPF and DMARC classification.
 */
export function parseAllDnsExecutions(executions, domain) {
  const records = {
    A: [],
    AAAA: [],
    NS: [],
    MX: [],
    TXT: [],
    CNAME: [],
    DMARC: [],
    WWW_CNAME: [],
  };

  const queryStatus = [];

  for (const exec of executions) {
    const parsed = parseDnsExecution(exec);
    queryStatus.push({
      queryName: exec.queryName,
      recordType: exec.recordType,
      role: exec.role,
      tool: exec.tool,
      exitCode: exec.exitCode,
      timedOut: Boolean(exec.timedOut),
      missingTool: Boolean(exec.missingTool),
      recordCount: parsed.length,
      durationMs: exec.durationMs ?? null,
    });

    if (exec.role === "dmarc") {
      records.DMARC.push(...parsed);
    } else if (exec.role === "www_cname") {
      records.WWW_CNAME.push(...parsed);
    } else if (records[exec.recordType]) {
      records[exec.recordType].push(...parsed);
    }
  }

  const spfRecords = records.TXT.filter((r) => /^v=spf1(?:\s|$)/i.test(r.value.trim()));
  const dmarcRecords = records.DMARC.filter((r) => /^v=dmarc1(?:\s|;|$)/i.test(r.value.trim()));

  return {
    domain,
    records,
    emailAuth: {
      spf: spfRecords,
      dmarc: dmarcRecords,
    },
    queryStatus,
  };
}
