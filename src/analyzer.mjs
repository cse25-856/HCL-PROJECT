function makeFinding({ id, category, severity, title, details, recommendation = null }) {
  return {
    id,
    category,
    severity,
    title,
    details,
    recommendation,
  };
}

function uniqueLower(values) {
  return Array.from(new Set(values.map((v) => v.toLowerCase().replace(/\.$/, "")))).sort();
}

/**
 * Analyzes parsed DNS and WHOIS results for missing/unavailable/redacted fields
 * and cross-source inconsistencies or configuration anomalies.
 */
export function analyzeResults({
  dns,
  whois,
  options = {},
  now = new Date(),
}) {
  const lowTtlThreshold = options.lowTtlThreshold ?? 60;
  const highTtlThreshold = options.highTtlThreshold ?? 86400;

  const unavailableOrMissing = [];
  const inconsistencies = [];

  const { records, emailAuth, queryStatus } = dns;

  // 1. Check failed or timed-out DNS queries
  for (const q of queryStatus) {
    if (q.missingTool) {
      unavailableOrMissing.push(
        makeFinding({
          id: `DNS_TOOL_MISSING_${q.recordType}_${q.role}`,
          category: "tool-unavailable",
          severity: "high",
          title: `DNS utility unavailable for ${q.recordType} (${q.queryName})`,
          details: `No supported DNS lookup CLI (dig, host, nslookup) could execute this query.`,
          recommendation: "Install bind/dig or dnsutils, or verify PATH configuration.",
        })
      );
    } else if (q.timedOut) {
      unavailableOrMissing.push(
        makeFinding({
          id: `DNS_TIMEOUT_${q.recordType}_${q.role}`,
          category: "lookup-timeout",
          severity: "medium",
          title: `DNS query timed out for ${q.recordType} (${q.queryName})`,
          details: `${q.tool} timed out before receiving a DNS response.`,
          recommendation: "Verify network connectivity, DNS resolver reachability, or increase --timeout.",
        })
      );
    }
  }

  // 2. Check missing core DNS records
  if (records.A.length === 0 && records.AAAA.length === 0 && records.CNAME.length === 0) {
    unavailableOrMissing.push(
      makeFinding({
        id: "DNS_NO_ADDRESS_RECORDS",
        category: "missing-record",
        severity: "high",
        title: "No A, AAAA, or CNAME records found at domain apex",
        details: `No IPv4 (A), IPv6 (AAAA), or CNAME records were resolved for ${dns.domain}.`,
        recommendation: "Confirm whether the domain is active or if DNS queries failed/timed out.",
      })
    );
  } else if (records.A.length === 0) {
    unavailableOrMissing.push(
      makeFinding({
        id: "DNS_MISSING_A",
        category: "missing-record",
        severity: "medium",
        title: "Missing A (IPv4) record",
        details: `No IPv4 A record returned for ${dns.domain}.`,
      })
    );
  }

  if (records.AAAA.length === 0) {
    unavailableOrMissing.push(
      makeFinding({
        id: "DNS_MISSING_AAAA",
        category: "missing-record",
        severity: "info",
        title: "Missing AAAA (IPv6) record",
        details: `No IPv6 AAAA record found for ${dns.domain}. IPv6 connectivity is not advertised.`,
      })
    );
  }

  if (records.NS.length === 0) {
    unavailableOrMissing.push(
      makeFinding({
        id: "DNS_MISSING_NS",
        category: "missing-record",
        severity: "high",
        title: "Missing NS (Name Server) records",
        details: `No authoritative NS records were retrieved from DNS for ${dns.domain}.`,
      })
    );
  }

  if (records.MX.length === 0) {
    unavailableOrMissing.push(
      makeFinding({
        id: "DNS_MISSING_MX",
        category: "missing-record",
        severity: "info",
        title: "Missing MX (Mail Exchange) records",
        details: `No MX records found for ${dns.domain}; the domain may not receive email.`,
      })
    );
  }

  if (records.TXT.length === 0) {
    unavailableOrMissing.push(
      makeFinding({
        id: "DNS_MISSING_TXT",
        category: "missing-record",
        severity: "low",
        title: "No TXT records found",
        details: `No TXT records exist at ${dns.domain}.`,
      })
    );
  }

  if (emailAuth.spf.length === 0) {
    unavailableOrMissing.push(
      makeFinding({
        id: "DNS_MISSING_SPF",
        category: "missing-email-auth",
        severity: "medium",
        title: "Missing SPF (Sender Policy Framework) TXT record",
        details: `No TXT record starting with "v=spf1" was found at ${dns.domain}.`,
        recommendation: "Publish an SPF TXT record (e.g., \"v=spf1 -all\" if no mail is sent) to help prevent spoofing.",
      })
    );
  }

  if (emailAuth.dmarc.length === 0) {
    unavailableOrMissing.push(
      makeFinding({
        id: "DNS_MISSING_DMARC",
        category: "missing-email-auth",
        severity: "medium",
        title: "Missing DMARC TXT record",
        details: `No DMARC policy ("v=dmarc1") found at _dmarc.${dns.domain}.`,
        recommendation: "Publish a TXT record at _dmarc.<domain> with at least p=none/quarantine/reject reporting.",
      })
    );
  }

  if (records.CNAME.length === 0) {
    unavailableOrMissing.push(
      makeFinding({
        id: "DNS_NO_APEX_CNAME",
        category: "missing-record",
        severity: "info",
        title: "No apex CNAME record (expected per DNS standards)",
        details: `No CNAME exists at ${dns.domain}. Per RFC 1034, zone apex domains normally should not use CNAME.`,
      })
    );
  }

  // Check if TTLs were unavailable (typical when using nslookup or host without dig)
  const allDnsRecords = [
    ...records.A,
    ...records.AAAA,
    ...records.NS,
    ...records.MX,
    ...records.TXT,
    ...records.CNAME,
    ...records.DMARC,
    ...records.WWW_CNAME,
  ];
  const hasAnyRecords = allDnsRecords.length > 0;
  const recordsWithTtl = allDnsRecords.filter((r) => typeof r.ttl === "number");
  if (hasAnyRecords && recordsWithTtl.length === 0) {
    unavailableOrMissing.push(
      makeFinding({
        id: "DNS_TTL_UNAVAILABLE",
        category: "partial-metadata",
        severity: "info",
        title: "TTL values unavailable from active DNS utility",
        details:
          "The DNS tool used (e.g., nslookup or host) does not output record TTLs in standard mode; TTL anomaly checks were skipped.",
        recommendation: "Run with `dig` installed for full TTL visibility.",
      })
    );
  }

  // 3. Check WHOIS availability, missing fields, and redaction
  if (whois.missingTool) {
    unavailableOrMissing.push(
      makeFinding({
        id: "WHOIS_TOOL_MISSING",
        category: "tool-unavailable",
        severity: "medium",
        title: "WHOIS utility unavailable",
        details: 'System "whois" command was not found on PATH; registration data could not be collected.',
        recommendation: "Install a WHOIS CLI client (e.g., whois on Linux/macOS or Sysinternals Whois on Windows).",
      })
    );
  } else if (whois.timedOut) {
    unavailableOrMissing.push(
      makeFinding({
        id: "WHOIS_TIMEOUT",
        category: "lookup-timeout",
        severity: "medium",
        title: "WHOIS lookup timed out",
        details: `WHOIS query for ${dns.domain} did not complete before timeout.`,
      })
    );
  } else if (!whois.available || whois.notFound) {
    unavailableOrMissing.push(
      makeFinding({
        id: "WHOIS_UNAVAILABLE",
        category: "missing-whois",
        severity: "medium",
        title: "WHOIS record unavailable or not found",
        details: whois.notFound
          ? `WHOIS registry reported no matching entry for ${dns.domain}.`
          : `WHOIS output was empty or failed for ${dns.domain}.`,
      })
    );
  } else {
    const wf = whois.fields;
    const requiredWhoisChecks = [
      ["registrar", wf.registrar, "Registrar"],
      ["creationDate", wf.creationDate, "Creation Date"],
      ["expirationDate", wf.expirationDate, "Expiration Date"],
      ["updatedDate", wf.updatedDate, "Updated Date"],
    ];

    for (const [key, value, label] of requiredWhoisChecks) {
      if (!value) {
        unavailableOrMissing.push(
          makeFinding({
            id: `WHOIS_MISSING_${key.toUpperCase()}`,
            category: "missing-whois-field",
            severity: "low",
            title: `Missing WHOIS ${label}`,
            details: `The WHOIS response did not include a parseable ${label} field.`,
          })
        );
      }
    }

    if (wf.nameServers.length === 0) {
      unavailableOrMissing.push(
        makeFinding({
          id: "WHOIS_MISSING_NAMESERVERS",
          category: "missing-whois-field",
          severity: "medium",
          title: "Missing WHOIS Name Servers",
          details: "No Name Server lines were found in the WHOIS output.",
        })
      );
    }

    if (wf.domainStatus.length === 0) {
      unavailableOrMissing.push(
        makeFinding({
          id: "WHOIS_MISSING_STATUS",
          category: "missing-whois-field",
          severity: "low",
          title: "Missing WHOIS Domain Status",
          details: "No EPP Domain Status codes were present in WHOIS output.",
        })
      );
    }

    if (whois.privacyProtected) {
      unavailableOrMissing.push(
        makeFinding({
          id: "WHOIS_REDACTED_PRIVACY",
          category: "redacted-whois",
          severity: "info",
          title: "WHOIS registrant details redacted / privacy-protected",
          details:
            whois.redactedFields.length > 0
              ? `Redacted or privacy-masked fields: ${whois.redactedFields.join(", ")}.`
              : "WHOIS output contains privacy/GDPR redaction notices.",
        })
      );
    } else if (!wf.registrant.name && !wf.registrant.organization) {
      unavailableOrMissing.push(
        makeFinding({
          id: "WHOIS_MISSING_REGISTRANT",
          category: "missing-whois-field",
          severity: "info",
          title: "Registrant Name and Organization not published",
          details: "WHOIS output omitted registrant name and organization (common under GDPR/RDDS policies).",
        })
      );
    }
  }

  // 4. Cross-source Inconsistency & Anomaly Checks
  // 4a. NS mismatch between DNS and WHOIS
  if (records.NS.length > 0 && whois.available && !whois.notFound && whois.fields.nameServers.length > 0) {
    const dnsNs = uniqueLower(records.NS.map((r) => r.value));
    const whoisNs = uniqueLower(whois.fields.nameServers);

    const inDnsOnly = dnsNs.filter((ns) => !whoisNs.includes(ns));
    const inWhoisOnly = whoisNs.filter((ns) => !dnsNs.includes(ns));

    if (inDnsOnly.length > 0 || inWhoisOnly.length > 0) {
      const parts = [];
      if (inDnsOnly.length > 0) parts.push(`DNS only: [${inDnsOnly.join(", ")}]`);
      if (inWhoisOnly.length > 0) parts.push(`WHOIS only: [${inWhoisOnly.join(", ")}]`);

      inconsistencies.push(
        makeFinding({
          id: "NS_DNS_WHOIS_MISMATCH",
          category: "ns-mismatch",
          severity: "high",
          title: "Name Server mismatch between DNS NS records and WHOIS delegation",
          details: `Authoritative DNS NS records and registrar WHOIS Name Servers do not match (${parts.join("; ")}).`,
          recommendation:
            "Verify registrar glue/delegation settings and authoritative zone NS records to prevent lame delegations.",
        })
      );
    }
  }

  // 4b. TTL anomalies (very low, very high, or mismatched within same RRset)
  const rrBuckets = [
    ["A", records.A],
    ["AAAA", records.AAAA],
    ["NS", records.NS],
    ["MX", records.MX],
    ["TXT", records.TXT],
    ["DMARC", records.DMARC],
  ];

  for (const [typeLabel, bucket] of rrBuckets) {
    const ttls = bucket.map((r) => r.ttl).filter((t) => typeof t === "number");
    if (ttls.length === 0) continue;

    const minTtl = Math.min(...ttls);
    const maxTtl = Math.max(...ttls);

    if (minTtl < lowTtlThreshold) {
      inconsistencies.push(
        makeFinding({
          id: `TTL_TOO_LOW_${typeLabel}`,
          category: "ttl-anomaly",
          severity: "low",
          title: `Unusually low TTL on ${typeLabel} record (${minTtl}s)`,
          details: `${typeLabel} has a TTL below ${lowTtlThreshold}s, which increases resolver load and can indicate an active cutover or fast-flux setup.`,
        })
      );
    }

    if (maxTtl > highTtlThreshold) {
      inconsistencies.push(
        makeFinding({
          id: `TTL_TOO_HIGH_${typeLabel}`,
          category: "ttl-anomaly",
          severity: "info",
          title: `Very high TTL on ${typeLabel} record (${maxTtl}s)`,
          details: `${typeLabel} has a TTL above ${highTtlThreshold}s (24h), which delays emergency DNS failover propagation.`,
        })
      );
    }

    const distinctTtls = Array.from(new Set(ttls));
    if (distinctTtls.length > 1) {
      inconsistencies.push(
        makeFinding({
          id: `TTL_INCONSISTENT_${typeLabel}`,
          category: "ttl-anomaly",
          severity: "low",
          title: `Inconsistent TTL values within ${typeLabel} RRset`,
          details: `${typeLabel} records returned differing TTL values (${distinctTtls.join("s, ")}s).`,
        })
      );
    }
  }

  // 4c. Multiple SPF / DMARC records (RFC violations)
  if (emailAuth.spf.length > 1) {
    inconsistencies.push(
      makeFinding({
        id: "SPF_MULTIPLE_RECORDS",
        category: "conflicting-record",
        severity: "high",
        title: `Multiple conflicting SPF TXT records detected (${emailAuth.spf.length})`,
        details:
          "RFC 7208 permits only one v=spf1 TXT record per domain; multiple SPF records cause receivers to fail SPF with PermError.",
        recommendation: "Merge all authorized senders into a single v=spf1 TXT record.",
      })
    );
  }

  if (emailAuth.dmarc.length > 1) {
    inconsistencies.push(
      makeFinding({
        id: "DMARC_MULTIPLE_RECORDS",
        category: "conflicting-record",
        severity: "medium",
        title: `Multiple DMARC TXT records detected (${emailAuth.dmarc.length})`,
        details:
          "RFC 7489 requires at most one v=dmarc1 TXT record at _dmarc.<domain>; multiple records invalidate DMARC evaluation.",
        recommendation: "Consolidate into a single DMARC TXT record.",
      })
    );
  }

  // 4d. Apex CNAME coexistence conflict (RFC 1034)
  if (
    records.CNAME.length > 0 &&
    (records.A.length > 0 || records.NS.length > 0 || records.MX.length > 0 || records.TXT.length > 0)
  ) {
    inconsistencies.push(
      makeFinding({
        id: "APEX_CNAME_COEXISTENCE",
        category: "conflicting-record",
        severity: "high",
        title: "CNAME coexists with other DNS record types at the same owner",
        details:
          "Per RFC 1034, a CNAME record cannot share an owner name with A, NS, MX, or TXT records.",
        recommendation: "Replace apex CNAME with ALIAS/ANAME flattening or direct A/AAAA records.",
      })
    );
  }

  // 4e. WHOIS timestamp & transfer-lock anomalies
  if (whois.available && !whois.notFound) {
    const { creationDate, expirationDate, updatedDate, domainStatus } = whois.fields;
    const createdMs = creationDate ? Date.parse(creationDate) : Number.NaN;
    const expiresMs = expirationDate ? Date.parse(expirationDate) : Number.NaN;
    const updatedMs = updatedDate ? Date.parse(updatedDate) : Number.NaN;
    const nowMs = now.getTime();

    if (!Number.isNaN(expiresMs)) {
      if (expiresMs < nowMs) {
        inconsistencies.push(
          makeFinding({
            id: "WHOIS_DOMAIN_EXPIRED",
            category: "whois-anomaly",
            severity: "high",
            title: "WHOIS Expiration Date is in the past",
            details: `Domain expiration date (${expirationDate}) is earlier than current date (${now.toISOString()}).`,
            recommendation: "Confirm renewal status immediately to prevent domain suspension or hijacking.",
          })
        );
      } else if (expiresMs - nowMs <= 30 * 24 * 60 * 60 * 1000) {
        inconsistencies.push(
          makeFinding({
            id: "WHOIS_EXPIRING_SOON",
            category: "whois-anomaly",
            severity: "medium",
            title: "Domain expires within 30 days",
            details: `WHOIS Expiration Date is ${expirationDate}.`,
            recommendation: "Enable auto-renew and confirm billing with registrar.",
          })
        );
      }
    }

    if (!Number.isNaN(createdMs) && !Number.isNaN(updatedMs) && updatedMs < createdMs) {
      inconsistencies.push(
        makeFinding({
          id: "WHOIS_UPDATED_BEFORE_CREATED",
          category: "whois-anomaly",
          severity: "medium",
          title: "WHOIS Updated Date is earlier than Creation Date",
          details: `Updated Date (${updatedDate}) precedes Creation Date (${creationDate}).`,
        })
      );
    }

    if (!Number.isNaN(createdMs) && !Number.isNaN(expiresMs) && expiresMs < createdMs) {
      inconsistencies.push(
        makeFinding({
          id: "WHOIS_EXPIRES_BEFORE_CREATED",
          category: "whois-anomaly",
          severity: "medium",
          title: "WHOIS Expiration Date is earlier than Creation Date",
          details: `Expiration Date (${expirationDate}) precedes Creation Date (${creationDate}).`,
        })
      );
    }

    if (domainStatus.length > 0) {
      const hasTransferLock = domainStatus.some((s) => /transferprohibited/i.test(s));
      if (!hasTransferLock) {
        inconsistencies.push(
          makeFinding({
            id: "WHOIS_NO_TRANSFER_LOCK",
            category: "security-hygiene",
            severity: "low",
            title: "Domain transfer lock (clientTransferProhibited) not observed",
            details: `Reported statuses (${domainStatus.join(", ")}) do not include clientTransferProhibited or serverTransferProhibited.`,
            recommendation: "Enable registrar transfer lock to reduce unauthorized domain transfer risk.",
          })
        );
      }
    }
  }

  return {
    unavailableOrMissing,
    inconsistencies,
    summary: {
      unavailableOrMissingCount: unavailableOrMissing.length,
      inconsistenciesCount: inconsistencies.length,
      highSeverityCount: [...unavailableOrMissing, ...inconsistencies].filter(
        (f) => f.severity === "high"
      ).length,
    },
  };
}
