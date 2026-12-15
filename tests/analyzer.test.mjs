import test from "node:test";
import assert from "node:assert/strict";

import { analyzeResults } from "../src/analyzer.mjs";

function makeBaseDns(overrides = {}) {
  return {
    domain: "example.test",
    records: {
      A: [{ name: "example.test", type: "A", ttl: 300, value: "203.0.113.10", sourceTool: "dig" }],
      AAAA: [
        {
          name: "example.test",
          type: "AAAA",
          ttl: 300,
          value: "2001:db8::1",
          sourceTool: "dig",
        },
      ],
      NS: [
        { name: "example.test", type: "NS", ttl: 3600, value: "ns1.example.test", sourceTool: "dig" },
        { name: "example.test", type: "NS", ttl: 3600, value: "ns2.example.test", sourceTool: "dig" },
      ],
      MX: [
        {
          name: "example.test",
          type: "MX",
          ttl: 3600,
          priority: 10,
          value: "mail.example.test",
          sourceTool: "dig",
        },
      ],
      TXT: [{ name: "example.test", type: "TXT", ttl: 300, value: "v=spf1 -all", sourceTool: "dig" }],
      CNAME: [],
      DMARC: [
        {
          name: "_dmarc.example.test",
          type: "TXT",
          ttl: 300,
          value: "v=DMARC1; p=reject",
          sourceTool: "dig",
        },
      ],
      WWW_CNAME: [],
      ...(overrides.records || {}),
    },
    emailAuth: {
      spf: [{ name: "example.test", type: "TXT", ttl: 300, value: "v=spf1 -all", sourceTool: "dig" }],
      dmarc: [
        {
          name: "_dmarc.example.test",
          type: "TXT",
          ttl: 300,
          value: "v=DMARC1; p=reject",
          sourceTool: "dig",
        },
      ],
      ...(overrides.emailAuth || {}),
    },
    queryStatus: overrides.queryStatus || [],
  };
}

function makeBaseWhois(overrides = {}) {
  return {
    available: true,
    notFound: false,
    missingTool: false,
    timedOut: false,
    fields: {
      registrar: "Demo Registrar",
      creationDate: "2020-01-01T00:00:00.000Z",
      updatedDate: "2025-01-01T00:00:00.000Z",
      expirationDate: "2028-01-01T00:00:00.000Z",
      nameServers: ["ns1.example.test", "ns2.example.test"],
      domainStatus: ["clientTransferProhibited"],
      registrant: {
        name: "Demo Admin",
        organization: "Demo Org",
        country: "US",
        email: null,
      },
      ...(overrides.fields || {}),
    },
    redactedFields: overrides.redactedFields || [],
    privacyProtected: overrides.privacyProtected ?? false,
  };
}

test("analyzeResults returns zero inconsistencies for a clean consistent domain", () => {
  const result = analyzeResults({
    dns: makeBaseDns(),
    whois: makeBaseWhois(),
    now: new Date("2026-06-01T00:00:00Z"),
  });

  assert.equal(result.inconsistencies.length, 0);
  // Only expected apex CNAME absence info note
  assert.equal(result.unavailableOrMissing.length, 1);
  assert.equal(result.unavailableOrMissing[0].id, "DNS_NO_APEX_CNAME");
});

test("analyzeResults detects NS mismatch, TTL anomalies, multiple SPF, and expired WHOIS", () => {
  const dns = makeBaseDns({
    records: {
      A: [{ name: "example.test", type: "A", ttl: 15, value: "203.0.113.10", sourceTool: "dig" }],
      AAAA: [],
      NS: [
        { name: "example.test", type: "NS", ttl: 300, value: "ns1.example.test", sourceTool: "dig" },
        { name: "example.test", type: "NS", ttl: 7200, value: "ns3.example.test", sourceTool: "dig" },
      ],
    },
    emailAuth: {
      spf: [
        { name: "example.test", type: "TXT", ttl: 300, value: "v=spf1 -all", sourceTool: "dig" },
        { name: "example.test", type: "TXT", ttl: 300, value: "v=spf1 ~all", sourceTool: "dig" },
      ],
      dmarc: [],
    },
  });

  const whois = makeBaseWhois({
    fields: {
      expirationDate: "2025-01-01T00:00:00.000Z",
      domainStatus: ["ok"],
    },
    privacyProtected: true,
    redactedFields: ["registrant.organization"],
  });

  const result = analyzeResults({
    dns,
    whois,
    now: new Date("2026-06-01T00:00:00Z"),
  });

  const missingIds = result.unavailableOrMissing.map((f) => f.id);
  const anomalyIds = result.inconsistencies.map((f) => f.id);

  assert.ok(missingIds.includes("DNS_MISSING_AAAA"));
  assert.ok(missingIds.includes("DNS_MISSING_DMARC"));
  assert.ok(missingIds.includes("WHOIS_REDACTED_PRIVACY"));

  assert.ok(anomalyIds.includes("NS_DNS_WHOIS_MISMATCH"));
  assert.ok(anomalyIds.includes("TTL_TOO_LOW_A"));
  assert.ok(anomalyIds.includes("TTL_INCONSISTENT_NS"));
  assert.ok(anomalyIds.includes("SPF_MULTIPLE_RECORDS"));
  assert.ok(anomalyIds.includes("WHOIS_DOMAIN_EXPIRED"));
  assert.ok(anomalyIds.includes("WHOIS_NO_TRANSFER_LOCK"));
});

test("analyzeResults flags missing WHOIS tool and unavailable TTLs when nslookup is used", () => {
  const dns = makeBaseDns({
    records: {
      A: [{ name: "example.test", type: "A", ttl: null, value: "203.0.113.10", sourceTool: "nslookup" }],
      AAAA: [],
      NS: [
        { name: "example.test", type: "NS", ttl: null, value: "ns1.example.test", sourceTool: "nslookup" },
      ],
      MX: [],
      TXT: [],
      DMARC: [],
    },
    emailAuth: { spf: [], dmarc: [] },
  });

  const whois = {
    available: false,
    notFound: false,
    missingTool: true,
    timedOut: false,
    fields: {
      registrar: null,
      creationDate: null,
      expirationDate: null,
      updatedDate: null,
      nameServers: [],
      domainStatus: [],
      registrant: { name: null, organization: null, country: null, email: null },
    },
    redactedFields: [],
    privacyProtected: false,
  };

  const result = analyzeResults({ dns, whois });
  const missingIds = result.unavailableOrMissing.map((f) => f.id);

  assert.ok(missingIds.includes("DNS_TTL_UNAVAILABLE"));
  assert.ok(missingIds.includes("WHOIS_TOOL_MISSING"));
});
