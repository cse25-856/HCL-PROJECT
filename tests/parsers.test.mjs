import test from "node:test";
import assert from "node:assert/strict";

import {
  parseDigOutput,
  parseHostOutput,
  parseNslookupOutput,
  parseAllDnsExecutions,
} from "../src/parsers/dnsParser.mjs";
import { parseWhoisOutput } from "../src/parsers/whoisParser.mjs";

test("parseDigOutput parses A, MX, and multi-segment TXT records with TTLs", () => {
  const digStdout = [
    "; <<>> DiG 9.18 <<>> +noall +answer example.com",
    "example.com.\t\t300\tIN\tA\t93.184.216.34",
    "example.com.\t\t3600\tIN\tMX\t10 mail.example.com.",
    'example.com.\t\t600\tIN\tTXT\t"v=spf1 " "-all"',
  ].join("\n");

  const aRecs = parseDigOutput(digStdout, "A");
  assert.equal(aRecs.length, 1);
  assert.deepEqual(aRecs[0], {
    name: "example.com",
    type: "A",
    ttl: 300,
    value: "93.184.216.34",
    sourceTool: "dig",
  });

  const mxRecs = parseDigOutput(digStdout, "MX");
  assert.equal(mxRecs.length, 1);
  assert.equal(mxRecs[0].priority, 10);
  assert.equal(mxRecs[0].value, "mail.example.com");

  const txtRecs = parseDigOutput(digStdout, "TXT");
  assert.equal(txtRecs.length, 1);
  assert.equal(txtRecs[0].value, "v=spf1 -all");
});

test("parseHostOutput parses A, AAAA, NS, MX, TXT, and CNAME", () => {
  const hostStdout = [
    "example.com has address 93.184.216.34",
    "example.com has IPv6 address 2606:2800:220:1:248:1893:25c8:1946",
    "example.com name server a.iana-servers.net.",
    "example.com mail is handled by 10 mail.example.com.",
    'example.com descriptive text "v=spf1 -all"',
    "www.example.com is an alias for example.com.",
    "example.com has no AAAA record",
  ].join("\n");

  assert.equal(parseHostOutput(hostStdout, "A")[0].value, "93.184.216.34");
  assert.equal(parseHostOutput(hostStdout, "AAAA").length, 1);
  assert.equal(parseHostOutput(hostStdout, "NS")[0].value, "a.iana-servers.net");
  assert.equal(parseHostOutput(hostStdout, "MX")[0].priority, 10);
  assert.equal(parseHostOutput(hostStdout, "TXT")[0].value, "v=spf1 -all");
  assert.equal(parseHostOutput(hostStdout, "CNAME")[0].value, "example.com");
});

test("parseNslookupOutput ignores resolver header IP and parses Windows/POSIX outputs", () => {
  const winA = [
    "Server:  dns.google",
    "Address:  8.8.8.8",
    "",
    "Non-authoritative answer:",
    "Name:    example.com",
    "Addresses:  2606:2800:220:1:248:1893:25c8:1946",
    "          93.184.216.34",
  ].join("\n");

  const aRecords = parseNslookupOutput(winA, "A", "example.com");
  assert.equal(aRecords.length, 1);
  assert.equal(aRecords[0].value, "93.184.216.34");

  const aaaaRecords = parseNslookupOutput(winA, "AAAA", "example.com");
  assert.equal(aaaaRecords.length, 1);
  assert.equal(aaaaRecords[0].value, "2606:2800:220:1:248:1893:25c8:1946");

  const winTxt = [
    "Server:  UnKnown",
    "Address:  192.168.1.1",
    "",
    "example.com\ttext =",
    '\t"v=spf1 -all"',
  ].join("\n");
  const txtRecords = parseNslookupOutput(winTxt, "TXT", "example.com");
  assert.equal(txtRecords.length, 1);
  assert.equal(txtRecords[0].value, "v=spf1 -all");
});

test("parseAllDnsExecutions classifies SPF and DMARC records", () => {
  const parsed = parseAllDnsExecutions(
    [
      {
        queryName: "example.com",
        recordType: "TXT",
        role: "core",
        tool: "dig",
        exitCode: 0,
        stdout: 'example.com. 300 IN TXT "v=spf1 -all"\nexample.com. 300 IN TXT "hello=world"',
      },
      {
        queryName: "_dmarc.example.com",
        recordType: "TXT",
        role: "dmarc",
        tool: "dig",
        exitCode: 0,
        stdout: '_dmarc.example.com. 300 IN TXT "v=DMARC1; p=reject"',
      },
    ],
    "example.com"
  );

  assert.equal(parsed.records.TXT.length, 2);
  assert.equal(parsed.emailAuth.spf.length, 1);
  assert.equal(parsed.emailAuth.dmarc.length, 1);
});

test("parseWhoisOutput extracts fields and detects privacy redaction", () => {
  const rawWhois = [
    "Domain Name: EXAMPLE.COM",
    "Registrar: Example Registrar Inc.",
    "Creation Date: 2020-01-01T00:00:00Z",
    "Updated Date: 2024-01-01T00:00:00Z",
    "Registry Expiry Date: 2027-01-01T00:00:00Z",
    "Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited",
    "Name Server: NS2.EXAMPLE.COM",
    "Name Server: NS1.EXAMPLE.COM",
    "Registrant Organization: REDACTED FOR PRIVACY",
    "Registrant Country: US",
  ].join("\n");

  const parsed = parseWhoisOutput(rawWhois, { exitCode: 0, missingTool: false, timedOut: false });
  assert.equal(parsed.available, true);
  assert.equal(parsed.fields.registrar, "Example Registrar Inc.");
  assert.deepEqual(parsed.fields.nameServers, ["ns1.example.com", "ns2.example.com"]);
  assert.deepEqual(parsed.fields.domainStatus, ["clientTransferProhibited"]);
  assert.equal(parsed.privacyProtected, true);
  assert.ok(parsed.redactedFields.includes("registrant.organization"));
});
