import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { normalizeAndValidateDomain } from "../src/authorization.mjs";
import { parseCliArgs, executeScan } from "../src/cli.mjs";
import { resolveDnsToolOrder } from "../src/runner.mjs";

test("normalizeAndValidateDomain validates domains and blocks unsafe inputs", () => {
  assert.equal(normalizeAndValidateDomain("Example.COM."), "example.com");
  assert.throws(() => normalizeAndValidateDomain("https://example.com"), /bare domain/i);
  assert.throws(() => normalizeAndValidateDomain("example.com; whoami"), /invalid characters/i);
  assert.throws(() => normalizeAndValidateDomain("not_a_domain"), /invalid domain/i);
});

test("resolveDnsToolOrder selects available tool and preserves fallbacks", () => {
  assert.deepEqual(resolveDnsToolOrder("auto", { dig: false, host: true, nslookup: true }), [
    "host",
    "nslookup",
  ]);
  assert.deepEqual(resolveDnsToolOrder("nslookup", { dig: true, host: false, nslookup: true }), [
    "nslookup",
    "dig",
  ]);
});

test("executeScan blocks live scan without explicit authorization", async () => {
  const tempOut = fs.mkdtempSync(path.join(os.tmpdir(), "dns-whois-auth-"));
  try {
    await assert.rejects(
      () =>
        executeScan(
          parseCliArgs(["--domain", "unauthorized-demo.test", "--out-dir", tempOut]),
          { isTty: false }
        ),
      (err) => err.code === "AUTHORIZATION_REQUIRED"
    );
  } finally {
    fs.rmSync(tempOut, { recursive: true, force: true });
  }
});

test("executeScan runs discrepancy-acme fixture end-to-end and writes JSON + Markdown", async () => {
  const tempOut = fs.mkdtempSync(path.join(os.tmpdir(), "dns-whois-fixture-"));
  try {
    const { report, written } = await executeScan(
      parseCliArgs(["--fixture", "discrepancy-acme", "--out-dir", tempOut]),
      { now: new Date("2026-12-15T12:00:00Z") }
    );

    assert.equal(report.meta.domain, "acme-demo.test");
    assert.equal(report.meta.mode, "fixture");
    assert.ok(report.analysis.inconsistencies.some((f) => f.id === "NS_DNS_WHOIS_MISMATCH"));
    assert.ok(report.analysis.inconsistencies.some((f) => f.id === "SPF_MULTIPLE_RECORDS"));
    assert.ok(report.analysis.unavailableOrMissing.some((f) => f.id === "DNS_MISSING_DMARC"));

    assert.ok(fs.existsSync(written.jsonPath));
    assert.ok(fs.existsSync(written.mdPath));

    const md = fs.readFileSync(written.mdPath, "utf8");
    assert.match(md, /Name Server mismatch between DNS NS records and WHOIS delegation/);
    assert.match(md, /WHOIS registrant details redacted/);
  } finally {
    fs.rmSync(tempOut, { recursive: true, force: true });
  }
});
