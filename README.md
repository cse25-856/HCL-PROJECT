# DNS and WHOIS Information Gathering

A beginner-friendly, modular cybersecurity reconnaissance tool that collects DNS and WHOIS records using existing OS utilities, organizes them into clean JSON and Markdown reports, and flags unavailable, redacted, or inconsistent findings.

---

## Why Zero-Dependency Node.js (ES Modules)?

- **Cross-platform & verified on this host:** Runs identically on Windows, macOS, and Linux using standard Node.js (`>= 18`), with zero `npm install` dependencies. (On systems where Python is not installed—such as this Windows workspace—Node.js provides a clean, portable runtime and includes a built-in test runner via `node --test`.)
- **Safe OS utility orchestration:** Executes `dig`, `host`, `nslookup`, and `whois` directly via `child_process.spawnSync` with `shell: false` and strict domain validation, preventing command injection while handling missing binaries and timeouts gracefully.
- **Structured output:** Produces both machine-readable JSON and human-readable Markdown reports out of the box.

---

## Project Structure

```text
├── config/
│   └── authorized-targets.example.json  # Template allowlist and scan defaults
├── fixtures/
│   ├── healthy-example.json             # Safe offline demo: clean baseline domain
│   ├── discrepancy-acme.json            # Safe offline demo: NS mismatch, missing DMARC, duplicate SPF, TTL & redaction
│   └── raw-samples/                     # Raw sample outputs from dig, host, nslookup, and whois
├── outputs/                             # Generated JSON and Markdown reports
├── src/
│   ├── cli.mjs                          # CLI parser, interactive prompts, scan orchestration
│   ├── authorization.mjs                # Domain sanitization, allowlist & consent checks
│   ├── runner.mjs                       # Safe execution of dig, host, nslookup, and whois with fallbacks
│   ├── parsers/
│   │   ├── dnsParser.mjs                # Normalizes dig, host, and nslookup outputs + SPF/DMARC tagging
│   │   └── whoisParser.mjs              # Parses WHOIS fields and detects privacy/GDPR redaction
│   ├── analyzer.mjs                     # Missing-data, redaction, NS mismatch, TTL & SPF/DMARC checks
│   └── reporter.mjs                     # Writes structured JSON and Markdown reports to outputs/
└── tests/
    ├── parsers.test.mjs                 # Unit tests for dig, host, nslookup, and whois parsers
    ├── analyzer.test.mjs                # Unit tests for discrepancy and missing-data detection
    └── cli.test.mjs                     # End-to-end tests for authorization guardrails and fixture mode
```

---

## Setup Instructions

1. **Prerequisite:** Node.js `>= 18.0.0` (`node --version`).
2. **Optional OS Utilities (for live scans):**
   - **Linux / macOS:** Usually preinstalled or available via package manager (`dnsutils`/`bind-tools` for `dig`/`host`/`nslookup`, and `whois`).
   - **Windows:** `nslookup` is built into Windows; `dig` (BIND tools) and `whois` (Sysinternals `whois.exe`) can be added to `PATH` if desired. If `dig` or `whois` is missing, the tool falls back gracefully and documents the unavailable utility in the report.
3. **Optional Authorized Domains Config:**
   Copy `config/authorized-targets.example.json` to `config/authorized-targets.json` and list only domains you own or are authorized to inspect.

---

## Example Commands

### 1. Safe Offline Fixture / Demo Mode (No Network Required)

Run the discrepancy demo (`acme-demo.test`) to see missing records, redacted WHOIS, duplicate SPF, TTL anomalies, and NS mismatches flagged:

```bash
npm run demo
# or directly:
node src/cli.mjs --fixture discrepancy-acme
```

Run the healthy baseline fixture (`example.com`):

```bash
npm run demo:healthy
# or directly:
node src/cli.mjs --fixture healthy-example
```

### 2. Live Lookup Against an Authorized Domain

Using the `--authorized` flag:

```bash
node src/cli.mjs --domain example.com --authorized
```

Using an allowlist config file:

```bash
node src/cli.mjs --domain example.com --config config/authorized-targets.example.json
```

Preferring a specific DNS utility and custom timeout:

```bash
node src/cli.mjs --domain example.com --authorized --dns-tool nslookup --timeout 5000
```

Interactive mode (prompts for target domain and authorization confirmation):

```bash
node src/cli.mjs
```

### 3. Run Automated Tests

```bash
npm test
# or directly:
node --test tests/*.test.mjs
```

---

## How Unavailable, Redacted & Inconsistent Findings Are Detected

### Unavailable, Missing, or Redacted Data
- **Tool / Network Failures:** Detects `ENOENT` (missing `dig`/`host`/`nslookup`/`whois` binary) and `ETIMEDOUT` timeouts, falling back across `dig -> host -> nslookup` for DNS when possible.
- **Missing DNS Records:** Flags missing `A`, `AAAA`, `NS`, `MX`, `TXT`, `SPF` (`v=spf1`), and `DMARC` (`_dmarc.<domain>`) records. Distinguishes expected conditions (e.g., no apex `CNAME` per RFC 1034) from security gaps (e.g., missing SPF/DMARC).
- **Missing Metadata:** Flags when TTL values are unavailable (for example, when using standard `nslookup` output instead of `dig`).
- **WHOIS Redaction & Missing Fields:** Recognizes privacy/GDPR markers (`REDACTED FOR PRIVACY`, `DATA REDACTED`, `Privacy Protect`, `WhoisGuard`, `Domains By Proxy`, `Please query the RDDS service`) as well as missing registrar, dates, status, or name server fields.

### Inconsistencies & Anomalies
- **DNS vs. WHOIS Name Server Mismatch:** Normalizes case and trailing dots, then compares authoritative DNS `NS` records against registrar WHOIS `Name Server` entries (`inDnsOnly` vs. `inWhoisOnly`).
- **TTL Anomalies:** Flags very low TTLs (`< 60s`, potential fast-flux or active migration), very high TTLs (`> 86400s`, slow failover), and differing TTLs within the same RRset.
- **Conflicting Email Auth / DNS Rules:** Flags multiple `v=spf1` records (RFC 7208 PermError), multiple `v=dmarc1` records (RFC 7489 invalidation), and apex `CNAME` coexistence with `A`/`NS`/`MX`/`TXT` (RFC 1034 violation).
- **WHOIS Date & Lock Hygiene:** Flags expired domains, domains expiring within 30 days, `Updated Date` earlier than `Creation Date`, and missing `clientTransferProhibited` / `serverTransferProhibited` status.

---

## Sample Output (Excerpt from `discrepancy-acme` Fixture)

```text
Target Domain : acme-demo.test
Mode          : fixture
Authorization : fixture-safe-mode (Running in offline fixture/demo mode; no live network queries will be sent.)
DNS Tool Used : dig
DNS Records   : A=2, AAAA=0, NS=2, MX=2, TXT=3, CNAME=0, SPF=2, DMARC=0
WHOIS Status  : Registrar="Example Registrar LLC", NS=2, Redacted=true
Findings      : 4 unavailable/missing/redacted, 5 inconsistencies (2 high)

Unavailable / Missing / Redacted:
  - [INFO] Missing AAAA (IPv6) record
  - [MEDIUM] Missing DMARC TXT record
  - [INFO] No apex CNAME record (expected per DNS standards)
  - [INFO] WHOIS registrant details redacted / privacy-protected

Inconsistencies & Anomalies:
  - [HIGH] Name Server mismatch between DNS NS records and WHOIS delegation
  - [LOW] Unusually low TTL on A record (30s)
  - [LOW] Inconsistent TTL values within NS RRset
  - [HIGH] Multiple conflicting SPF TXT records detected (2)
  - [LOW] Domain transfer lock (clientTransferProhibited) not observed
```

Both a `.json` file and a `.md` report are written to `outputs/` on every run.

---

## Security & Ethical Usage Notes

- **Authorization Required:** Live reconnaissance must only be executed against domains you own or have explicit written authorization to test.
- **Passive Scope:** This tool performs standard passive DNS and WHOIS queries only; it does not perform port scanning, brute-forcing, or active exploitation.
- **Command Injection Protection:** All domain inputs undergo strict hostname validation before execution, and external utilities are invoked without a shell (`shell: false`).
#   H C L - P R O J E C T  
 