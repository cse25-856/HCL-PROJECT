const REDACTION_PATTERNS = [
  /redacted\s+for\s+privacy/i,
  /data\s+redacted/i,
  /statutory\s+masking/i,
  /not\s+disclosed/i,
  /gdpr\s+masked/i,
  /whois\s*guard/i,
  /privacy\s*protect/i,
  /domains\s+by\s+proxy/i,
  /contact\s+privacy/i,
  /withheld\s+for\s+privacy/i,
  /please\s+query\s+the\s+rdds\s+service/i,
];

const WHOIS_NOT_FOUND_PATTERNS = [
  /no\s+match\s+for/i,
  /not\s+found/i,
  /no\s+entries\s+found/i,
  /domain\s+not\s+found/i,
  /no\s+data\s+found/i,
];

function isRedactedValue(value) {
  if (!value) return false;
  return REDACTION_PATTERNS.some((pattern) => pattern.test(value));
}

function normalizeDateString(rawDate) {
  if (!rawDate) return null;
  const trimmed = rawDate.trim();
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) {
    return trimmed;
  }
  return new Date(parsed).toISOString();
}

function normalizeStatusToken(rawStatus) {
  // Strip trailing ICANN EPP explanation links like "clientTransferProhibited https://icann.org/epp#..."
  const token = rawStatus.trim().split(/\s+/)[0];
  return token || rawStatus.trim();
}

/**
 * Parses raw WHOIS text into normalized fields, tracking redacted/privacy-masked values.
 */
export function parseWhoisOutput(stdout, executionMeta = {}) {
  const rawText = stdout || "";
  const available = Boolean(rawText.trim()) && !executionMeta.missingTool && !executionMeta.timedOut;
  const notFound = WHOIS_NOT_FOUND_PATTERNS.some((p) => p.test(rawText));

  const fields = {
    registrar: null,
    creationDate: null,
    expirationDate: null,
    updatedDate: null,
    nameServers: [],
    domainStatus: [],
    registrant: {
      name: null,
      organization: null,
      country: null,
      email: null,
    },
  };

  const redactedFields = new Set();
  const nameServerSet = new Set();
  const statusSet = new Set();

  if (available && !notFound) {
    const lines = rawText.split(/\r?\n/);

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith("%") || line.startsWith("#") || line.startsWith(">>>")) {
        continue;
      }

      const colonIdx = line.indexOf(":");
      if (colonIdx <= 0) continue;

      const key = line.slice(0, colonIdx).trim().toLowerCase();
      const val = line.slice(colonIdx + 1).trim();
      if (!val) continue;

      if (
        (key === "registrar" || key === "sponsoring registrar") &&
        !fields.registrar
      ) {
        fields.registrar = val;
        if (isRedactedValue(val)) redactedFields.add("registrar");
      } else if (
        (key === "creation date" ||
          key === "created on" ||
          key === "registered on" ||
          key === "registration time") &&
        !fields.creationDate
      ) {
        fields.creationDate = normalizeDateString(val);
      } else if (
        (key === "registry expiry date" ||
          key === "registrar registration expiration date" ||
          key === "expiration date" ||
          key === "expiry date" ||
          key === "expires on") &&
        !fields.expirationDate
      ) {
        fields.expirationDate = normalizeDateString(val);
      } else if (
        (key === "updated date" || key === "last updated on" || key === "last modified") &&
        !fields.updatedDate
      ) {
        fields.updatedDate = normalizeDateString(val);
      } else if (key === "name server" || key === "nserver") {
        // Some registries append IP glue after whitespace: "ns1.example.com 192.0.2.1"
        const nsHost = val.split(/\s+/)[0].toLowerCase().replace(/\.$/, "");
        if (nsHost) nameServerSet.add(nsHost);
      } else if (key === "domain status" || key === "status") {
        const status = normalizeStatusToken(val);
        if (status) statusSet.add(status);
      } else if (key === "registrant name" || key === "registrant") {
        if (!fields.registrant.name) fields.registrant.name = val;
        if (isRedactedValue(val)) redactedFields.add("registrant.name");
      } else if (
        key === "registrant organization" ||
        key === "registrant org" ||
        key === "organization"
      ) {
        if (!fields.registrant.organization) fields.registrant.organization = val;
        if (isRedactedValue(val)) redactedFields.add("registrant.organization");
      } else if (key === "registrant country") {
        if (!fields.registrant.country) fields.registrant.country = val;
        if (isRedactedValue(val)) redactedFields.add("registrant.country");
      } else if (key === "registrant email") {
        if (!fields.registrant.email) fields.registrant.email = val;
        if (isRedactedValue(val)) redactedFields.add("registrant.email");
      }
    }
  }

  fields.nameServers = Array.from(nameServerSet).sort();
  fields.domainStatus = Array.from(statusSet);

  // Also check if overall WHOIS text explicitly states GDPR/privacy masking even when fields are omitted.
  const textMentionsRedaction = REDACTION_PATTERNS.some((p) => p.test(rawText));

  return {
    available,
    notFound,
    missingTool: Boolean(executionMeta.missingTool),
    timedOut: Boolean(executionMeta.timedOut),
    exitCode: executionMeta.exitCode ?? null,
    durationMs: executionMeta.durationMs ?? null,
    fields,
    redactedFields: Array.from(redactedFields),
    privacyProtected: redactedFields.size > 0 || textMentionsRedaction,
  };
}
