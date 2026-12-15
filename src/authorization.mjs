import fs from "node:fs";
import path from "node:path";

// Strict RFC-style hostname validation to prevent invalid targets and injection attempts.
const DOMAIN_REGEX = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export const ETHICAL_REMINDER = [
  "======================================================================",
  " AUTHORIZATION & ETHICAL USE GUARDRAIL",
  " Only inspect domains you own or have explicit written permission to",
  " test. Unauthorized scanning or reconnaissance may violate law/policy.",
  "======================================================================",
].join("\n");

/**
 * Validates and normalizes a domain name.
 * Rejects URLs, paths, ports, IP addresses, and shell metacharacters.
 */
export function normalizeAndValidateDomain(rawInput) {
  if (typeof rawInput !== "string" || !rawInput.trim()) {
    throw new Error("Target domain is required and cannot be empty.");
  }

  let candidate = rawInput.trim().toLowerCase();

  // Strip a trailing DNS root dot if supplied (e.g. "example.com." -> "example.com").
  if (candidate.endsWith(".")) {
    candidate = candidate.slice(0, -1);
  }

  if (candidate.includes("://") || candidate.includes("/") || candidate.includes(":")) {
    throw new Error(
      `Invalid domain "${rawInput}". Pass a bare domain name (e.g., example.com), not a URL or host:port.`
    );
  }

  if (/[\s;|&$`<>\\'"!(){}[\]]/.test(candidate)) {
    throw new Error(
      `Invalid characters in domain "${rawInput}". Only valid hostname characters (a-z, 0-9, hyphens, dots) are allowed.`
    );
  }

  if (!DOMAIN_REGEX.test(candidate)) {
    throw new Error(
      `Invalid domain format "${rawInput}". Expected a fully qualified domain name such as example.com.`
    );
  }

  return candidate;
}

/**
 * Loads configuration from an explicit path or default config/authorized-targets.json if present.
 */
export function loadConfig(configPath, cwd = process.cwd()) {
  const defaultUserConfig = path.resolve(cwd, "config", "authorized-targets.json");
  const resolvedPath = configPath ? path.resolve(cwd, configPath) : defaultUserConfig;

  if (!fs.existsSync(resolvedPath)) {
    if (configPath) {
      throw new Error(`Configuration file not found: ${resolvedPath}`);
    }
    return {
      path: null,
      authorized_domains: [],
      defaults: {},
    };
  }

  const raw = fs.readFileSync(resolvedPath, "utf8");
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in config file (${resolvedPath}): ${err.message}`);
  }

  const authorizedDomains = Array.isArray(parsed.authorized_domains)
    ? parsed.authorized_domains
        .filter((d) => typeof d === "string" && d.trim().length > 0)
        .map((d) => d.trim().toLowerCase().replace(/\.$/, ""))
    : [];

  return {
    path: resolvedPath,
    authorized_domains: authorizedDomains,
    defaults: parsed.defaults && typeof parsed.defaults === "object" ? parsed.defaults : {},
  };
}

/**
 * Checks whether a domain matches an entry in the authorized allowlist (supports exact or *.domain).
 */
export function isDomainInAllowlist(domain, allowlist = []) {
  const target = domain.toLowerCase();
  return allowlist.some((entry) => {
    const normalized = entry.toLowerCase();
    if (normalized === target) return true;
    if (normalized.startsWith("*.")) {
      const base = normalized.slice(2);
      return target === base || target.endsWith(`.${base}`);
    }
    return false;
  });
}

/**
 * Enforces authorization before performing any live DNS/WHOIS lookup.
 */
export async function verifyAuthorization({
  domain,
  mode,
  authorizedFlag = false,
  allowlist = [],
  confirmCallback = null,
}) {
  if (mode === "fixture") {
    return {
      authorized: true,
      method: "fixture-safe-mode",
      message: "Running in offline fixture/demo mode; no live network queries will be sent.",
    };
  }

  if (isDomainInAllowlist(domain, allowlist)) {
    return {
      authorized: true,
      method: "config-allowlist",
      message: `Domain "${domain}" is listed in the authorized_domains config allowlist.`,
    };
  }

  if (authorizedFlag) {
    return {
      authorized: true,
      method: "cli-flag",
      message: `User confirmed explicit authorization for "${domain}" via --authorized.`,
    };
  }

  if (typeof confirmCallback === "function") {
    const confirmed = await confirmCallback(domain);
    if (confirmed) {
      return {
        authorized: true,
        method: "interactive-prompt",
        message: `User interactively confirmed authorization to scan "${domain}".`,
      };
    }
  }

  return {
    authorized: false,
    method: "denied",
    message:
      `Authorization check failed for "${domain}". Add it to config/authorized-targets.json, ` +
      `pass --authorized, confirm interactively, or use --fixture for safe offline testing.`,
  };
}
