import { createHash, timingSafeEqual } from "node:crypto";

/** Request checks for the streamable-http transport: who may reach the endpoint, and from which page. */

const LOOPBACK_NAMES = new Set(["localhost", "127.0.0.1", "::1"]);

/** The host part of a Host header or bind address, lower-cased, without port or IPv6 brackets. */
export function hostName(value: string | undefined): string | undefined {
  const text = (value ?? "").trim().toLowerCase();
  if (!text || /[\s/\\@?#]/.test(text)) return undefined;
  const bracketed = /^\[([0-9a-f:.]+)\](?::\d{1,5})?$/.exec(text);
  if (bracketed) return bracketed[1];
  if (text.split(":").length > 2) return /^[0-9a-f:.]+$/.test(text) ? text : undefined;
  const plain = /^([a-z0-9._-]+)(?::\d{1,5})?$/.exec(text);
  return plain ? plain[1] : undefined;
}

export function isLoopbackName(name: string | undefined): boolean {
  return name !== undefined && (LOOPBACK_NAMES.has(name) || /^127(?:\.\d{1,3}){3}$/.test(name));
}

/**
 * A page that rebinds its own DNS name to this server still sends that name as Host. Only loopback names,
 * the configured bind address and explicitly allowed names pass.
 */
export function hostAllowed(hostHeader: string | undefined, bindHost: string, allowedHosts: ReadonlySet<string>): boolean {
  const name = hostName(hostHeader);
  if (!name) return false;
  if (isLoopbackName(name)) return true;
  const bind = hostName(bindHost);
  if (bind && bind !== "0.0.0.0" && bind !== "::" && name === bind) return true;
  return [...allowedHosts].some(entry => hostName(entry) === name);
}

function originParts(origin: string): { scheme: string; name: string; port: string } | undefined {
  try {
    const url = new URL(origin);
    if (url.origin === "null") return undefined;
    return { scheme: url.protocol, name: url.hostname.replace(/^\[|\]$/g, "").toLowerCase(), port: url.port };
  } catch {
    return undefined;
  }
}

/**
 * Requests without an Origin are not from a browser page. A present Origin must match the allowlist; an
 * allowlist entry without a port matches that origin on any port. With no allowlist only loopback pages pass.
 */
export function originAllowed(originHeader: string | undefined, allowedOrigins: ReadonlySet<string>): boolean {
  if (originHeader === undefined || originHeader === "") return true;
  const origin = originParts(originHeader);
  if (!origin) return false;
  if (allowedOrigins.size === 0) return isLoopbackName(origin.name);
  return [...allowedOrigins].some(entry => {
    const allowed = originParts(entry);
    return allowed !== undefined && allowed.scheme === origin.scheme && allowed.name === origin.name
      && (allowed.port === "" || allowed.port === origin.port);
  });
}

/** Constant-time comparison of an Authorization header against the configured bearer token. */
export function bearerAllowed(authorization: string | undefined, token: string | undefined): boolean {
  if (!token) return true;
  const match = /^Bearer[ ]+(\S+)$/i.exec((authorization ?? "").trim());
  if (!match) return false;
  const digest = (value: string) => createHash("sha256").update(value).digest();
  return timingSafeEqual(digest(match[1]), digest(token));
}

/** The request path without building a URL from the (attacker-chosen) Host header. */
export function requestPath(rawUrl: string | undefined): string | undefined {
  const value = rawUrl ?? "/";
  if (!value.startsWith("/") || value.startsWith("//")) return undefined;
  const end = value.search(/[?#]/);
  return end < 0 ? value : value.slice(0, end);
}
