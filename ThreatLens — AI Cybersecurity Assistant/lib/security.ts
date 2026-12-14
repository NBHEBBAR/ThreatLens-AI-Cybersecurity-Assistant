import { createHash } from "node:crypto";
import { lookup } from "node:dns/promises";
import net from "node:net";
import { and, eq, gte, sql } from "drizzle-orm";
import { db } from "../db/index.js";
import { scanHistory } from "../db/schema.js";

// --- 1. Automatic PII & secret redaction (runs before anything is analysed or stored) ---
const REDACTION_PATTERNS: [RegExp, string][] = [
  [/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]"],
  [/\b(?:AIza|sk-|ghp_|xox[bp]-)[A-Za-z0-9_-]{16,}\b/g, "[REDACTED_API_KEY]"],
  [/\b(?:\d[ -]?){13,16}\b/g, "[REDACTED_CARD]"],
  [/\b(otp|pin|code|cvv)\s*(?:is|:|=|-)?\s*\d{3,8}\b/gi, "$1: [REDACTED_CODE]"],
  [/\b\d{4}\s?\d{4}\s?\d{4}\b/g, "[REDACTED_ID_NUMBER]"],
  [/(?:\+\d{1,3}[-\s]?)?\b[6-9]\d{9}\b/g, "[REDACTED_PHONE]"],
  [/\b(password|passcode|pwd)\s*(?:is|:|=)\s*\S+/gi, "$1: [REDACTED_PASSWORD]"],
];

export function redactSensitiveData(text: string): { text: string; redactions: number } {
  let cleaned = text;
  let redactions = 0;
  for (const [pattern, replacement] of REDACTION_PATTERNS) {
    redactions += cleaned.match(pattern)?.length ?? 0;
    cleaned = cleaned.replace(pattern, replacement);
  }
  return { text: cleaned, redactions };
}

// --- 2. Safe URL validation (SSRF prevention) ---
export class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    );
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    return v === "::1" || v === "::" || v.startsWith("fc") || v.startsWith("fd") || v.startsWith("fe80") || v.startsWith("::ffff:127.") || v.startsWith("::ffff:10.") || v.startsWith("::ffff:192.168.");
  }
  return false;
}

export function validatePublicUrl(raw: string): URL {
  let input = raw.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(input)) input = `http://${input}`;
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new HttpError(400, "That doesn't look like a valid URL.");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new HttpError(400, "Only http:// and https:// URLs are allowed.");
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new HttpError(400, "Scanning local/internal hosts is blocked for security.");
  }
  if (net.isIP(host) && isPrivateIp(host)) {
    throw new HttpError(400, "Scanning private or reserved IP ranges is blocked.");
  }
  return url;
}

export interface DnsResult {
  resolves: boolean;
  addresses: string[];
  privateTarget: boolean;
}

/** Resolves the host (never connects to it) with a short timeout. */
export async function resolveHost(host: string): Promise<DnsResult | null> {
  if (net.isIP(host)) return { resolves: true, addresses: [host], privateTarget: isPrivateIp(host) };
  try {
    const result = await Promise.race([
      lookup(host, { all: true }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error("timeout")), 2500)),
    ]);
    const addresses = result.map((a) => a.address);
    return { resolves: addresses.length > 0, addresses, privateTarget: addresses.some(isPrivateIp) };
  } catch (err: any) {
    if (err?.code === "ENOTFOUND" || err?.code === "ENODATA") return { resolves: false, addresses: [], privateTarget: false };
    return null; // unknown (timeout / resolver error) — don't penalise
  }
}

// --- 3. Rate limiting (per client, persisted in Netlify Database) ---
const RATE_WINDOW_SECONDS = 60;
const MAX_REQUESTS_PER_WINDOW = 25;

export function clientHash(ip: string | undefined): string {
  return createHash("sha256").update(`threatlens:${ip ?? "unknown"}`).digest("hex").slice(0, 24);
}

export async function checkRateLimit(hash: string): Promise<void> {
  const since = new Date(Date.now() - RATE_WINDOW_SECONDS * 1000);
  const [row] = await db
    .select({ n: sql<number>`count(*)::int` })
    .from(scanHistory)
    .where(and(eq(scanHistory.clientHash, hash), gte(scanHistory.createdAt, since)));
  if ((row?.n ?? 0) >= MAX_REQUESTS_PER_WINDOW) {
    throw new HttpError(429, "Too many requests. Please wait a minute before scanning again.");
  }
}

export function errorResponse(err: unknown): Response {
  if (err instanceof HttpError) return Response.json({ detail: err.message }, { status: err.status });
  console.error(err);
  return Response.json({ detail: "Something went wrong while analysing. Please try again." }, { status: 500 });
}
