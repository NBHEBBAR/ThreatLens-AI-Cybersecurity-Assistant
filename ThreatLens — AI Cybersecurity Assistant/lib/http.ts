import type { Context } from "@netlify/functions";
import { db } from "../db/index.js";
import { scanHistory } from "../db/schema.js";
import { HttpError, clientHash } from "./security.js";

/** Anonymous per-browser id (sent by the frontend) so history stays private to each visitor. */
export function getClient(req: Request, context: Context): string {
  const id = req.headers.get("x-threatlens-client");
  return clientHash(id && /^[a-z0-9-]{8,64}$/i.test(id) ? `client:${id}` : `ip:${context.ip}`);
}

export async function readJson(req: Request): Promise<Record<string, unknown>> {
  if (req.method !== "POST") throw new HttpError(405, "Method not allowed");
  try {
    const body = await req.json();
    if (!body || typeof body !== "object") throw new Error();
    return body as Record<string, unknown>;
  } catch {
    throw new HttpError(400, "Request body must be valid JSON.");
  }
}

export function requireString(value: unknown, field: string, min: number, max: number): string {
  if (typeof value !== "string") throw new HttpError(422, `${field} is required.`);
  const v = value.trim();
  if (v.length < min) throw new HttpError(422, `${field} must be at least ${min} characters.`);
  if (v.length > max) throw new HttpError(422, `${field} must be at most ${max} characters.`);
  return v;
}

export async function saveRecord(rec: {
  type: "diagnosis" | "url" | "recovery";
  target: string;
  category: string;
  severity: string;
  confidence: number;
  clientHash: string;
  payload: unknown;
}) {
  const [row] = await db
    .insert(scanHistory)
    .values({ ...rec, target: rec.target.slice(0, 200), confidence: String(rec.confidence) })
    .returning({ id: scanHistory.id, createdAt: scanHistory.createdAt });
  return row;
}
