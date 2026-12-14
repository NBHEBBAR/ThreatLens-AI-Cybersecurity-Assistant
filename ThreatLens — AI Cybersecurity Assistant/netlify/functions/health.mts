import type { Config } from "@netlify/functions";

export default async () =>
  Response.json({ status: "ok", service: "ThreatLens", timestamp: new Date().toISOString() });

export const config: Config = { path: "/api/health", method: "GET" };
