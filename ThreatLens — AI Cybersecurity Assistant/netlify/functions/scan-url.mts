import type { Config, Context } from "@netlify/functions";
import { analyzeUrl } from "../../lib/engine.js";
import { getClient, readJson, requireString, saveRecord } from "../../lib/http.js";
import { checkRateLimit, errorResponse, resolveHost, validatePublicUrl } from "../../lib/security.js";

export default async (req: Request, context: Context) => {
  try {
    const body = await readJson(req);
    const raw = requireString(body.url, "URL", 4, 2048);
    const url = validatePublicUrl(raw);

    const client = getClient(req, context);
    await checkRateLimit(client);

    // DNS lookup only — ThreatLens never connects to the scanned site.
    const dns = await resolveHost(url.hostname.replace(/^\[|\]$/g, ""));
    const result = analyzeUrl(url, dns);

    const saved = await saveRecord({
      type: "url",
      target: result.url,
      category: result.category,
      severity: result.riskLevel,
      confidence: result.score,
      clientHash: client,
      payload: result,
    });
    return Response.json({ ...result, id: String(saved.id) });
  } catch (err) {
    return errorResponse(err);
  }
};

export const config: Config = { path: "/api/scan-url", method: "POST" };
