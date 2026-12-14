import type { Config, Context } from "@netlify/functions";
import { desc, eq } from "drizzle-orm";
import { db } from "../../db/index.js";
import { scanHistory } from "../../db/schema.js";
import { getClient } from "../../lib/http.js";
import { errorResponse } from "../../lib/security.js";

export default async (req: Request, context: Context) => {
  try {
    const client = getClient(req, context);
    if (req.method === "DELETE") {
      await db.delete(scanHistory).where(eq(scanHistory.clientHash, client));
      return Response.json({ status: "cleared" });
    }
    const rows = await db
      .select()
      .from(scanHistory)
      .where(eq(scanHistory.clientHash, client))
      .orderBy(desc(scanHistory.id))
      .limit(100);
    return Response.json(
      rows.map((r) => ({
        id: String(r.id),
        type: r.type,
        target: r.target,
        category: r.category,
        severity: r.severity,
        confidence: Number(r.confidence) || 0,
        timestamp: r.createdAt.toISOString(),
        payload: r.payload,
      })),
    );
  } catch (err) {
    return errorResponse(err);
  }
};

export const config: Config = { path: "/api/history", method: ["GET", "DELETE"] };
