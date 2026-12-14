import type { Config, Context } from "@netlify/functions";
import { recoveryWithAI } from "../../lib/ai.js";
import { fallbackRecoveryPlan } from "../../lib/engine.js";
import { getClient, readJson, requireString, saveRecord } from "../../lib/http.js";
import { checkRateLimit, errorResponse, redactSensitiveData } from "../../lib/security.js";

export default async (req: Request, context: Context) => {
  try {
    const body = await readJson(req);
    const incident = requireString(body.incident, "Incident", 3, 500);

    const client = getClient(req, context);
    await checkRateLimit(client);

    const { text } = redactSensitiveData(incident);
    const base = fallbackRecoveryPlan(text);
    const ai = await recoveryWithAI(text, base.incidentType);

    const plan = {
      ...base,
      incidentType: ai?.incidentType || base.incidentType,
      severity: ai?.severity || base.severity,
      steps: ai?.steps ? ai.steps.map((s, i) => ({ id: `step-${i + 1}`, ...s })) : base.steps,
      emergencyRecommendations: ai?.emergencyRecommendations?.length ? ai.emergencyRecommendations : base.emergencyRecommendations,
      engine: ai ? "AI + rules" : "Rules",
      incident: text,
    };

    const saved = await saveRecord({
      type: "recovery",
      target: text,
      category: plan.incidentType,
      severity: plan.severity,
      confidence: 0,
      clientHash: client,
      payload: plan,
    });
    return Response.json({ ...plan, id: String(saved.id) });
  } catch (err) {
    return errorResponse(err);
  }
};

export const config: Config = { path: "/api/recovery", method: "POST" };
