import type { Config, Context } from "@netlify/functions";
import { diagnoseWithAI } from "../../lib/ai.js";
import { buildDiagnosis, scoreDescription, type Answer } from "../../lib/engine.js";
import { getClient, readJson, requireString, saveRecord } from "../../lib/http.js";
import { checkRateLimit, errorResponse, redactSensitiveData } from "../../lib/security.js";

export default async (req: Request, context: Context) => {
  try {
    const body = await readJson(req);
    const description = requireString(body.description, "Description", 5, 3000);
    const answers: Answer[] = Array.isArray(body.answers)
      ? body.answers
          .filter((a: any) => a && typeof a.id === "string" && ["yes", "no", "unsure"].includes(a.answer))
          .slice(0, 12)
          .map((a: any) => ({ id: a.id.slice(0, 40), answer: a.answer, question: typeof a.question === "string" ? a.question.slice(0, 200) : undefined }))
      : [];

    const client = getClient(req, context);
    await checkRateLimit(client);

    const { text, redactions } = redactSensitiveData(description);
    const { scores } = scoreDescription(text, answers);
    const ai = await diagnoseWithAI(text, answers, scores);
    const result = buildDiagnosis(text, answers, ai, redactions);

    const saved = await saveRecord({
      type: "diagnosis",
      target: text,
      category: result.category,
      severity: result.severity,
      confidence: result.possibilities[0]?.confidence ?? 0,
      clientHash: client,
      payload: { ...result, description: text, answers },
    });
    return Response.json({ ...result, id: String(saved.id), redactedDescription: text });
  } catch (err) {
    return errorResponse(err);
  }
};

export const config: Config = { path: "/api/diagnose", method: "POST" };
