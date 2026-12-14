import { GoogleGenAI } from "@google/genai";
import { THREATS, type Severity, type SolveStep } from "./threats.js";
import type { AiDiagnosis, Answer, RuleScore } from "./engine.js";

const MODEL = "gemini-3.8-flash";
const TIMEOUT_MS = 22_000;

const SEVERITIES: Severity[] = ["Low", "Medium", "High", "Critical"];
const CATALOG = THREATS.map((t) => `- ${t.id}: ${t.name} — ${t.summary}`).join("\n");

async function callJson<T>(prompt: string): Promise<T | null> {
  try {
    const ai = new GoogleGenAI({});
    const response = await Promise.race([
      ai.models.generateContent({
        model: MODEL,
        contents: prompt,
        config: { responseMimeType: "application/json", temperature: 0.2 },
      }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error("AI timeout")), TIMEOUT_MS)),
    ]);
    const text = response.text ?? "";
    return JSON.parse(text.replace(/^```(json)?|```$/g, "").trim()) as T;
  } catch (err) {
    console.warn("AI analysis unavailable, using rule engine:", (err as Error).message);
    return null;
  }
}

const cleanSteps = (steps: unknown): SolveStep[] | undefined =>
  Array.isArray(steps)
    ? steps
        .filter((s): s is SolveStep => !!s && typeof s.title === "string" && typeof s.detail === "string")
        .map((s) => ({ title: s.title.slice(0, 120), detail: s.detail.slice(0, 600) }))
    : undefined;

const cleanStrings = (list: unknown, max = 6): string[] | undefined =>
  Array.isArray(list) ? list.filter((x): x is string => typeof x === "string").slice(0, max).map((x) => x.slice(0, 300)) : undefined;

export async function diagnoseWithAI(description: string, answers: Answer[], rules: RuleScore[]): Promise<AiDiagnosis | null> {
  const ruleHints = rules
    .filter((r) => r.raw > 0)
    .slice(0, 6)
    .map((r) => `${r.threat.id} (${r.confidence}%: ${r.evidence.join("; ")})`)
    .join("\n") || "none matched";

  const prompt = `You are ThreatLens, a careful cybersecurity incident triage analyst.
A user described a security problem. Estimate how likely EACH threat type below explains it.

Threat catalog (use these ids only):
${CATALOG}

Rule-engine keyword hits (may be incomplete or wrong):
${ruleHints}

User's description (PII already redacted):
"""${description}"""

Follow-up answers: ${answers.length ? answers.map((a) => `${a.question ?? a.id} -> ${a.answer}`).join("; ") : "none"}

Return ONLY JSON:
{
  "possibilities": [ { "id": "<catalog id>", "confidence": <0-99 integer, independent likelihood this threat applies>, "reasoning": "<one sentence citing the user's words>" } ],
  "severity": "Low" | "Medium" | "High" | "Critical",
  "explanation": "<2-3 sentences: what is most likely happening and why>",
  "safetyMeasures": ["<3-4 immediate actions specific to this situation>"],
  "tailoredSteps": [ { "title": "<short step title>", "detail": "<concrete instruction tailored to the user's situation, naming the relevant platform/bank/app if mentioned>" } ]
}
Rules: include every catalog id that has confidence >= 5, ordered by confidence. Multiple threats can apply at once (confidences need not sum to 100).
Be calibrated: only use >85 when the description clearly states it. tailoredSteps must have 4-6 steps that fully resolve the most likely threat, ordered by urgency.`;

  const raw = await callJson<any>(prompt);
  if (!raw || !Array.isArray(raw.possibilities)) return null;
  return {
    possibilities: raw.possibilities
      .filter((p: any) => p && typeof p.id === "string")
      .map((p: any) => ({ id: p.id, confidence: Number(p.confidence) || 0, reasoning: typeof p.reasoning === "string" ? p.reasoning.slice(0, 300) : undefined })),
    explanation: typeof raw.explanation === "string" ? raw.explanation.slice(0, 900) : undefined,
    safetyMeasures: cleanStrings(raw.safetyMeasures, 5),
    tailoredSteps: cleanSteps(raw.tailoredSteps),
    severity: SEVERITIES.includes(raw.severity) ? raw.severity : undefined,
  };
}

export interface AiRecovery {
  incidentType?: string;
  severity?: Severity;
  steps?: SolveStep[];
  emergencyRecommendations?: string[];
}

export async function recoveryWithAI(incident: string, likelyThreat: string): Promise<AiRecovery | null> {
  const prompt = `You are ThreatLens Recovery Assistant. Create a personalised, practical recovery plan.
Incident (PII redacted): """${incident}"""
Most likely threat type per rule engine: ${likelyThreat}

Return ONLY JSON:
{
  "incidentType": "<short name of the incident>",
  "severity": "Low" | "Medium" | "High" | "Critical",
  "steps": [ { "title": "<short title>", "detail": "<specific, actionable instruction; name official recovery pages/helplines where relevant>" } ],
  "emergencyRecommendations": ["<3 urgent tips>"]
}
Give 5-6 steps ordered by urgency that fully solve the problem: contain, secure accounts, recover money/data, report, and prevent recurrence.`;
  const raw = await callJson<any>(prompt);
  if (!raw) return null;
  const steps = cleanSteps(raw.steps);
  if (!steps || steps.length < 3) return null;
  return {
    incidentType: typeof raw.incidentType === "string" ? raw.incidentType.slice(0, 120) : undefined,
    severity: SEVERITIES.includes(raw.severity) ? raw.severity : undefined,
    steps: steps.slice(0, 7),
    emergencyRecommendations: cleanStrings(raw.emergencyRecommendations, 4),
  };
}
