# AGENTS.md — ThreatLens

This is a TypeScript port of the original Python/FastAPI "ThreatLens" app, running on Netlify.

## Architecture
- `public/`: static frontend (`index.html`, `styles.css`, `app.js`). Vanilla ES modules, no framework and no build step. The tabs are Dashboard, Threat Diagnosis, URL Scanner, Recovery Assistant and Scan History.
- `netlify/functions/`: one Netlify Function per endpoint (`health`, `diagnose`, `scan-url`, `recovery`, `history`). Routes are set with `config.path`.
- `lib/threats.ts`: **the knowledge base**. Each threat type has weighted regex signals, immediate actions, solve steps, prevention tips and follow-up questions, and each follow-up answer adjusts the weights. To add a threat type, add an entry here. The AI prompt and the UI pick it up automatically (also update the `THREAT_TYPES` chip list in `public/app.js`).
- `lib/engine.ts`: rule scoring (`scoreDescription`), merging AI and rule results into the final diagnosis (`buildDiagnosis`), URL heuristics (`analyzeUrl`), and the fallback recovery plan.
- `lib/ai.ts`: Gemini (`gemini-3.8-flash`) through Netlify AI Gateway with a zero-config `new GoogleGenAI({})`. It has a 22 s timeout and returns `null` on any failure so the rule engine takes over.
- `lib/security.ts`: PII redaction, SSRF-safe URL validation, DNS-only resolution, and a DB-backed rate limit.
- `db/schema.ts`: a single `scan_history` table. Migrations are in `netlify/database/migrations/` and are generated with `npx drizzle-kit generate --name <name>`. Never edit applied migrations.

## Conventions and non-obvious decisions
- Confidence values are **independent likelihoods**, so they don't add up to 100%, because several threats can apply at once. `toLikelihood()` is a saturating curve and never reaches 100%.
- Final confidence = `0.7 * AI + 0.3 * rules` when the AI scored a threat. If the AI ran but left a threat out, it gets `0.6 * rules`.
- "Accuracy" (`certainty`) measures how strong the evidence is (indicator count, lead over the runner-up, description detail, AI/rule agreement, answered follow-ups). It is not ground truth.
- History is private to each browser. The frontend sends a random `X-ThreatLens-Client` id from localStorage, which is SHA-256 hashed into `client_hash`. If the id is missing, the client IP is used instead. The rate limit counts rows per hash in the last 60 s.
- Text is redacted **before** it reaches the AI or the database.
- The URL scanner never fetches the target. It only does a DNS lookup with a timeout.
- Use `.js` extensions in TS imports (ESM).
