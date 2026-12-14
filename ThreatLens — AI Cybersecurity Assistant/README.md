# ThreatLens — Cybersecurity Diagnosis & Recovery Assistant

ThreatLens helps people work out what is happening when something looks wrong online, and then fix it. You describe the problem in your own words: a suspicious SMS, a pop-up, a hacked account, money missing from your bank. ThreatLens then:

- **Ranks every possibility.** It checks the description against 16 threat types: phishing, UPI/bank fraud, account takeover, malware, ransomware, tech-support scams, SIM swap, identity/KYC fraud, sextortion, spyware, data breaches, investment/job scams, impersonation/CEO fraud, rogue Wi-Fi, browser hijack, and prize/delivery scams. Each one gets a confidence percentage and the evidence behind it.
- **Shows how accurate the result is.** An accuracy score explains how strong the evidence is. Follow-up questions (Yes / No / Not sure) re-run the analysis to sharpen it.
- **Solves the problem.** You get immediate safety actions and a step-by-step checklist that saves your progress. Every possibility also has its own fix-it steps and prevention tips.
- **Scans URLs without opening them.** It checks the link's structure (lookalike brands, punycode, raw IPs, shorteners, redirects, executable downloads, high-abuse TLDs) and its DNS record. Then it rates the likelihood of each attack type: phishing, malware, hidden redirect, brand spoofing, interception, and evasive hosting.
- **Builds recovery plans** that you can tick off as you go, plus other threats worth checking.
- **Keeps a private history** for each browser, with dashboard stats.

## How it works

The analysis has two layers:

1. **Rule engine** (`lib/threats.ts` + `lib/engine.ts`): weighted indicators for each threat type. It always runs, gives verifiable evidence, and is the fallback when AI is unavailable.
2. **AI layer** (`lib/ai.ts`): Gemini through Netlify AI Gateway. It is limited to the same threat ids and returns calibrated likelihoods and steps tailored to your situation. Final confidence is 70% AI and 30% rules.

Security from the original app is kept: PII and secret redaction before analysis and storage, SSRF-safe URL validation (no local or private hosts, DNS lookup only), a rate limit of 25 requests per minute per client, and security headers.

## Tech stack

- Static frontend: `public/` (HTML, CSS and vanilla JS, no build step)
- Netlify Functions (TypeScript): `netlify/functions/*.mts`, serving `/api/*`
- Netlify Database (Postgres) + Drizzle ORM: `db/schema.ts`, migrations in `netlify/database/migrations/`
- Netlify AI Gateway + `@google/genai` (no API key needed)

## Run locally

```bash
npm install
netlify dev
```

Then open the URL that `netlify dev` prints. You need the Netlify CLI and a linked site for the database and AI Gateway. If the AI is unavailable, ThreatLens uses the rule engine automatically.

## API

| Method | Path | Body |
| --- | --- | --- |
| GET | `/api/health` | — |
| POST | `/api/diagnose` | `{ description, answers?: [{ id, question, answer: "yes"\|"no"\|"unsure" }] }` |
| POST | `/api/scan-url` | `{ url }` |
| POST | `/api/recovery` | `{ incident }` |
| GET / DELETE | `/api/history` | — (scoped by the `X-ThreatLens-Client` header) |
