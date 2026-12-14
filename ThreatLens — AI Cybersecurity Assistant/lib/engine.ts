import { COMPROMISE_SIGNALS, THREATS, THREAT_BY_ID, type Severity, type SolveStep, type ThreatType } from "./threats.js";
import net from "node:net";
import type { DnsResult } from "./security.js";

const SEVERITY_ORDER: Severity[] = ["Low", "Medium", "High", "Critical"];
const shift = (s: Severity, by: number): Severity =>
  SEVERITY_ORDER[Math.max(0, Math.min(3, SEVERITY_ORDER.indexOf(s) + by))];

/** Converts accumulated evidence weight into a 0–97% likelihood (saturating, never 100%). */
export const toLikelihood = (raw: number, k = 7) => (raw <= 0 ? 0 : Math.min(97, Math.round(100 * (1 - Math.exp(-raw / k)))));

export type Answer = { id: string; question?: string; answer: "yes" | "no" | "unsure" };

export interface Possibility {
  id: string;
  name: string;
  family: string;
  severity: Severity;
  confidence: number; // final blended likelihood 0-97
  ruleConfidence: number;
  aiConfidence: number | null;
  evidence: string[];
  reasoning: string;
  summary: string;
  immediate: string[];
  solve: SolveStep[];
  prevention: string[];
}

export interface Exposure {
  stage: "Attempt only" | "Possible compromise" | "Compromised";
  evidence: string[];
}

export interface DiagnosisResult {
  category: string;
  severity: Severity;
  certainty: number;
  certaintyFactors: string[];
  exposure: Exposure;
  explanation: string;
  possibilities: Possibility[];
  safetyMeasures: string[];
  recoveryChecklist: SolveStep[];
  followUpQuestions: { id: string; question: string }[];
  engine: "AI + rules" | "Rules";
  redactions: number;
}

export interface RuleScore {
  threat: ThreatType;
  raw: number;
  evidence: string[];
  confidence: number;
}

export function scoreDescription(text: string, answers: Answer[] = []): { scores: RuleScore[]; exposure: Exposure; compromiseRaw: number } {
  const scores = new Map<string, RuleScore>();
  for (const threat of THREATS) {
    const evidence: string[] = [];
    let raw = 0;
    for (const s of threat.signals) {
      if (s.re.test(text)) {
        raw += s.w;
        evidence.push(s.label);
      }
    }
    scores.set(threat.id, { threat, raw, evidence, confidence: 0 });
  }

  const exposureEvidence: string[] = [];
  let compromiseRaw = 0;
  for (const s of COMPROMISE_SIGNALS) {
    if (s.re.test(text)) {
      compromiseRaw += s.w;
      exposureEvidence.push(s.label);
    }
  }

  // Apply follow-up answers (from any threat's question bank).
  const followUps = new Map(THREATS.flatMap((t) => t.followUps.map((f) => [f.id, f] as const)));
  for (const a of answers) {
    const f = followUps.get(a.id);
    if (!f || a.answer === "unsure") continue;
    const effects = a.answer === "yes" ? f.yes : f.no ?? {};
    for (const [id, w] of Object.entries(effects)) {
      const sc = scores.get(id);
      if (!sc) continue;
      sc.raw += w;
      sc.evidence.push(`${a.answer === "yes" ? "Confirmed" : "Ruled out"}: ${f.question.replace(/\?$/, "")}`);
    }
    if (a.answer === "yes" && f.compromise) {
      compromiseRaw += 5;
      exposureEvidence.push(`You confirmed: ${f.question.replace(/\?$/, "").replace(/^Did you |^Has |^Are you |^Have you /, "")}`);
    }
  }

  for (const sc of scores.values()) sc.confidence = toLikelihood(sc.raw);

  const stage: Exposure["stage"] = compromiseRaw >= 5 ? "Compromised" : compromiseRaw >= 2 ? "Possible compromise" : "Attempt only";
  return {
    scores: [...scores.values()].sort((a, b) => b.raw - a.raw),
    exposure: { stage, evidence: exposureEvidence },
    compromiseRaw,
  };
}

export interface AiDiagnosis {
  possibilities: { id: string; confidence: number; reasoning?: string }[];
  explanation?: string;
  tailoredSteps?: SolveStep[];
  safetyMeasures?: string[];
  severity?: Severity;
}

export function buildDiagnosis(
  text: string,
  answers: Answer[],
  ai: AiDiagnosis | null,
  redactions: number,
): DiagnosisResult {
  const { scores, exposure, compromiseRaw } = scoreDescription(text, answers);
  const aiMap = new Map((ai?.possibilities ?? []).filter((p) => THREAT_BY_ID.has(p.id)).map((p) => [p.id, p]));

  const possibilities: Possibility[] = scores.map(({ threat, evidence, confidence }) => {
    const aiP = aiMap.get(threat.id);
    const aiConf = aiP ? Math.max(0, Math.min(99, Math.round(Number(aiP.confidence) || 0))) : null;
    // AI understands context; rules give verifiable evidence. Blend when both exist.
    let blended = aiConf === null ? confidence : Math.round(aiConf * 0.7 + confidence * 0.3);
    if (aiConf === null && ai) blended = Math.round(confidence * 0.6); // AI saw it and didn't list it
    blended = Math.max(blended, evidence.length ? 3 : 1);
    return {
      id: threat.id,
      name: threat.name,
      family: threat.family,
      severity: threat.severity,
      confidence: Math.min(97, blended),
      ruleConfidence: confidence,
      aiConfidence: aiConf,
      evidence,
      reasoning: aiP?.reasoning ?? (evidence.length ? `Matched ${evidence.length} indicator${evidence.length > 1 ? "s" : ""} for this threat type.` : "No direct indicators in your description."),
      summary: threat.summary,
      immediate: threat.immediate,
      solve: threat.solve,
      prevention: threat.prevention,
    };
  });
  possibilities.sort((a, b) => b.confidence - a.confidence || b.evidence.length - a.evidence.length);

  const top = possibilities[0];
  const second = possibilities[1];
  const hasSignal = top.confidence >= 15;

  // Severity: start from the top threat, escalate if already compromised, soften if weak.
  let severity: Severity = hasSignal ? top.severity : "Low";
  if (exposure.stage === "Compromised") severity = shift(severity, 1);
  if (hasSignal && top.confidence < 35 && exposure.stage === "Attempt only") severity = shift(severity, -1);
  if (ai?.severity && SEVERITY_ORDER.includes(ai.severity) && SEVERITY_ORDER.indexOf(ai.severity) > SEVERITY_ORDER.indexOf(severity)) {
    severity = ai.severity;
  }

  // Certainty = how much the evidence supports the ranking (shown as "analysis accuracy").
  const evidenceCount = top.evidence.length;
  const margin = top.confidence - (second?.confidence ?? 0);
  const ruleTop = [...possibilities].sort((a, b) => b.ruleConfidence - a.ruleConfidence)[0];
  const agree = ai ? ruleTop.id === top.id && ruleTop.ruleConfidence > 0 : false;
  const answered = answers.filter((a) => a.answer !== "unsure").length;
  const certaintyFactors: string[] = [];
  let certainty = 28;
  certainty += Math.min(30, evidenceCount * 7);
  certaintyFactors.push(`${evidenceCount} matching indicator${evidenceCount === 1 ? "" : "s"} for the top result`);
  certainty += Math.min(15, Math.round(margin * 0.35));
  certaintyFactors.push(margin >= 25 ? "Clear lead over the next possibility" : "Several possibilities are close — answer the questions below to sharpen the result");
  if (text.length > 120) {
    certainty += 6;
    certaintyFactors.push("Detailed description");
  } else {
    certaintyFactors.push("Short description — more detail improves accuracy");
  }
  if (ai) {
    certainty += agree ? 12 : 4;
    certaintyFactors.push(agree ? "AI analysis and rule engine agree" : "AI analysis refined the rule-engine ranking");
  }
  if (answered) {
    certainty += Math.min(12, answered * 4);
    certaintyFactors.push(`${answered} follow-up answer${answered === 1 ? "" : "s"} applied`);
  }
  if (!hasSignal) certainty = Math.min(certainty, 40);
  certainty = Math.max(15, Math.min(96, certainty));

  // Follow-up questions from the top possibilities that haven't been answered yet.
  const answeredIds = new Set(answers.map((a) => a.id));
  const followUpQuestions = possibilities
    .slice(0, 4)
    .flatMap((p) => THREAT_BY_ID.get(p.id)!.followUps)
    .filter((f, i, arr) => !answeredIds.has(f.id) && arr.findIndex((x) => x.id === f.id) === i)
    .slice(0, 3)
    .map((f) => ({ id: f.id, question: f.question }));

  const recoveryChecklist: SolveStep[] =
    ai?.tailoredSteps && ai.tailoredSteps.length >= 3
      ? ai.tailoredSteps.slice(0, 6)
      : hasSignal
        ? top.solve
        : [
            { title: "Review account activity", detail: "Check recent logins, connected devices and security alerts on your email, bank and social accounts." },
            { title: "Update exposed passwords", detail: "If you typed anything sensitive, change that password from a trusted device and enable MFA." },
            { title: "Update your software", detail: "Install pending OS, browser and app updates, and keep your security software on." },
            { title: "Monitor for changes", detail: "Watch email and bank statements for unusual activity over the next two weeks." },
          ];

  const explanation =
    ai?.explanation ||
    (hasSignal
      ? `${top.summary} ThreatLens rates this ${top.confidence}% likely based on: ${top.evidence.slice(0, 3).join("; ").toLowerCase()}.`
      : "No strong indicators of a specific attack were found. The description may be benign, or there isn't enough detail yet — add where it happened, what was asked of you, and what you did.");

  const safetyMeasures = ai?.safetyMeasures?.length
    ? ai.safetyMeasures.slice(0, 5)
    : hasSignal
      ? top.immediate
      : [
          "Avoid interacting further with the source until you can verify it.",
          "Don't share personal information, codes or remote access.",
          "Take screenshots for reference before dismissing anything.",
        ];

  void compromiseRaw;
  return {
    category: hasSignal ? top.name : "No clear threat detected",
    severity,
    certainty,
    certaintyFactors,
    exposure,
    explanation,
    possibilities,
    safetyMeasures,
    recoveryChecklist,
    followUpQuestions,
    engine: ai ? "AI + rules" : "Rules",
    redactions,
  };
}

// ---------------------------------------------------------------------------
// URL analysis
// ---------------------------------------------------------------------------

const SUSPICIOUS_KEYWORDS = ["login", "signin", "verify", "secure", "account", "update", "bank", "wallet", "confirm", "suspend", "free", "prize", "paypal", "upi", "kyc", "otp", "password", "reward", "gift", "unlock"];
const SUSPICIOUS_TLDS = [".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov", ".cyou", ".icu", ".buzz", ".rest", ".monster", ".sbs", ".cfd", ".lol", ".quest"];
const URL_SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "s.id", "rebrand.ly", "t.ly"]);
const EXEC_EXT = /\.(exe|apk|msi|scr|bat|cmd|ps1|vbs|jar|dmg|pkg|iso|img|lnk|hta)(\?|#|$)/i;
const ARCHIVE_EXT = /\.(zip|rar|7z|tar|gz)(\?|#|$)/i;
const REDIRECT_PARAM = /[?&](url|redirect|redirect_uri|next|continue|dest|destination|goto|target|return|returnurl|r|u)=(https?%3a|https?:|%2f%2f|\/\/)/i;

const BRANDS: Record<string, string[]> = {
  paypal: ["paypal.com", "paypal.me"],
  google: ["google.com", "google.co.in", "youtube.com", "gmail.com", "goo.gl", "g.co"],
  gmail: ["gmail.com", "google.com"],
  microsoft: ["microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com", "bing.com"],
  outlook: ["outlook.com", "live.com", "office.com"],
  office365: ["office.com", "microsoft.com"],
  apple: ["apple.com", "icloud.com"],
  icloud: ["icloud.com", "apple.com"],
  amazon: ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amzn.to", "aws.amazon.com"],
  netflix: ["netflix.com"],
  facebook: ["facebook.com", "fb.com", "fb.me", "meta.com"],
  instagram: ["instagram.com"],
  whatsapp: ["whatsapp.com", "wa.me"],
  linkedin: ["linkedin.com"],
  sbi: ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"],
  hdfc: ["hdfcbank.com", "hdfc.com", "hdfc.bank.in"],
  icici: ["icicibank.com", "icici.bank.in"],
  axisbank: ["axisbank.com", "axis.bank.in"],
  paytm: ["paytm.com"],
  phonepe: ["phonepe.com"],
  chase: ["chase.com"],
  wellsfargo: ["wellsfargo.com"],
  bankofamerica: ["bankofamerica.com"],
  dhl: ["dhl.com"],
  fedex: ["fedex.com"],
  binance: ["binance.com"],
  coinbase: ["coinbase.com"],
  steam: ["steampowered.com", "steamcommunity.com"],
  netlify: ["netlify.com"],
};
const MULTI_PART_SUFFIXES = ["co.in", "co.uk", "com.au", "co.jp", "com.br", "org.uk", "net.in", "gov.in", "ac.in", "org.in", "bank.in", "co.nz", "com.sg"];

function registrableDomain(host: string): string {
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join(".");
  if (MULTI_PART_SUFFIXES.includes(lastTwo)) return parts.slice(-3).join(".");
  return lastTwo;
}

const deLeet = (s: string) =>
  s.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/4/g, "a").replace(/rn/g, "m").replace(/vv/g, "w");

type AttackKey = "phishing" | "malware" | "redirect" | "spoofing" | "mitm" | "infrastructure";

interface UrlCheck {
  check: string;
  points: number;
  breachAbility: string;
  attacks: Partial<Record<AttackKey, number>>;
}

const ATTACKS: Record<AttackKey, { name: string; description: string; solve: string[] }> = {
  phishing: {
    name: "Credential / payment phishing",
    description: "The page may imitate a login, bank or payment screen to steal passwords, OTPs or card numbers.",
    solve: [
      "Don't enter any password, OTP, PIN or card details on this page.",
      "Open the official site by typing its address or using the official app instead.",
      "If you already entered details: change the password from a clean device, enable MFA, and sign out all sessions.",
      "Report the link as phishing in your email/SMS app and to your national cybercrime portal.",
    ],
  },
  malware: {
    name: "Malware / malicious download",
    description: "The link may deliver an installer, APK or archive that infects the device.",
    solve: [
      "Don't download or open files from this link.",
      "If you downloaded something, delete it without opening and run a full antivirus scan.",
      "If you ran it, disconnect from the internet and change passwords from another device.",
    ],
  },
  redirect: {
    name: "Hidden redirect chain",
    description: "The real destination is hidden behind a shortener, embedded redirect or '@' trick.",
    solve: [
      "Expand short links with a preview service (e.g. add '+' to bit.ly links) before opening.",
      "Check the final domain carefully before entering anything.",
      "Ask the sender what the link is for through a separate channel.",
    ],
  },
  spoofing: {
    name: "Brand impersonation / typosquatting",
    description: "The domain imitates a well-known brand with extra words, lookalike characters or a different domain.",
    solve: [
      "Compare the domain letter by letter with the brand's official domain.",
      "Bookmark the official sites you use and only log in via bookmarks.",
      "Report the lookalike domain to the impersonated brand's abuse team.",
    ],
  },
  mitm: {
    name: "Traffic interception (no HTTPS)",
    description: "Data sent to this page is unencrypted and can be read or altered on the network.",
    solve: [
      "Never submit passwords or payment details over plain http://.",
      "Enable HTTPS-only mode in your browser.",
      "Avoid public Wi-Fi for sensitive tasks, or use a reputable VPN.",
    ],
  },
  infrastructure: {
    name: "Disposable / evasive hosting",
    description: "The host uses raw IPs, high-abuse TLDs or domains that don't resolve — common for short-lived attack infrastructure.",
    solve: [
      "Treat the link as untrusted even if the page looks normal.",
      "Check the domain on a reputation service (e.g. VirusTotal, URLVoid) before opening.",
      "Block the domain in your browser or security software.",
    ],
  },
};

export function analyzeUrl(url: URL, dns: DnsResult | null) {
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const full = url.href.toLowerCase();
  const reg = registrableDomain(host);
  const checks: UrlCheck[] = [];
  const trust: string[] = [];
  const add = (c: UrlCheck) => checks.push(c);

  if (url.protocol !== "https:") {
    add({ check: "Unencrypted HTTP protocol", points: 25, breachAbility: "Traffic interception / session hijacking (MitM attack)", attacks: { mitm: 9, phishing: 1 } });
  } else trust.push("Uses HTTPS (encrypted connection)");

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
    add({ check: "Host uses a raw IP address instead of a domain", points: 35, breachAbility: "Bypassing domain reputation filters / malware hosting", attacks: { infrastructure: 6, malware: 4, phishing: 3 } });
  }
  if (host.includes("xn--")) {
    add({ check: "Contains Punycode (xn--) characters", points: 30, breachAbility: "Lookalike domain spoofing / credential theft", attacks: { spoofing: 7, phishing: 4 } });
  }
  if (url.username || url.password || /@/.test(url.href.split("?")[0].replace(/^https?:\/\//, "").split("/")[0])) {
    add({ check: "Contains '@' in the address (real host is hidden)", points: 30, breachAbility: "Redirecting victim to a hidden malicious host", attacks: { redirect: 7, phishing: 4, spoofing: 3 } });
  }
  const tld = SUSPICIOUS_TLDS.find((t) => host.endsWith(t));
  if (tld) {
    add({ check: `High-abuse top-level domain (${tld})`, points: 20, breachAbility: "Disposable phishing or malware dropper domain", attacks: { infrastructure: 5, phishing: 3, malware: 2 } });
  }
  if (URL_SHORTENERS.has(host)) {
    add({ check: "URL shortener obscures the final destination", points: 20, breachAbility: "Hidden phishing or malicious redirect chain", attacks: { redirect: 7, phishing: 2, malware: 1 } });
  }
  if (REDIRECT_PARAM.test(url.search)) {
    add({ check: "Embedded redirect to another URL in parameters", points: 15, breachAbility: "Open-redirect abuse to launder a malicious destination", attacks: { redirect: 6, phishing: 2 } });
  }
  const subLabels = host.split(".").slice(0, -reg.split(".").length).filter((l) => l !== "www");
  if (!net.isIP(host) && (subLabels.length >= 3 || subLabels.some((l) => ["com", "net", "org", "co", "in"].includes(l)))) {
    add({ check: subLabels.length >= 3 ? "Excessive subdomain depth" : "Fake domain ending hidden in the subdomain (e.g. brand.com.evil.site)", points: 15, breachAbility: "Brand impersonation via deceptive subdomains", attacks: { spoofing: 4, phishing: 3 } });
  }
  if ((host.match(/-/g) ?? []).length >= 3) {
    add({ check: "Excessive hyphens in domain name", points: 15, breachAbility: "Typosquatting / fake brand portal", attacks: { spoofing: 4, phishing: 2 } });
  }
  if (url.port && !["80", "443"].includes(url.port)) {
    add({ check: `Non-standard port (:${url.port})`, points: 15, breachAbility: "Hosting on ad-hoc servers that evade filtering", attacks: { infrastructure: 4, malware: 2 } });
  }
  if (url.href.length > 150) {
    add({ check: `Very long URL (${url.href.length} characters)`, points: 10, breachAbility: "Hiding the real domain or payload in long paths", attacks: { phishing: 2, redirect: 2 } });
  }
  if (EXEC_EXT.test(url.pathname)) {
    add({ check: "Links directly to an executable / installer file", points: 35, breachAbility: "Malware installation on the device", attacks: { malware: 9 } });
  } else if (ARCHIVE_EXT.test(url.pathname)) {
    add({ check: "Links directly to an archive file", points: 15, breachAbility: "Packed malware delivery", attacks: { malware: 5 } });
  }

  // Brand impersonation: brand token in the host, but the domain isn't the brand's.
  const tokens = host.split(/[.-]/);
  const leetTokens = deLeet(host).split(/[.-]/);
  const hasBrand = (list: string[], brand: string) =>
    list.some((t) => t === brand || (brand.length >= 5 && t.startsWith(brand)) || (brand.length >= 6 && t.endsWith(brand)));
  for (const [brand, official] of Object.entries(BRANDS)) {
    const isOfficial = official.some((d) => host === d || host.endsWith(`.${d}`));
    if (isOfficial) {
      trust.push(`Official ${brand} domain (${reg})`);
      break;
    }
    const inHost = hasBrand(tokens, brand);
    if (inHost) {
      add({ check: `Uses the brand name "${brand}" on an unofficial domain (${reg})`, points: 35, breachAbility: `Impersonating ${brand} to steal logins or payments`, attacks: { spoofing: 9, phishing: 6 } });
      break;
    }
    if (!inHost && hasBrand(leetTokens, brand)) {
      add({ check: `Lookalike spelling of "${brand}" (character substitution)`, points: 40, breachAbility: `Typosquatting ${brand} to harvest credentials`, attacks: { spoofing: 10, phishing: 6 } });
      break;
    }
  }

  const matchedKw = SUSPICIOUS_KEYWORDS.filter((kw) => full.includes(kw));
  if (matchedKw.length >= 2) {
    add({ check: `Sensitive lure keywords: ${matchedKw.slice(0, 4).join(", ")}`, points: 25, breachAbility: "Credential, OTP, or financial data harvesting", attacks: { phishing: 6 } });
  } else if (matchedKw.length === 1 && !trust.some((t) => t.startsWith("Official"))) {
    add({ check: `Lure keyword: ${matchedKw[0]}`, points: 8, breachAbility: "Credential harvesting bait", attacks: { phishing: 2 } });
  }

  if (dns) {
    if (!dns.resolves) {
      add({ check: "Domain does not resolve (no DNS record)", points: 20, breachAbility: "Taken-down or not-yet-live attack domain", attacks: { infrastructure: 6, phishing: 2 } });
    } else if (dns.privateTarget) {
      add({ check: "Domain resolves to a private/internal IP address", points: 30, breachAbility: "DNS rebinding / internal network attack", attacks: { infrastructure: 7 } });
    } else trust.push("Domain resolves to a public server");
  }

  const isOfficial = trust.some((t) => t.startsWith("Official"));
  let score = Math.min(100, checks.reduce((s, c) => s + c.points, 0));
  if (isOfficial && score > 0) score = Math.max(0, score - 15);

  let riskLevel: Severity, category: string;
  if (score >= 70) [riskLevel, category] = ["Critical", "Severe Phishing / Exploit Risk"];
  else if (score >= 45) [riskLevel, category] = ["High", "Phishing / Suspicious Link"];
  else if (score >= 20) [riskLevel, category] = ["Medium", "Suspicious URL"];
  else [riskLevel, category] = ["Low", "Likely Safe"];

  // Every attack type with a likelihood, even when it's ~0, so users see all possibilities.
  const attackRaw: Record<AttackKey, number> = { phishing: 0, malware: 0, redirect: 0, spoofing: 0, mitm: 0, infrastructure: 0 };
  for (const c of checks) for (const [k, w] of Object.entries(c.attacks)) attackRaw[k as AttackKey] += w!;
  const attacks = (Object.keys(ATTACKS) as AttackKey[])
    .map((k) => ({
      id: k,
      ...ATTACKS[k],
      likelihood: Math.max(isOfficial ? 1 : 2, toLikelihood(attackRaw[k] * (isOfficial ? 0.5 : 1), 8)),
      evidence: checks.filter((c) => c.attacks[k]).map((c) => c.check),
    }))
    .sort((a, b) => b.likelihood - a.likelihood);

  // Accuracy of the URL verdict: structural checks are deterministic; DNS adds confirmation.
  let certainty = 70 + Math.min(18, checks.length * 4) + (dns ? 6 : 0) + (isOfficial ? 8 : 0);
  if (checks.length === 0 && !isOfficial) certainty = 72 + (dns?.resolves ? 6 : 0); // clean but unknown domain
  certainty = Math.min(96, certainty);

  let explanation: string, actions: string[];
  if (score >= 45) {
    explanation = `ThreatLens calculated a ${score}/100 risk score. Multiple structural red flags point to ${attacks[0].name.toLowerCase()}${attacks[1].likelihood >= 30 ? ` and ${attacks[1].name.toLowerCase()}` : ""}.`;
    actions = [
      "Do NOT open this link or enter passwords, OTPs, or payment details.",
      "Close the message and navigate to the official website manually.",
      "If you already clicked it: change affected passwords immediately, enable MFA, and sign out of all active sessions.",
      "Report the URL to your email provider, IT team, or cybercrime portal.",
    ];
  } else if (score >= 20) {
    explanation = `ThreatLens calculated a ${score}/100 risk score. Some cautionary patterns were found — verify the sender before interacting.`;
    actions = [
      "Confirm the link with the sender using a separate trusted channel.",
      "Avoid submitting login credentials or downloading files from this page.",
      "Check the domain's reputation on VirusTotal before opening.",
    ];
  } else {
    explanation = `ThreatLens calculated a ${score}/100 risk score. No common structural phishing or obfuscation indicators were detected${isOfficial ? ", and the domain belongs to a well-known brand" : ""}.`;
    actions = [
      "Standard safe browsing practices apply.",
      "Always double-check the exact domain spelling before logging in.",
      "Structural checks can't see page content — stay alert if the page asks for sensitive data.",
    ];
  }

  return {
    url: url.href,
    host,
    registrableDomain: reg,
    score,
    riskLevel,
    category,
    certainty,
    indicators: checks.length ? checks.map((c) => `${c.check} (+${c.points} pts)`) : ["Uses a standard domain structure with no obvious phishing tokens."],
    riskPoints: checks.map(({ check, points, breachAbility }) => ({ check, points, breachAbility })),
    breachAbilities: [...new Set(checks.map((c) => c.breachAbility))].sort(),
    trustSignals: trust,
    attacks,
    dns: dns ? { resolves: dns.resolves, addressCount: dns.addresses.length } : null,
    explanation,
    recommendedActions: actions,
  };
}

export function fallbackRecoveryPlan(incident: string) {
  const { scores, exposure } = scoreDescription(incident);
  const top = scores[0].raw > 0 ? scores[0].threat : THREAT_BY_ID.get("account-takeover")!;
  let severity: Severity = top.severity;
  if (exposure.stage === "Compromised") severity = shift(severity, 1);
  return {
    incidentType: scores[0].raw > 0 ? top.name : "General security incident",
    threatId: top.id,
    severity,
    exposure,
    steps: top.solve.map((s, i) => ({ id: `step-${i + 1}`, ...s })),
    emergencyRecommendations: top.immediate,
    prevention: top.prevention,
    alsoConsider: scores
      .slice(scores[0].raw > 0 ? 1 : 0, 4)
      .filter((s) => s.raw > 0)
      .map((s) => ({ id: s.threat.id, name: s.threat.name, confidence: s.confidence })),
  };
}
