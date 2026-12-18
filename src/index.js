const SEVERITY_PENALTY = { critical: 40, high: 25, medium: 12, low: 5, info: 0 };

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
]);

const BRAND_WORDS = [
  "telegram", "tonkeeper", "ton-wallet", "wallet-ton", "notcoin",
  "hamsterkombat", "hamster-kombat", "binance", "trustwallet", "metamask",
];
const OFFICIAL_HOSTS = new Set([
  "telegram.org", "telegram.me", "t.me", "ton.org", "tonkeeper.com",
  "binance.com", "trustwallet.com", "metamask.io",
]);

const CONTENT_PATTERNS = [
  {
    id: "seed-phrase-request",
    severity: "critical",
    title: "Page appears to ask for a seed phrase / recovery phrase",
    pattern: /\b(seed phrase|recovery phrase|mnemonic phrase|secret phrase|12[\s-]?word|24[\s-]?word)\b/i,
    advice: "A legitimate Mini App never needs your seed phrase. Do not enter it.",
  },
  {
    id: "private-key-request",
    severity: "critical",
    title: "Page appears to ask for a private key",
    pattern: /\b(enter|paste|provide|import)\b[^<]{0,60}\bprivate key\b/i,
    advice: "Never paste a private key into a Mini App or website.",
  },
  {
    id: "guaranteed-profit",
    severity: "high",
    title: "Guaranteed-profit / doubling claim",
    pattern: /\b(guaranteed (profit|return|income)|double your (money|crypto|ton|usdt)|100%\s*(profit|return)|risk[\s-]?free profit)\b/i,
    advice: "Guaranteed returns are a classic scam signal. Treat the app as high risk.",
  },
  {
    id: "send-to-verify",
    severity: "high",
    title: "“Send funds to verify / unlock” pattern",
    pattern: /\b(send|transfer|deposit)\b[^<]{0,80}\b(to verify|to unlock|to activate|verification deposit|unlock (your|the) (withdrawal|funds|account))\b/i,
    advice: "Legitimate verification does not require sending crypto first.",
  },
  {
    id: "urgency-pressure",
    severity: "medium",
    title: "Urgency / pressure language",
    pattern: /\b(act now|limited time only|only \d+ (spots|slots) left|expires in \d+ minutes|claim before it'?s gone)\b/i,
    advice: "Pressure tactics are used to stop users checking. Slow down and verify.",
  },
];

function finding(id, severity, title, advice, evidence) {
  const f = { id, severity, title, advice };
  if (evidence) f.evidence = String(evidence).slice(0, 160);
  return f;
}

function isIp(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
}

export function analyzeUrlString(rawUrl) {
  const findings = [];
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return {
      url: rawUrl,
      valid: false,
      findings: [finding("invalid-url", "critical", "URL could not be parsed", "Check the link and try again.")],
    };
  }

  const host = url.hostname.toLowerCase();

  if (url.protocol !== "https:") {
    findings.push(finding("not-https", "critical", "URL does not use HTTPS",
      "Telegram Mini Apps should be served over HTTPS. Do not connect a wallet here.", url.protocol));
  }
  if (url.username || url.password) {
    findings.push(finding("url-credentials", "high", "URL contains embedded credentials",
      "The @ trick can hide the real destination. Open the plain domain instead.", host));
  }
  if (isIp(host)) {
    findings.push(finding("ip-host", "high", "Host is a raw IP address",
      "Real Mini Apps use a domain you can look up. An IP host hides ownership.", host));
  }
  if (host.startsWith("xn--") || host.includes(".xn--")) {
    findings.push(finding("punycode-host", "medium", "Punycode (look-alike) domain",
      "Punycode can imitate a well-known brand. Compare every character.", host));
  }
  if (SHORTENERS.has(host)) {
    findings.push(finding("url-shortener", "medium", "Link shortener hides the destination",
      "Resolve the final destination before trusting or connecting a wallet.", host));
  }
  const labels = host.split(".").filter(Boolean);
  if (labels.length >= 5) {
    findings.push(finding("deep-subdomain", "low", "Unusually deep subdomain chain",
      "Deep subdomains are often used to bury the real registrable domain.", host));
  }
  const registrable = labels.slice(-2).join(".");
  if (!OFFICIAL_HOSTS.has(host) && !OFFICIAL_HOSTS.has(registrable)) {
    const brand = BRAND_WORDS.find((w) => host.replace(/[^a-z]/g, "").includes(w.replace(/[^a-z]/g, "")));
    if (brand) {
      findings.push(finding("brand-impersonation", "high",
        `Domain contains brand-like word “${brand}” but is not an official host`,
        "Check the exact official domain from the project's verified channels.", host));
    }
  }
  if (host === "t.me" || host === "telegram.me") {
    findings.push(finding("telegram-link", "info", "Telegram link — the Mini App itself was not inspected",
      "A t.me link only identifies a bot/app entry point. Also check the web app URL it opens, and look the app up on MiniBazaar for a deeper review.", host));
  }

  return { url: url.toString(), valid: true, host, findings };
}

export function analyzeHtml(html, pageUrl) {
  const findings = [];
  const text = String(html ?? "");
  let origin = null;
  try { origin = new URL(pageUrl).origin; } catch { /* ignore */ }

  for (const rule of CONTENT_PATTERNS) {
    const m = text.match(rule.pattern);
    if (m) findings.push(finding(rule.id, rule.severity, rule.title, rule.advice, m[0]));
  }

  if (/type\s*=\s*["']password["']/i.test(text)) {
    findings.push(finding("password-input", "medium", "Page contains a password field",
      "Mini Apps normally authenticate via Telegram initData, not a password. Ask why one is needed."));
  }

  // Forms posting to a different origin.
  const formActions = [...text.matchAll(/<form[^>]+action\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]);
  for (const action of formActions) {
    try {
      const target = new URL(action, pageUrl);
      if (origin && target.origin !== origin) {
        findings.push(finding("cross-origin-form", "medium", "Form submits to a different origin",
          "Check who receives this data before submitting anything.", target.origin));
      }
      if (target.protocol === "http:") {
        findings.push(finding("insecure-form", "high", "Form submits over plain HTTP",
          "Data sent over HTTP can be read or changed in transit.", target.toString()));
      }
    } catch { /* ignore unparseable action */ }
  }

  // Mixed content.
  const mixed = [...text.matchAll(/(?:src|href)\s*=\s*["'](http:\/\/[^"']+)["']/gi)].map((m) => m[1]);
  if (mixed.length) {
    findings.push(finding("mixed-content", "medium", `${mixed.length} resource(s) loaded over plain HTTP`,
      "Mixed content weakens the HTTPS guarantee of the page.", mixed[0]));
  }

  // External scripts.
  const scripts = [...text.matchAll(/<script[^>]+src\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]);
  const externalOrigins = new Set();
  for (const src of scripts) {
    try {
      const u = new URL(src, pageUrl);
      if (origin && u.origin !== origin) externalOrigins.add(u.origin);
    } catch { /* ignore */ }
  }
  if (externalOrigins.size >= 6) {
    findings.push(finding("many-external-scripts", "low",
      `Scripts loaded from ${externalOrigins.size} external origins`,
      "Every external script can change what the app does. Prefer apps with a small, known supply chain.",
      [...externalOrigins].slice(0, 3).join(", ")));
  }

  if (/\beval\s*\(|new\s+Function\s*\(/.test(text)) {
    findings.push(finding("dynamic-code-eval", "low", "Page uses eval / new Function",
      "Dynamic code execution makes behaviour harder to audit. Not proof of harm on its own."));
  }

  const usesTelegramSdk = /telegram-web-app\.js|Telegram\.WebApp/.test(text);
  if (usesTelegramSdk) {
    findings.push(finding("telegram-sdk", "info", "Telegram WebApp SDK detected",
      "Expected for a Mini App. Server-side initData validation cannot be verified from the page alone."));
  }
  if (/tonconnect/i.test(text)) {
    findings.push(finding("ton-connect", "info", "TON Connect detected",
      "Wallet connection is present. Only approve transactions you fully understand, and verify the manifest domain matches this app."));
  }

  return findings;
}

export function analyzeHeaders(headers) {
  const findings = [];
  const get = (name) => {
    if (!headers) return null;
    if (typeof headers.get === "function") return headers.get(name);
    return headers[name.toLowerCase()] ?? headers[name] ?? null;
  };
  if (!get("strict-transport-security")) {
    findings.push(finding("missing-hsts", "low", "No Strict-Transport-Security header",
      "HSTS helps prevent downgrade attacks. A hardening gap, not proof of a scam."));
  }
  if (!get("content-security-policy")) {
    findings.push(finding("missing-csp", "low", "No Content-Security-Policy header",
      "CSP limits what injected scripts can do. A hardening gap, not proof of a scam."));
  }
  if (!get("x-content-type-options")) {
    findings.push(finding("missing-xcto", "low", "No X-Content-Type-Options header",
      "Expected value: nosniff. A hardening gap, not proof of a scam."));
  }
  return findings;
}

export function scoreFindings(findings) {
  let score = 100;
  for (const f of findings) score -= SEVERITY_PENALTY[f.severity] ?? 0;
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : score >= 30 ? "D" : "F";
  const verdict =
    score >= 85 ? "No basic red flags found — this is not a guarantee of safety."
    : score >= 70 ? "Mostly clean on basic checks; review the findings before connecting a wallet."
    : score >= 50 ? "Caution: several basic red flags. Verify the operator before using funds."
    : "High risk on basic checks. Do not connect a wallet or send funds.";
  return { score, grade, verdict };
}

export async function checkUrl(rawUrl, options = {}) {
  const { fetchPage = true, timeoutMs = 10000, fetchImpl = globalThis.fetch } = options;
  const urlResult = analyzeUrlString(rawUrl);
  const findings = [...urlResult.findings];
  const meta = { fetched: false };

  if (urlResult.valid && fetchPage && typeof fetchImpl === "function") {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(urlResult.url, {
        redirect: "follow",
        signal: controller.signal,
        headers: { "user-agent": "telegram-miniapp-trust-checker/0.1 (+https://github.com/mohammad-modares/telegram-miniapp-trust-checker)" },
      });
      meta.fetched = true;
      meta.status = res.status;
      meta.finalUrl = res.url || urlResult.url;
      if (meta.finalUrl !== urlResult.url) {
        const finalCheck = analyzeUrlString(meta.finalUrl);
        findings.push(finding("redirected", "info", "URL redirected to a different address",
          "Confirm the final domain is the one the project advertises.", meta.finalUrl));
        for (const f of finalCheck.findings) {
          if (f.severity !== "info") findings.push({ ...f, id: `final-${f.id}` });
        }
      }
      if (!res.ok) {
        findings.push(finding("http-error", "medium", `Page returned HTTP ${res.status}`,
          "The app may be down, geo-blocked, or require Telegram context. Re-check before trusting it."));
      }
      findings.push(...analyzeHeaders(res.headers));
      const contentType = res.headers?.get?.("content-type") ?? "";
      if (/text\/html|application\/xhtml/i.test(contentType) || contentType === "") {
        const html = await res.text();
        meta.htmlBytes = html.length;
        findings.push(...analyzeHtml(html, meta.finalUrl));
      }
    } catch (err) {
      findings.push(finding("fetch-failed", "medium", "Page could not be fetched",
        "Network error, timeout, or bot protection. Basic URL checks above still apply; retry or review manually.",
        err?.name === "AbortError" ? `timeout after ${timeoutMs}ms` : String(err?.message ?? err)));
    } finally {
      clearTimeout(timer);
    }
  }

  const { score, grade, verdict } = scoreFindings(findings);
  return {
    tool: "telegram-miniapp-trust-checker",
    version: "0.1.0",
    url: urlResult.url,
    host: urlResult.host ?? null,
    valid: urlResult.valid,
    score,
    grade,
    verdict,
    findings,
    meta,
    deeperReview: {
      name: "MiniBazaar",
      url: "https://minibazaar.app",
      note: "Basic checks only. For specialized review — operator identity, human review, continuous monitoring, and directory trust signals — look the app up on MiniBazaar.",
    },
    disclaimer: "Automated basic checks only. A high score is not a guarantee that an app is safe, and a low score is not proof of fraud.",
  };
}
