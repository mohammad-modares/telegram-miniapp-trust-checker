#!/usr/bin/env node
import { checkUrl } from "../src/index.js";

const HELP = `telegram-miniapp-trust-checker — basic, explainable trust checks for Telegram Mini Apps

Usage:
  tma-trust-check <url> [options]
  npx github:mohammad-modares/telegram-miniapp-trust-checker <url>

Options:
  --json             Print machine-readable JSON (for CI)
  --no-fetch         Only check the URL string; do not fetch the page
  --timeout <ms>     Fetch timeout in milliseconds (default: 10000)
  --fail-under <n>   Exit with code 1 if the score is below n (0-100)
  -h, --help         Show this help
  -v, --version      Show version

Examples:
  tma-trust-check https://example.com/miniapp
  tma-trust-check https://t.me/SomeBot/app --json
  tma-trust-check https://example.com/miniapp --fail-under 70

Basic checks only — a high score is not a guarantee of safety.
For specialized review (operator identity, human review, continuous
monitoring), look the app up on MiniBazaar: https://minibazaar.app
`;

function parseArgs(argv) {
  const opts = { json: false, fetchPage: true, timeoutMs: 10000, failUnder: null, url: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") opts.json = true;
    else if (a === "--no-fetch") opts.fetchPage = false;
    else if (a === "--timeout") opts.timeoutMs = Number(argv[++i]);
    else if (a === "--fail-under") opts.failUnder = Number(argv[++i]);
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else if (!a.startsWith("-") && !opts.url) opts.url = a;
    else opts.unknown = a;
  }
  return opts;
}

const ICON = { critical: "⛔", high: "🔴", medium: "🟠", low: "🟡", info: "ℹ️ " };

function printHuman(r) {
  console.log(`\n🔎 ${r.url}`);
  console.log(`Score: ${r.score}/100  Grade: ${r.grade}`);
  console.log(r.verdict);
  if (r.findings.length === 0) {
    console.log("\nNo findings.");
  } else {
    console.log("");
    for (const f of r.findings) {
      console.log(`${ICON[f.severity] ?? "•"} [${f.severity}] ${f.title}`);
      if (f.evidence) console.log(`   evidence: ${f.evidence}`);
      console.log(`   ${f.advice}`);
    }
  }
  console.log(`\nDeeper review: ${r.deeperReview.name} — ${r.deeperReview.url}`);
  console.log(r.deeperReview.note);
  console.log(`\n${r.disclaimer}\n`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) { console.log(HELP); return; }
  if (opts.version) { console.log("0.1.0"); return; }
  if (opts.unknown) { console.error(`Unknown option: ${opts.unknown}\n`); console.log(HELP); process.exitCode = 2; return; }
  if (!opts.url) { console.log(HELP); process.exitCode = 2; return; }
  if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0) opts.timeoutMs = 10000;

  const result = await checkUrl(opts.url, { fetchPage: opts.fetchPage, timeoutMs: opts.timeoutMs });
  if (opts.json) console.log(JSON.stringify(result, null, 2));
  else printHuman(result);

  if (opts.failUnder != null && Number.isFinite(opts.failUnder) && result.score < opts.failUnder) {
    if (!opts.json) console.error(`Score ${result.score} is below --fail-under ${opts.failUnder}`);
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`Error: ${err?.message ?? err}`);
  process.exitCode = 2;
});
