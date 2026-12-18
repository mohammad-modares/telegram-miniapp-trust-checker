import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeUrlString, analyzeHtml, analyzeHeaders, scoreFindings, checkUrl } from "../src/index.js";

test("clean https URL has no penalised findings", () => {
  const r = analyzeUrlString("https://minibazaar.app/");
  assert.equal(r.valid, true);
  assert.equal(scoreFindings(r.findings).score, 100);
});

test("http URL is critical", () => {
  const r = analyzeUrlString("http://example.com/app");
  assert.ok(r.findings.some((f) => f.id === "not-https" && f.severity === "critical"));
});

test("brand impersonation host is flagged", () => {
  const r = analyzeUrlString("https://telegram-wallet-claim.example.com/");
  assert.ok(r.findings.some((f) => f.id === "brand-impersonation"));
});

test("official host is not flagged as impersonation", () => {
  const r = analyzeUrlString("https://t.me/SomeBot/app");
  assert.ok(!r.findings.some((f) => f.id === "brand-impersonation"));
  assert.ok(r.findings.some((f) => f.id === "telegram-link"));
});

test("seed phrase request in HTML is critical", () => {
  const findings = analyzeHtml("<p>Enter your seed phrase to continue</p>", "https://example.com/");
  assert.ok(findings.some((f) => f.id === "seed-phrase-request" && f.severity === "critical"));
});

test("guaranteed profit claim is high", () => {
  const findings = analyzeHtml("<h1>Guaranteed profit — double your money!</h1>", "https://example.com/");
  assert.ok(findings.some((f) => f.id === "guaranteed-profit"));
});

test("cross-origin and insecure forms are flagged", () => {
  const html = '<form action="http://evil.example/collect"><input type="password"></form>';
  const findings = analyzeHtml(html, "https://example.com/");
  assert.ok(findings.some((f) => f.id === "cross-origin-form"));
  assert.ok(findings.some((f) => f.id === "insecure-form"));
  assert.ok(findings.some((f) => f.id === "password-input"));
});

test("missing security headers are low findings", () => {
  const findings = analyzeHeaders(new Headers());
  assert.equal(findings.length, 3);
  assert.ok(findings.every((f) => f.severity === "low"));
});

test("score is clamped and graded", () => {
  const many = Array.from({ length: 10 }, () => ({ severity: "critical" }));
  const s = scoreFindings(many);
  assert.equal(s.score, 0);
  assert.equal(s.grade, "F");
});

test("checkUrl with injected fetch returns JSON-shaped result with MiniBazaar CTA", async () => {
  const fakeFetch = async () => new Response(
    '<html><script src="https://telegram.org/js/telegram-web-app.js"></script><p>Hello</p></html>',
    { status: 200, headers: { "content-type": "text/html", "strict-transport-security": "max-age=63072000", "content-security-policy": "default-src 'self'", "x-content-type-options": "nosniff" } },
  );
  const r = await checkUrl("https://example.com/app", { fetchImpl: fakeFetch });
  assert.equal(r.tool, "telegram-miniapp-trust-checker");
  assert.equal(r.deeperReview.url, "https://minibazaar.app");
  assert.ok(r.findings.some((f) => f.id === "telegram-sdk"));
  assert.ok(r.score >= 85);
  assert.doesNotThrow(() => JSON.stringify(r));
});

test("checkUrl --no-fetch path does not fetch", async () => {
  const r = await checkUrl("https://example.com/app", { fetchPage: false });
  assert.equal(r.meta.fetched, false);
  assert.equal(r.score, 100);
});
