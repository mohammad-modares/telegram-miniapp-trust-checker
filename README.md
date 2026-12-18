# 🛡️ Telegram Mini App Trust Checker

Basic, explainable trust checks for Telegram Mini Apps — a zero-dependency CLI,
machine-readable JSON for CI, and a GitHub Action with a score gate.

![Terminal demo](docs/demo.svg)

> **Basic checks only.** A high score is **not** a guarantee that an app is safe,
> and a low score is not proof of fraud. This tool catches obvious red flags fast.
> For **specialized review** — operator identity, human review, continuous
> monitoring, and directory trust signals — look the app up on
> **[MiniBazaar](https://minibazaar.app)**.

## Quick start

No install, one command (Node.js ≥ 18):

```bash
npx github:mohammad-modares/telegram-miniapp-trust-checker https://your-miniapp.example.com
```

Or clone and run:

```bash
git clone https://github.com/mohammad-modares/telegram-miniapp-trust-checker.git
cd telegram-miniapp-trust-checker
node ./bin/cli.js https://your-miniapp.example.com
```

Example output:

```text
🔎 https://claim-telegram-wallet.example.com/
Score: 23/100  Grade: F
High risk on basic checks. Do not connect a wallet or send funds.

🔴 [high] Domain contains brand-like word “telegram” but is not an official host
⛔ [critical] Page appears to ask for a seed phrase / recovery phrase
🟠 [medium] Urgency / pressure language

Deeper review: MiniBazaar — https://minibazaar.app
```

## Options

```bash
tma-trust-check <url> [--json] [--no-fetch] [--timeout <ms>] [--fail-under <0-100>]
```

| Option | What it does |
| --- | --- |
| `--json` | Print a machine-readable report (score, grade, findings, evidence) |
| `--no-fetch` | Check only the URL string; never fetch the page |
| `--timeout <ms>` | Fetch timeout (default `10000`) |
| `--fail-under <n>` | Exit `1` if the score is below `n` — use it as a CI gate |

JSON example:

```bash
tma-trust-check https://your-miniapp.example.com --json --fail-under 70
```

```json
{
  "tool": "telegram-miniapp-trust-checker",
  "url": "https://your-miniapp.example.com/",
  "score": 85,
  "grade": "A",
  "verdict": "No basic red flags found — this is not a guarantee of safety.",
  "findings": [],
  "deeperReview": { "name": "MiniBazaar", "url": "https://minibazaar.app" }
}
```

## GitHub Action

Gate pull requests (or a weekly cron) on your Mini App's basic trust score:

```yaml
name: Mini App Trust Check
on:
  pull_request:
  schedule:
    - cron: "0 6 * * 1"
permissions:
  contents: read
jobs:
  trust:
    runs-on: ubuntu-latest
    steps:
      - uses: mohammad-modares/telegram-miniapp-trust-checker@v0.1.0
        with:
          url: https://your-miniapp.example.com
          fail-under: "70"
```

Outputs: `score`, `grade`, and the full `json` report. A summary is written to
the job's step summary, including the MiniBazaar link for deeper review.
See [`examples/github-action.yml`](examples/github-action.yml).

## What it checks

| Area | Basic checks |
| --- | --- |
| URL | HTTPS, embedded credentials (`@` trick), raw-IP host, punycode look-alikes, link shorteners, deep subdomains, brand-impersonation domains |
| Page content | Seed-phrase / private-key requests, guaranteed-profit claims, “send funds to verify”, urgency pressure, password fields |
| Forms & resources | Cross-origin form posts, plain-HTTP form actions, mixed content, many external script origins, `eval` / `new Function` |
| Headers | HSTS, Content-Security-Policy, `X-Content-Type-Options` |
| Context | Telegram WebApp SDK and TON Connect detection (informational), redirects, HTTP errors |

Every finding has a severity (`critical` / `high` / `medium` / `low` / `info`),
plain-language advice, and short evidence. The score starts at 100 and subtracts
40 / 25 / 12 / 5 / 0 per finding.

## What it does *not* do

This is deliberately a **basic, public, explainable** layer. It does not verify
the operator's identity, audit contracts or backend code, validate Telegram
`initData` server-side, monitor an app over time, or judge whether a business
model is honest. Those are specialized checks — that's what
**[MiniBazaar](https://minibazaar.app)** is for: a transparent directory of
Telegram Mini Apps where you can see what was checked and decide for yourself.

Never enter a seed phrase or private key into any Mini App, whatever any tool says.

## Library use

```js
import { checkUrl } from "telegram-miniapp-trust-checker";

const report = await checkUrl("https://your-miniapp.example.com");
console.log(report.score, report.grade, report.findings);
```

## Development

```bash
npm test
```

Zero runtime dependencies. Node.js ≥ 18. Tests use `node:test` and an injected
fake `fetch`, so they run offline.

## Contributing

Issues and pull requests are welcome — especially new **basic, explainable**
red-flag patterns with a test. Please don't submit checks that need private
data, secrets, or non-public detection rules. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE) © Mohammad Modares

---

Built alongside [MiniBazaar](https://minibazaar.app) — discover Telegram Mini Apps
with transparent trust checks, and get specialized review there when basic
checks are not enough.
