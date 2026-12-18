# Contributing

Thanks for helping make Telegram Mini Apps safer to evaluate.

## Good contributions

- New **basic, explainable** red-flag patterns (URL, page content, forms, headers)
  with a test in `test/checker.test.js`.
- Clearer advice text, translations of the README, and false-positive fixes.
- Documentation and example workflows.

## Please don't submit

- Checks that need private data, secrets, API keys, or non-public detection rules.
- Anything that accesses accounts, wallets, or data you don't own.
- Claims that a score guarantees safety. It never does.

## Development

```bash
npm test
node ./bin/cli.js https://example.com --no-fetch
```

Zero runtime dependencies; Node.js ≥ 18. Keep it that way if you can.

For specialized, human, or continuous review of a real app, see
[MiniBazaar](https://minibazaar.app) instead of expanding this tool's scope.
