# secrets-entropy-guard

**Zero-dependency offline secret & high-entropy credential scanner with redacted reporting, SARIF output, and CI exit gates.**

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib)-126f66)
![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%20%7C%20JSON%20%7C%20MD-5646bc)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## Features

- **Provider signatures** — Detects AWS access keys, GitHub tokens, Google API keys, Stripe live/restricted keys, Slack tokens, PEM private key headers, DB connection URIs with credentials, and JWTs.
- **Shannon entropy analysis** — Catches unlabeled/custom high-entropy values assigned to secret-like variables (`api_key`, `secret`, `password`, `access_token`, etc.).
- **Safe redacted output** — Never prints raw leaked credentials in terminal, JSON, Markdown, or SARIF reports.
- **Inline allowlisting** — Suppress known false positives with `# seg:allow`.
- **CI/CD ready** — Supports `--fail-on {none,medium,high,critical}` and GitHub Code Scanning **SARIF 2.1.0** export.

## Quickstart

```sh
python secrets_guard.py .
python secrets_guard.py . --format markdown
python secrets_guard.py . --format sarif --fail-on high > results.sarif
python -m unittest discover -v
```

## License

[MIT](LICENSE) © 2026 Shadman Ahsan
