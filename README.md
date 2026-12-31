# VoIP Call Analyzer

Python analyzer for Asterisk logs and CDR CSV files: SIP failure codes, reasons, answer rate and call duration.

Built as a practical network-engineering tool: small, dependency-free, readable, and suitable for a Linux server, home lab, cron job, or systemd timer.

## Features

- SIP response-code extraction from Asterisk-style logs
- Human-readable reasons for common 4xx/5xx/6xx failures
- Unique Call-ID counting and endpoint activity
- CDR CSV answer-rate, disposition and billable-duration summary
- Endpoint/source anonymization by default
- JSON console output and optional self-contained HTML report

## Requirements

- Python 3.10 or newer
- No third-party Python packages

## Quick start

```bash
python3 src/voip_call_analyzer.py examples/asterisk.log --html report.html
```

## Configuration

Start from the sanitized file in `examples/`. Replace example hostnames, addresses, users, and identifiers with your own environment. Real credentials do not belong in this repository.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Security considerations

Call logs and CDRs contain personal and operational data. Identifiers are hashed by default; use `--show-identifiers` only on trusted systems and never publish real logs.

## Project structure

```text
src/       application source
examples/  sanitized example input
tests/     unit tests
```

## Author

Mehdi Torkaman Pari — Network Engineer & Infrastructure Specialist.

- Website: https://mahditorkamanpari.ir
- GitHub: https://github.com/imlilmehdi

## License

Copyright © 2026 Mehdi Torkaman Pari. All rights reserved. See [LICENSE](LICENSE).
