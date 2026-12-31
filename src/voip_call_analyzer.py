#!/usr/bin/env python3
"""Analyze Asterisk logs and CDR CSV files for SIP/call failure patterns."""
from __future__ import annotations
import argparse, csv, hashlib, html, json, re
from collections import Counter
from pathlib import Path

SIP_RE = re.compile(r"\bSIP/2\.0\s+(\d{3})\b|\b(?:response|status)[=:\s]+(\d{3})\b", re.I)
CALL_RE = re.compile(r"\b(?:callid|call-id)[=:\s]+([^\s,;]+)", re.I)
EXT_RE = re.compile(r"\b(?:PJSIP|SIP)/([A-Za-z0-9_.-]+)", re.I)
REASONS = {"401":"authentication required","403":"forbidden","404":"not found","408":"request timeout","480":"temporarily unavailable","486":"busy here","487":"request terminated","488":"not acceptable here","500":"server internal error","502":"bad gateway","503":"service unavailable","603":"decline"}

def anonymize(value: str) -> str:
    return "id-" + hashlib.sha256(value.encode()).hexdigest()[:10]

def analyze_log(text: str, anonymized: bool = True) -> dict:
    codes, endpoints, calls = Counter(), Counter(), set()
    failures = []
    for number, line in enumerate(text.splitlines(), 1):
        match = SIP_RE.search(line)
        if match:
            code = match.group(1) or match.group(2); codes[code] += 1
            if int(code) >= 400: failures.append({"line": number, "code": code, "reason": REASONS.get(code, "SIP failure")})
        endpoint = EXT_RE.search(line)
        if endpoint: endpoints[anonymize(endpoint.group(1)) if anonymized else endpoint.group(1)] += 1
        call = CALL_RE.search(line)
        if call: calls.add(call.group(1))
    return {"lines": len(text.splitlines()), "unique_call_ids": len(calls), "sip_codes": dict(sorted(codes.items())),
            "failures": failures, "failure_reasons": dict(Counter(REASONS.get(c, "SIP failure") for c in codes.elements() if int(c) >= 400)),
            "endpoints": dict(endpoints.most_common())}

def analyze_cdr(path: Path, anonymized: bool = True) -> dict:
    with path.open(newline="", encoding="utf-8-sig") as handle: rows = list(csv.DictReader(handle))
    def field(row, *names):
        lower = {str(k).lower(): v for k, v in row.items()}
        return next((str(lower[n]).strip() for n in names if lower.get(n) not in (None, "")), "")
    dispositions, sources, durations, answered = Counter(), Counter(), [], 0
    for row in rows:
        disposition = field(row, "disposition", "status", "lastapp") or "UNKNOWN"; dispositions[disposition.upper()] += 1
        if disposition.upper() == "ANSWERED": answered += 1
        source = field(row, "src", "source", "caller", "clid")
        if source: sources[anonymize(source) if anonymized else source] += 1
        try: durations.append(float(field(row, "billsec", "duration", "seconds") or 0))
        except ValueError: pass
    return {"calls": len(rows), "answered": answered, "answer_rate_percent": round(answered * 100 / len(rows), 2) if rows else 0,
            "dispositions": dict(dispositions), "total_billable_seconds": sum(durations),
            "average_billable_seconds": round(sum(durations)/len(durations), 2) if durations else 0,
            "top_sources": dict(sources.most_common(10))}

def render_html(report: dict) -> str:
    body = html.escape(json.dumps(report, indent=2, ensure_ascii=False))
    return f"<!doctype html><html><head><meta charset='utf-8'><title>VoIP Call Analyzer</title><style>body{{font-family:system-ui;background:#07120f;color:#d7fff2;margin:2rem}}pre{{background:#0d1f1a;padding:1rem;overflow:auto;border-radius:12px}}</style></head><body><h1>VoIP Call Analyzer</h1><pre>{body}</pre></body></html>"

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Find SIP failures in Asterisk logs and summarize CDR CSV files")
    parser.add_argument("input", help="Asterisk log (.log/.txt) or CDR (.csv)")
    parser.add_argument("--html", help="optional HTML report path")
    parser.add_argument("--show-identifiers", action="store_true", help="disable default endpoint/source anonymization")
    args = parser.parse_args(argv); path = Path(args.input)
    report = analyze_cdr(path, not args.show_identifiers) if path.suffix.lower() == ".csv" else analyze_log(path.read_text(encoding="utf-8", errors="replace"), not args.show_identifiers)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.html: Path(args.html).write_text(render_html(report), encoding="utf-8")
    return 0

if __name__ == "__main__": raise SystemExit(main())
