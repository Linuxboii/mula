"""Command-line interface for radix-mula."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .dnsclient import TYPE_NAMES, TYPES, DNSError, Resolver
from .emailsec import evaluate

_STATUS_COLOR = {"pass": "32", "warn": "33", "fail": "31", "info": "90"}
_GRADE_COLOR = {"A": "32", "B": "32", "C": "33", "D": "33", "F": "31"}


def _use_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _c(text: str, code: str, enabled: bool) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if enabled else text


def cmd_dns(args) -> int:
    resolver = Resolver(args.server, timeout=args.timeout)
    types = [t.upper() for t in args.type] if args.type else ["A", "AAAA", "MX", "NS", "TXT"]
    for t in types:
        if t not in TYPES:
            print(f"error: unsupported type {t!r}; choose from {', '.join(TYPES)}",
                  file=sys.stderr)
            return 2

    results = []
    failed = False
    for t in types:
        try:
            msg = resolver.query(args.name, t)
        except (DNSError, OSError) as exc:
            results.append({"type": t, "error": str(exc), "records": []})
            failed = True
            continue
        records = [
            {"name": rr.name, "type": TYPE_NAMES.get(rr.rtype, str(rr.rtype)),
             "ttl": rr.ttl, "data": rr.data}
            for rr in msg.answers
        ]
        results.append({"type": t, "rcode": msg.rcode_name, "records": records})

    if args.json:
        json.dump({"name": args.name, "server": args.server, "results": results},
                  sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        color = _use_color(args.no_color)
        print(f"\n{_c(args.name, '1', color)}  (resolver {args.server})\n")
        print(f"  {'TYPE':<6} {'TTL':>7}  DATA")
        print(f"  {'-'*6} {'-'*7}  {'-'*40}")
        for res in results:
            if "error" in res:
                print(f"  {res['type']:<6} {'':>7}  {_c('error: ' + res['error'], '31', color)}")
                continue
            if not res["records"]:
                print(f"  {res['type']:<6} {'':>7}  {_c('(' + res['rcode'] + ', no records)', '90', color)}")
                continue
            for rec in res["records"]:
                print(f"  {rec['type']:<6} {rec['ttl']:>7}  {rec['data']}")
        print()
    return 1 if failed else 0


def cmd_email(args) -> int:
    resolver = Resolver(args.server, timeout=args.timeout)
    selectors = args.selector or None
    try:
        report = evaluate(resolver, args.domain, selectors)
    except (DNSError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        json.dump({
            "domain": report.domain,
            "grade": report.grade,
            "score": report.score,
            "max_score": report.max_score,
            "checks": [
                {"name": c.name, "status": c.status, "detail": c.detail,
                 "points": c.points, "max_points": c.max_points}
                for c in report.checks
            ],
        }, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        color = _use_color(args.no_color)
        g = report.grade
        print(f"\n{_c(report.domain, '1', color)}  email security grade: "
              f"{_c(g, _GRADE_COLOR[g], color)}  ({report.score}/{report.max_score})\n")
        print(f"  {'CHECK':<8} {'STATUS':<6} {'PTS':>5}  DETAIL")
        print(f"  {'-'*8} {'-'*6} {'-'*5}  {'-'*40}")
        for ch in report.checks:
            st = _c(f"{ch.status.upper():<6}", _STATUS_COLOR[ch.status], color)
            print(f"  {ch.name:<8} {st} {ch.points:>2}/{ch.max_points:<2}  {ch.detail}")
        print()
    return 0 if report.grade in ("A", "B") else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="radix-mula",
        description="DNS lookups and email-security (SPF/DMARC/DKIM/MTA-STS) recon.",
        epilog="Use only against domains you own or are authorized to assess.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp):
        sp.add_argument("-s", "--server", default="1.1.1.1",
                        help="recursive resolver IP (default 1.1.1.1)")
        sp.add_argument("--timeout", type=float, default=4.0, help="query timeout seconds")
        sp.add_argument("--json", action="store_true", help="emit JSON")
        sp.add_argument("--no-color", action="store_true", help="disable ANSI color")

    d = sub.add_parser("dns", help="query DNS records")
    d.add_argument("name", help="domain name to query")
    d.add_argument("-t", "--type", action="append",
                   help=f"record type, repeatable ({', '.join(TYPES)})")
    common(d)
    d.set_defaults(func=cmd_dns)

    e = sub.add_parser("email", help="graded SPF/DMARC/DKIM/MTA-STS report")
    e.add_argument("domain", help="domain to assess")
    e.add_argument("--selector", action="append",
                   help="DKIM selector to probe (repeatable; default: common list)")
    common(e)
    e.set_defaults(func=cmd_email)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
