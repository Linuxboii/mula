"""Email-security posture checks (SPF, DMARC, DKIM, MTA-STS) built on the
minimal DNS client."""

from __future__ import annotations

from dataclasses import dataclass, field

from .dnsclient import DNSError, Resolver

# Selectors commonly used by mail providers, probed for DKIM.
COMMON_DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "dkim",
    "mail", "s1", "s2", "mandrill", "mailjet", "sendgrid", "zoho",
    "fm1", "fm2", "fm3", "protonmail", "pm", "mxvault", "everlytickey1",
]

# RFC 7208 caps SPF at 10 DNS-querying mechanisms.
SPF_LOOKUP_LIMIT = 10


@dataclass
class Check:
    name: str
    status: str  # "pass", "warn", "fail", "info"
    detail: str
    points: int = 0
    max_points: int = 0


@dataclass
class Report:
    domain: str
    checks: list[Check] = field(default_factory=list)
    score: int = 0
    max_score: int = 0

    @property
    def grade(self) -> str:
        if self.max_score == 0:
            return "F"
        pct = 100 * self.score / self.max_score
        for cutoff, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
            if pct >= cutoff:
                return letter
        return "F"


def _txt_records(resolver: Resolver, name: str) -> list[str]:
    try:
        msg = resolver.query(name, "TXT")
    except DNSError:
        return []
    return [rr.data for rr in msg.answers if rr.rtype == 16]


def _find_record(txts: list[str], prefix: str) -> str | None:
    for t in txts:
        if t.lower().startswith(prefix.lower()):
            return t
    return None


# --- SPF ----------------------------------------------------------------------

def count_spf_lookups(resolver: Resolver, domain: str, _seen: set | None = None,
                      _depth: int = 0) -> int:
    """Approximate the number of DNS-querying mechanisms an SPF record uses,
    following include:/redirect= recursively (bounded)."""
    if _seen is None:
        _seen = set()
    if domain in _seen or _depth > 10:
        return 0
    _seen.add(domain)

    record = _find_record(_txt_records(resolver, domain), "v=spf1")
    if not record:
        return 0

    total = 0
    for token in record.split()[1:]:
        tok = token.lstrip("+-~?")
        low = tok.lower()
        if low in ("a", "mx", "ptr", "exists") or low.startswith(("a:", "a/", "mx:", "mx/", "exists:", "ptr:")):
            total += 1
        elif low.startswith("include:"):
            total += 1
            total += count_spf_lookups(resolver, tok.split(":", 1)[1], _seen, _depth + 1)
        elif low.startswith("redirect="):
            total += 1
            total += count_spf_lookups(resolver, tok.split("=", 1)[1], _seen, _depth + 1)
    return total


def check_spf(resolver: Resolver, domain: str) -> Check:
    record = _find_record(_txt_records(resolver, domain), "v=spf1")
    if not record:
        return Check("SPF", "fail", "no v=spf1 TXT record published", 0, 25)

    all_qual = None
    for token in record.split():
        low = token.lower()
        if low.endswith("all") and low[:-3] in ("", "+", "-", "~", "?"):
            all_qual = low[:-3] or "+"

    lookups = count_spf_lookups(resolver, domain)
    over = lookups > SPF_LOOKUP_LIMIT

    if all_qual == "-":
        status, pts, mech = "pass", 25, "-all (hardfail)"
    elif all_qual == "~":
        status, pts, mech = "warn", 18, "~all (softfail)"
    elif all_qual == "?":
        status, pts, mech = "warn", 8, "?all (neutral)"
    elif all_qual == "+":
        status, pts, mech = "fail", 0, "+all (passes everything - dangerous)"
    else:
        status, pts, mech = "warn", 10, "no explicit 'all' mechanism"

    detail = f"{mech}; {lookups} DNS lookup(s)"
    if over:
        status = "fail" if status == "pass" else status
        detail += f" EXCEEDS the limit of {SPF_LOOKUP_LIMIT}"
        pts = max(0, pts - 10)
    return Check("SPF", status, detail, pts, 25)


# --- DMARC --------------------------------------------------------------------

def check_dmarc(resolver: Resolver, domain: str) -> Check:
    record = _find_record(_txt_records(resolver, f"_dmarc.{domain}"), "v=DMARC1")
    if not record:
        return Check("DMARC", "fail", "no _dmarc TXT record published", 0, 35)

    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            tags[k.strip().lower()] = v.strip()

    policy = tags.get("p", "none").lower()
    pct = tags.get("pct", "100")
    rua = "rua" in tags

    if policy == "reject":
        status, pts = "pass", 35
    elif policy == "quarantine":
        status, pts = "warn", 25
    else:
        status, pts = "warn", 10

    detail = f"p={policy}, pct={pct}" + (", aggregate reporting (rua) set" if rua else ", no rua")
    if rua and pts < 35:
        pts += 2
    return Check("DMARC", status, detail, min(pts, 35), 35)


# --- DKIM ---------------------------------------------------------------------

def check_dkim(resolver: Resolver, domain: str,
               selectors: list[str] | None = None) -> Check:
    selectors = selectors or COMMON_DKIM_SELECTORS
    found = []
    for sel in selectors:
        txts = _txt_records(resolver, f"{sel}._domainkey.{domain}")
        rec = _find_record(txts, "v=DKIM1") or _find_record(txts, "k=") \
            or _find_record(txts, "p=")
        if rec:
            found.append(sel)

    if found:
        return Check("DKIM", "pass",
                     f"selector(s) with a key: {', '.join(found)}",
                     20, 20)
    return Check("DKIM", "warn",
                 "no key found at common selectors (yours may use a custom one)",
                 5, 20)


# --- MTA-STS ------------------------------------------------------------------

def check_mta_sts(resolver: Resolver, domain: str) -> Check:
    record = _find_record(_txt_records(resolver, f"_mta-sts.{domain}"), "v=STSv1")
    if record:
        return Check("MTA-STS", "pass", f"policy advertised: {record}", 20, 20)
    return Check("MTA-STS", "warn", "no _mta-sts TXT record (optional but recommended)",
                 0, 20)


# --- Report -------------------------------------------------------------------

def evaluate(resolver: Resolver, domain: str,
             dkim_selectors: list[str] | None = None) -> Report:
    report = Report(domain=domain)
    report.checks = [
        check_spf(resolver, domain),
        check_dmarc(resolver, domain),
        check_dkim(resolver, domain, dkim_selectors),
        check_mta_sts(resolver, domain),
    ]
    report.score = sum(c.points for c in report.checks)
    report.max_score = sum(c.max_points for c in report.checks)
    return report
