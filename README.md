# radix-mula

DNS lookups and a graded email-security report, built on a DNS client written from scratch.

## The name

*radix* is Latin for "root". *mūla* (मूल) is Sanskrit for "root" or "foundation".
DNS is the root of nearly everything on the internet, and email trust (SPF,
DMARC, DKIM, MTA-STS) is all rooted in DNS records. radix-mula digs at the root.

## Features

- Hand-written DNS client over **UDP** with automatic **TCP fallback** on
  truncated replies. It doesn't use dnspython or any other third-party library
- Query **A, AAAA, MX, NS, TXT, CNAME, SOA, CAA** (and PTR)
- Full response parsing, including **name compression** pointers (with loop
  detection), multi-chunk TXT strings, SOA fields, CAA tags, and null MX
- **SPF**: finds `v=spf1`, reads the `all` qualifier (`-all` / `~all` / `?all` /
  `+all`), and counts DNS-querying mechanisms by following `include:` and
  `redirect=` recursively against the RFC 7208 limit of 10
- **DMARC**: policy (`p=none/quarantine/reject`), `pct`, aggregate reporting (`rua`)
- **DKIM**: probes about 20 common selectors (`google`, `selector1`, `k1`, ...) or your own
- **MTA-STS**: checks for a `_mta-sts` `v=STSv1` record
- **Graded report** (A-F, points per check), `--json`, and optional ANSI color
  (`--no-color`, honours `NO_COLOR`)

## Install

Requires Python 3.10+.

```sh
git clone https://github.com/Linuxboii/radix-mula
cd radix-mula
pip install .            # installs the `radix-mula` command
```

Or run from source:

```sh
python -m radix_mula --help
```

## Usage

### DNS records

```
$ radix-mula dns example.com -t A -t AAAA -t MX -t NS -t SOA -t CAA

example.com  (resolver 1.1.1.1)

  TYPE       TTL  DATA
  ------ -------  ----------------------------------------
  A          189  104.20.23.154
  A          189  172.66.147.243
  AAAA        49  2606:4700:99e5:72db:f2ca:0:ef6b:ff98
  MX         300  0 .
  NS       69604  hera.ns.cloudflare.com
  NS       69604  elliott.ns.cloudflare.com
  SOA       1800  elliott.ns.cloudflare.com dns.cloudflare.com 2421050422 10000 2400 604800 1800
  CAA             (NOERROR, no records)
```

With no `-t`, it queries A, AAAA, MX, NS and TXT. Use `-s 9.9.9.9` to pick a
different recursive resolver (default `1.1.1.1`).

### Email-security report

```
$ radix-mula email google.com

google.com  email security grade: C  (78/100)

  CHECK    STATUS   PTS  DETAIL
  -------- ------ -----  ----------------------------------------
  SPF      WARN   18/25  ~all (softfail); 1 DNS lookup(s)
  DMARC    PASS   35/35  p=reject, pct=100, aggregate reporting (rua) set
  DKIM     WARN    5/20  no key found at common selectors (yours may use a custom one)
  MTA-STS  PASS   20/20  policy advertised: v=STSv1; id=20210803T010101;
```

You can probe your own DKIM selectors:

```
$ radix-mula email yourdomain.com --selector mysel2024 --selector backup
```

### Scoring

| Check   | Max | Full marks for                       |
|---------|-----|--------------------------------------|
| SPF     | 25  | `-all`, within 10 lookups            |
| DMARC   | 35  | `p=reject`                           |
| DKIM    | 20  | a key at any probed selector         |
| MTA-STS | 20  | `_mta-sts` `v=STSv1` record present  |

The grade bands are A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, and F below that. The
`email` command exits `0` for A or B and `1` otherwise. The `dns` command exits
`1` if any query failed.

## Limitations

- DKIM can only be checked at selectors it knows or that you pass. A "not found"
  result doesn't prove DKIM is absent.
- MTA-STS is detected via DNS only. The HTTPS policy file is not fetched.

## Scope

Use only against domains you own or are authorized to assess. All queries are
ordinary public DNS lookups.

## Testing

```sh
python -m unittest
```

The packet encoder and decoder are tested against crafted bytes: compression
pointers, loops, truncation, and every supported record type. The email checks
run against a fake resolver, so the test suite doesn't touch the network.

## License

MIT - see [LICENSE](LICENSE).
