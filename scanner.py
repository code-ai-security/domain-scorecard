"""Domain security scanner. Python standard library only.

Default checks are non-intrusive: public data sources (DNS, certificate
transparency, Shodan InternetDB) plus the ordinary HTTPS requests and TLS
handshakes any browser would make. Deep checks (sensitive-path requests and
direct port connections) run only when a scan is explicitly marked as authorized.

A check that could not run is reported as "unknown". It never counts as a pass.
"""
import base64
import binascii
import concurrent.futures as cf
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings

USER_AGENT = "domain-scorecard/1.0 (self-hosted security rating)"
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")

FACTORS = {
    "network": ("Network & TLS", 20),
    "patching": ("Patching", 20),
    "web": ("Application security", 15),
    "email": ("Email security", 15),
    "dns": ("DNS health", 10),
    "reputation": ("IP & domain reputation", 10),
    "surface": ("Attack surface", 10),
}
DEDUCTION = {"critical": 40, "high": 20, "medium": 10, "low": 3, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

RISKY_PORTS = {
    21: ("FTP", "medium"), 23: ("Telnet", "high"), 135: ("MS-RPC", "high"),
    139: ("NetBIOS", "high"), 445: ("SMB", "critical"), 1433: ("MS SQL", "high"),
    1521: ("Oracle DB", "high"), 2375: ("Docker API", "critical"),
    3306: ("MySQL", "high"), 3389: ("RDP", "high"), 5432: ("PostgreSQL", "high"),
    5900: ("VNC", "high"), 5985: ("WinRM", "high"), 6379: ("Redis", "critical"),
    9200: ("Elasticsearch", "critical"), 11211: ("Memcached", "high"),
    27017: ("MongoDB", "critical"),
}
SENSITIVE_LABELS = {
    "admin", "administrator", "backup", "beta", "confluence", "demo", "dev",
    "develop", "development", "git", "gitlab", "grafana", "internal", "intranet",
    "jenkins", "jira", "kibana", "old", "phpmyadmin", "preprod", "qa", "sandbox",
    "stage", "staging", "test", "testing", "uat",
}
DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2",
    "dkim", "mail", "smtp", "mandrill", "mxvault", "zoho", "protonmail", "sendgrid",
]
BAD_TAGS = {"compromised", "malware", "c2", "botnet", "doublepulsar"}
SHARED_CPE = ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva")
MAX_SUBDOMAINS = 500
MAX_IPS = 100
MAX_CVE_LOOKUPS = 300
MAX_HOST_CHECKS = 50


class ScanError(Exception):
    """The scan cannot produce a result at all."""


class LookupFailed(Exception):
    """A single data source or lookup failed."""


class BlockedTarget(Exception):
    """A hostname resolved to a non-public address, so it must not be contacted."""


def normalize_domain(raw):
    """Turn user input (URL, host, host:port) into a bare domain, or None if invalid."""
    value = (raw or "").strip().strip("\"'").lower()
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value)
    value = value.split("/")[0].split("?")[0].split("#")[0].split("@")[-1]
    value = value.split(":")[0].rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if value.startswith("www."):
        value = value[4:]
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return value if DOMAIN_RE.match(value) else None


# ---------------------------------------------------------------- scoring

def grade_for(score):
    if score is None:
        return None
    for floor, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= floor:
            return letter
    return "F"


# (factor, check) pairs — and check prefixes — that indicate compromise or an active path to it.
COMPROMISE_CHECKS = {
    ("reputation", "tags"),        # malware / C2 / botnet / compromised host tags
    ("reputation", "blocklist"),   # spam blocklists
    ("reputation", "malware"),     # Cloudflare malware-domain feed
    ("reputation", "threat"),      # malware-domain threat feed
    ("surface", "dangling"),       # dangling CNAME → subdomain takeover
    ("surface", "sensitive"),      # exposed admin / non-production hosts
    ("surface", "private-ip"),     # internal IPs leaked in public DNS
    ("network", "ports"),          # risky services exposed to the internet
    ("patching", "cves"),          # Shodan-reported known CVEs
    ("patching", "eol"),           # end-of-life software
}


def _is_compromise_check(f):
    key = (f["factor"], f["check"])
    return key in COMPROMISE_CHECKS or f["check"].startswith(("cve-", "kev-"))


# ---------------------------------------------------------------- M&A due-diligence module
LOOKALIKE_TLDS = ["com", "net", "org", "io", "co", "health", "app", "us", "info", "online", "site", "inc"]
HOMOGLYPHS = {"l": ["i", "1"], "i": ["l", "1"], "o": ["0"], "m": ["rn"], "e": ["3"], "s": ["5"], "n": ["m"]}
LOOKALIKE_AFFIXES = ["inc", "portal", "app", "secure", "login", "health", "hq"]
LOOKALIKE_PREFIXES = ["get", "my", "secure", "login", "app"]


def _a_records(name):
    try:
        return {ip for ip in dns_query(name, "A").of_type(DNS_TYPES["A"])}
    except (LookupFailed, Exception):  # noqa: BLE001 — NXDOMAIN / resolver error → treat as unresolved
        return set()


def typosquats(domain):
    """Generate common lookalike/typosquat variants of a domain (bounded, deterministic)."""
    parts = domain.split(".")
    sld, tld = parts[0], ".".join(parts[1:])
    base_tld = parts[-1]
    out = set()
    for t in LOOKALIKE_TLDS:                                    # TLD swaps
        if t != tld:
            out.add(f"{sld}.{t}")
    for i in range(len(sld)):                                  # omission
        out.add(sld[:i] + sld[i + 1:] + "." + tld)
    for i in range(len(sld)):                                  # duplication
        out.add(sld[:i + 1] + sld[i] + sld[i + 1:] + "." + tld)
    for i in range(len(sld) - 1):                              # adjacent transposition
        out.add(sld[:i] + sld[i + 1] + sld[i] + sld[i + 2:] + "." + tld)
    for i, ch in enumerate(sld):                               # homoglyph single-substitution
        for rep in HOMOGLYPHS.get(ch, []):
            out.add(sld[:i] + rep + sld[i + 1:] + "." + tld)
    for suf in LOOKALIKE_AFFIXES:                              # additions
        if suf not in sld:
            out.add(f"{sld}-{suf}.{base_tld}")
            out.add(f"{sld}{suf}.{base_tld}")
    for pre in LOOKALIKE_PREFIXES:
        out.add(f"{pre}-{sld}.{base_tld}")
    out.discard(domain)
    return sorted(c for c in out if DOMAIN_RE.match(c))[:60]


def check_lookalikes(domain, report):
    """Lookalike/typosquat exposure: which variants are registered elsewhere (impersonation/phishing
    risk) vs. unregistered (defensive-registration gap). Domains sharing this domain's own IPs are
    treated as owned and skipped. Passive DNS only."""
    apex = _a_records(domain)
    cands = typosquats(domain)
    registered, available = [], []

    def probe(name):
        return name, _a_records(name)
    with cf.ThreadPoolExecutor(max_workers=10) as pool:
        for name, ips in pool.map(probe, cands):
            if not ips:
                available.append(name)
            elif not (ips & apex):                             # resolves, but not to our own infra
                registered.append(f"{name} → {', '.join(sorted(ips))}")
    if registered:
        report.note("surface", "mna-lookalike-registered",
                    f"{len(registered)} lookalike domain(s) registered to someone else",
                    "Verify ownership. Any not owned by the company are live impersonation / phishing infrastructure.",
                    affected=[asset(r) for r in registered[:40]])
    else:
        report.passed("surface", "mna-lookalike-registered", "No lookalike domains registered outside the company's own infrastructure")
    if available:
        report.note("surface", "mna-lookalike-available",
                    f"{len(available)} lookalike domain(s) are unregistered (defensive-registration gap)",
                    "An attacker could register these for phishing. Consider defensive registration of the closest ones.",
                    affected=[asset(a) for a in available[:40]])


def check_exposure(domain, report):
    """Public code/secret exposure: whether an obvious GitHub org exists and has public repos (review
    for leaked code/secrets). Optional code search if GITHUB_TOKEN is set. Passive."""
    org = domain.split(".")[0]
    try:
        status, data = http_json(f"https://api.github.com/orgs/{org}", timeout=12)
    except LookupFailed:
        return
    if status == 200 and isinstance(data, dict):
        repos = data.get("public_repos", 0)
        if repos:
            report.note("reputation", "mna-gh-org", f"Public GitHub org '{org}' has {repos} public repo(s)",
                        "Review public repositories for leaked code, credentials or internal references.",
                        affected=[link(data.get("html_url", f"https://github.com/{org}"), f"github.com/{org}")])
        else:
            report.passed("reputation", "mna-gh-org", f"GitHub org '{org}' exists but has no public repositories")
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        try:
            status, data = http_json(f"https://api.github.com/search/code?q=%22{domain}%22&per_page=10",
                                     {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}, timeout=15)
            hits = (data or {}).get("items", []) if status == 200 else []
            if hits:
                report.note("reputation", "mna-gh-code", f"{(data or {}).get('total_count', len(hits))} public code result(s) mention '{domain}'",
                            "Review for leaked credentials, internal hostnames or source.",
                            affected=[link(h.get("html_url"), h.get("repository", {}).get("full_name", "repo")) for h in hits[:15]])
            else:
                report.passed("reputation", "mna-gh-code", f"No public code results mention '{domain}'")
        except LookupFailed:
            pass


def ma_assessment(findings):
    """M&A due-diligence rollup: brand/lookalike exposure, public code exposure, and email
    spoofability — the externally-visible items a deal team cares about."""
    items = [f for f in findings if f["check"].startswith("mna-")]
    # email spoofability: surface the DMARC enforcement level for the deal team
    dmarc = next((f for f in findings if f["check"] == "dmarc"), None)
    enforce = None
    if dmarc:
        at_reject = "p=reject" in (dmarc.get("detail", "").lower())
        enforce = {"title": "Email spoofing: DMARC at p=reject" if at_reject else
                   ("Email spoofing: DMARC not at p=reject" if dmarc["status"] == "pass" else dmarc["title"]),
                   "status": "pass" if at_reject else ("note" if dmarc["status"] == "pass" else "fail"),
                   "factor_name": "Email security"}
    attention = [f for f in items if f["check"] in ("mna-lookalike-registered", "mna-gh-org", "mna-gh-code") and f["status"] == "info"]
    gaps = [f for f in items if f["check"] == "mna-lookalike-available" and f["status"] == "info"]
    if attention:
        verdict = f"{len(attention)} external exposure item(s) for the deal team to review (impersonation / public code)."
    elif enforce and enforce["status"] != "pass":
        verdict = "Low external exposure; tighten email spoofing protection (DMARC not at reject)."
    else:
        verdict = "Low external exposure: no lookalike impersonation, public code, or email-spoofing gaps found."
    summary = [{"title": f["title"], "status": f["status"], "factor_name": FACTORS[f["factor"]][0],
                "affected": len(f.get("affected") or [])} for f in items]
    if enforce:
        summary.insert(0, {"title": enforce["title"], "status": enforce["status"],
                           "factor_name": enforce["factor_name"], "affected": 0})
    return {"verdict": verdict, "attention": len(attention), "gaps": len(gaps), "indicators": summary}


def compromise_assessment(findings):
    """Roll the compromise-relevant checks into one verdict: active indicators (failed), items to
    verify (known-exploited CVEs we couldn't version-match, or checks that couldn't run), and the
    clean passes. Everything here is from online/OSINT + light reads — not an exploitation test."""
    indicators = [f for f in findings if _is_compromise_check(f)]
    failed = [f for f in indicators if f["status"] == "fail"]
    verify = [f for f in indicators if f["status"] in ("unknown",)] + \
             [f for f in indicators if f["status"] == "pass" and f["check"].startswith("kev-")]
    if failed:
        status = "indicators"
        verdict = f"{len(failed)} compromise indicator(s) / high-risk exposure(s) found — investigate."
    elif verify:
        status = "verify"
        verdict = "No active compromise indicators found; some known-exploited CVEs couldn't be version-matched — verify patch levels."
    else:
        status = "clean"
        verdict = "No indicators of compromise found in online/OSINT data."
    summary = [{"title": f["title"], "status": f["status"], "severity": f["severity"],
                "factor": f["factor"], "factor_name": FACTORS[f["factor"]][0],
                "affected": len(f.get("affected") or [])}
               for f in sorted(indicators, key=lambda x: (0 if x["status"] == "fail" else 1,
                                                           SEVERITY_ORDER[x["severity"]]))]
    return {"status": status, "verdict": verdict, "failed": len(failed),
            "verify": len(verify), "checked": len(indicators), "indicators": summary}


def compute_scores(findings):
    """Each factor starts at 100 and loses points per failed check.

    A factor with only unknown results has no score and is left out of the
    weighted average. Any critical finding caps the total at 69, any high at 89,
    so a serious problem can't be averaged away. Below 40% coverage no grade is given.
    """
    factors = {}
    for key, (name, weight) in FACTORS.items():
        rows = [f for f in findings if f["factor"] == key]
        scored = [f for f in rows if f["status"] in ("pass", "fail")]
        lost = sum(DEDUCTION[f["severity"]] for f in rows if f["status"] == "fail")
        score = max(0, 100 - lost) if scored else None
        factors[key] = {
            "name": name, "weight": weight, "score": score, "grade": grade_for(score),
            "failed": sum(f["status"] == "fail" for f in rows),
            "passed": sum(f["status"] == "pass" for f in rows),
            "unknown": sum(f["status"] == "unknown" for f in rows),
        }
    known = [f for f in factors.values() if f["score"] is not None]
    coverage = sum(f["weight"] for f in known)
    if coverage < 40:
        return {"score": None, "grade": None, "coverage": coverage, "factors": factors}
    total = round(sum(f["score"] * f["weight"] for f in known) / coverage)
    failed = [f for f in findings if f["status"] == "fail"]
    if any(f["severity"] == "critical" for f in failed):
        total = min(total, 69)
    elif any(f["severity"] == "high" for f in failed):
        total = min(total, 89)
    return {"score": total, "grade": grade_for(total), "coverage": coverage, "factors": factors}


def asset(label, url=None):
    return {"label": label, "url": url}


def link(url, suffix=""):
    return asset(f"{url} — {suffix}" if suffix else url, url)


class Report:
    """Findings with the same check and outcome merge, collecting every affected asset."""

    def __init__(self):
        self.findings = []
        self._lock = threading.Lock()

    def add(self, factor, check, title, status, severity="info", detail="", fix="", affected=None):
        severity = severity if status == "fail" else "info"
        affected = [(link(a) if a.startswith("http") else asset(a)) if isinstance(a, str) else a for a in affected or []]
        with self._lock:
            for existing in self.findings:
                if (existing["factor"], existing["check"], existing["title"], existing["status"],
                        existing["severity"]) == (factor, check, title, status, severity):
                    known = {a["label"] for a in existing["affected"]}
                    existing["affected"].extend(a for a in affected if a["label"] not in known)
                    return
            self.findings.append({
                "factor": factor, "check": check, "title": title, "status": status, "severity": severity,
                "detail": detail, "fix": fix, "affected": affected,
            })

    def passed(self, factor, check, title, detail="", affected=None):
        self.add(factor, check, title, "pass", detail=detail, affected=affected)

    def failed(self, factor, check, title, severity, detail="", fix="", affected=None):
        self.add(factor, check, title, "fail", severity, detail, fix, affected)

    def unknown(self, factor, check, title, detail=""):
        self.add(factor, check, title, "unknown", detail=detail)

    def note(self, factor, check, title, detail="", affected=None):
        self.add(factor, check, title, "info", detail=detail, affected=affected)


class SubdomainReport:
    """For extra hosts: keep real results, but an unreachable subdomain isn't worth reporting."""

    def __init__(self, report):
        self.passed, self.failed = report.passed, report.failed

    def unknown(self, *args, **kwargs):
        pass

    def note(self, *args, **kwargs):
        pass


# ---------------------------------------------------------------- network helpers

def http_json(url, headers=None, timeout=15, max_bytes=40_000_000):
    """GET JSON from a fixed public API. Returns (status, parsed); 404 gives (404, None)."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read(max_bytes))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return 404, None
        raise LookupFailed(f"HTTP {exc.code} from {urllib.parse.urlsplit(url).hostname}") from exc
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise LookupFailed(f"{urllib.parse.urlsplit(url).hostname}: {exc}") from exc


class DnsAnswer:
    def __init__(self, data):
        self.status = data.get("Status", 2)
        self.ad = bool(data.get("AD"))
        self.records = [(r.get("type"), r.get("data", "")) for r in data.get("Answer", []) or []]

    def of_type(self, rtype):
        return [value for kind, value in self.records if kind == rtype]


DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "DS": 43, "CAA": 257}
RESOLVERS = ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve")


def dns_query(name, rtype, resolvers=RESOLVERS):
    """DNS over HTTPS with fallback. Raises LookupFailed if no resolver gives a usable answer."""
    params = urllib.parse.urlencode({"name": name, "type": rtype})
    last = "no resolver answered"
    for base in resolvers:
        try:
            _, data = http_json(f"{base}?{params}", {"Accept": "application/dns-json"}, timeout=10)
        except LookupFailed as exc:
            last = str(exc)
            continue
        if data is None:
            continue
        answer = DnsAnswer(data)
        if answer.status in (0, 3):
            return answer
        last = f"DNS status {answer.status} for {name} {rtype}"
    raise LookupFailed(last)


def txt_values(answer):
    values = []
    for raw in answer.of_type(DNS_TYPES["TXT"]):
        parts = re.findall(r'"((?:[^"\\]|\\.)*)"', raw)
        values.append("".join(parts) if parts else raw)
    return values


def public_addresses(host):
    """Resolve a host for direct contact. Refuses any non-public address, which
    stops a scanned domain or redirect from steering this app at the local network."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise LookupFailed(f"cannot resolve {host}: {exc}") from exc
    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    bad = [a for a in addresses if not ipaddress.ip_address(a).is_global]
    if bad or not addresses:
        raise BlockedTarget(f"{host} resolves to non-public address {', '.join(bad)}")
    return addresses


def open_socket(host, port, timeout):
    last = None
    for address in public_addresses(host):
        try:
            return socket.create_connection((address, port), timeout=timeout)
        except OSError as exc:
            last = exc
    raise last or OSError("no address")


def insecure_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


class Page:
    def __init__(self, url, status, headers, body):
        self.url, self.status, self.body = url, status, body
        self.header_list = [(k.lower(), v) for k, v in headers]
        self.headers = {}
        for key, value in self.header_list:
            self.headers.setdefault(key, value)

    def all(self, name):
        return [v for k, v in self.header_list if k == name]


def fetch(url, max_bytes=65536, timeout=10):
    """One HTTP(S) GET with no redirect following, connecting only to a vetted public IP."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname
    secure = parts.scheme == "https"
    port = parts.port or (443 if secure else 80)
    sock = open_socket(host, port, timeout)
    try:
        if secure:
            sock = insecure_context().wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPSConnection(host, port, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        response = conn.getresponse()
        return Page(url, response.status, response.getheaders(), response.read(max_bytes))
    finally:
        sock.close()


def follow(url, hops=6):
    """Follow redirects manually so each hop's target is vetted. Returns the visited pages."""
    chain = []
    for _ in range(hops):
        page = fetch(url)
        chain.append(page)
        location = page.headers.get("location")
        if page.status not in (301, 302, 303, 307, 308) or not location:
            return chain
        url = urllib.parse.urljoin(url, location)
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            return chain
    return chain


# ---------------------------------------------------------------- DNS checks

def check_dns(domain, report):
    ns = dns_query(domain, "NS").of_type(DNS_TYPES["NS"])
    if not ns:
        # A registered domain without NS wouldn't resolve, so this is a subdomain using its parent's DNS.
        report.note("dns", "ns", "Uses its parent domain's nameservers")
    elif len(ns) < 2:
        report.failed("dns", "ns", "Only one nameserver", "medium", ns[0],
                      "Publish at least two nameservers, ideally on separate networks.")
    else:
        report.passed("dns", "ns", f"{len(ns)} nameservers", ", ".join(sorted(ns)[:6]))

    # A subdomain in a signed zone has no DS of its own, so also accept a validated answer.
    if dns_query(domain, "DS").of_type(DNS_TYPES["DS"]) or dns_query(domain, "SOA").ad:
        report.passed("dns", "dnssec", "DNSSEC is enabled")
    else:
        report.failed("dns", "dnssec", "DNSSEC is not enabled", "low",
                      "No DS record, so DNS answers for this domain can't be authenticated.",
                      "Enable DNSSEC at your DNS provider and publish the DS record at your registrar.")

    # CAA is inherited (RFC 8659): the closest record walking up the tree applies.
    labels = domain.split(".")
    caa_owner = next((".".join(labels[i:]) for i in range(len(labels) - 1)
                      if dns_query(".".join(labels[i:]), "CAA").of_type(DNS_TYPES["CAA"])), None)
    if caa_owner:
        report.passed("dns", "caa", "CAA restricts certificate issuers", f"Record at {caa_owner}")
    else:
        report.failed("dns", "caa", "No CAA record", "low",
                      "Any public certificate authority may issue certificates for this domain.",
                      'Add a CAA record, for example: 0 issue "letsencrypt.org".')


# ---------------------------------------------------------------- email checks

def spf_lookup_count(record, depth=0, seen=None):
    """Count DNS-querying SPF terms recursively. RFC 7208 allows at most 10."""
    seen = seen if seen is not None else set()
    count = 0
    for term in record.split()[1:]:
        term = term.lstrip("+-~?").lower()
        name = term.split(":", 1)[0].split("=", 1)[0].split("/", 1)[0]
        if name in ("a", "mx", "ptr", "exists"):
            count += 1
        elif name in ("include", "redirect"):
            count += 1
            target = re.split(r"[:=]", term, maxsplit=1)[-1]
            if depth < 6 and target not in seen and "%" not in target:
                seen.add(target)
                try:
                    for value in txt_values(dns_query(target, "TXT")):
                        if value.lower().startswith("v=spf1"):
                            count += spf_lookup_count(value, depth + 1, seen)
                except LookupFailed:
                    pass
    return count


def evaluate_spf(txts, has_mail, report, lookups=None):
    records = [t for t in txts if t.lower().startswith("v=spf1")]
    if not records:
        report.failed("email", "spf", "No SPF record", "high" if has_mail else "medium",
                      "Anyone can send mail claiming to be this domain and SPF won't object.",
                      'Publish an SPF record. If the domain sends no mail, use "v=spf1 -all".')
        return
    if len(records) > 1:
        report.failed("email", "spf", "Multiple SPF records", "high",
                      "More than one SPF record makes SPF evaluate to a permanent error.",
                      "Merge them into a single TXT record.")
        return
    record = records[0]
    lowered = record.lower()
    if "+all" in lowered or re.search(r"\sall\b", lowered):
        report.failed("email", "spf", "SPF allows any sender (+all)", "high", record,
                      "Replace +all with -all or ~all.")
    elif "?all" in lowered:
        report.failed("email", "spf", "SPF is neutral (?all)", "medium", record,
                      "Replace ?all with -all or ~all.")
    elif "-all" in lowered or "~all" in lowered or "redirect=" in lowered:
        report.passed("email", "spf", "SPF record is enforcing", record)
    else:
        report.failed("email", "spf", "SPF has no 'all' policy", "medium", record,
                      "End the record with -all or ~all.")
    if lookups is not None and lookups > 10:
        report.failed("email", "spf-lookups", f"SPF needs {lookups} DNS lookups (limit is 10)", "medium",
                      "Receivers may treat SPF as a permanent error, so legitimate mail can fail.",
                      "Remove unused includes or flatten the record.")


def parse_tags(record):
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags


def evaluate_dmarc(txts, report, inherited_from=None):
    records = [t for t in txts if t.lower().startswith("v=dmarc1")]
    if not records:
        report.failed("email", "dmarc", "No DMARC record", "high",
                      "Spoofed mail using this domain isn't rejected, and you get no reports about it.",
                      'Publish _dmarc TXT "v=DMARC1; p=none; rua=mailto:you@yourdomain", then move to quarantine or reject.')
        return
    if len(records) > 1:
        report.failed("email", "dmarc", "Multiple DMARC records", "high",
                      "Receivers ignore DMARC when more than one record exists.",
                      "Keep one _dmarc TXT record.")
        return
    tags = parse_tags(records[0])
    policy = tags.get("p", "").lower()
    source = f" (inherited from {inherited_from})" if inherited_from else ""
    if policy == "none":
        report.failed("email", "dmarc", "DMARC is monitor-only (p=none)", "medium", records[0] + source,
                      "Review reports, then move to p=quarantine and p=reject.")
    elif policy in ("quarantine", "reject"):
        report.passed("email", "dmarc", f"DMARC is enforcing (p={policy})", records[0] + source)
    else:
        report.failed("email", "dmarc", "DMARC policy is invalid", "high", records[0] + source,
                      "Set p=quarantine or p=reject.")
    if policy in ("quarantine", "reject") and tags.get("pct", "100") != "100":
        report.failed("email", "dmarc-pct", f"DMARC applies to only {tags['pct']}% of mail", "low", "",
                      "Raise pct to 100.")
    if policy in ("quarantine", "reject") and tags.get("sp", "").lower() == "none":
        report.failed("email", "dmarc-sp", "DMARC does not protect subdomains (sp=none)", "low", "",
                      "Remove sp=none or set it to quarantine or reject.")
    if "rua" not in tags:
        report.failed("email", "dmarc-rua", "DMARC has no aggregate report address", "low",
                      "Without reports you can't see who is sending as this domain.",
                      "Add rua=mailto:address to the record.")


def check_dkim(domain, report):
    def probe(selector):
        try:
            return selector, txt_values(dns_query(f"{selector}._domainkey.{domain}", "TXT"))
        except LookupFailed:
            return selector, []

    with cf.ThreadPoolExecutor(8) as pool:
        results = list(pool.map(probe, DKIM_SELECTORS))
    found = []
    weak = []
    for selector, values in results:
        for value in values:
            tags = parse_tags(value)
            if "p" not in tags:
                continue
            found.append(selector)
            try:
                if tags["p"] and len(base64.b64decode(tags["p"] + "==")) < 200:
                    weak.append(selector)
            except (binascii.Error, ValueError):
                pass
    if weak:
        report.failed("email", "dkim", "DKIM key is 1024-bit or shorter", "low",
                      "These keys are short enough to be weak against forgery.", "Rotate to a 2048-bit key.",
                      [f"{s}._domainkey.{domain} (TXT record)" for s in sorted(set(weak))])
    elif found:
        report.passed("email", "dkim", "DKIM key found", f"Selectors: {', '.join(sorted(set(found)))}")
    else:
        report.unknown("email", "dkim", "DKIM could not be confirmed",
                       "No key at the common selector names. Selector names are private to each "
                       "sender, so this does not prove DKIM is missing.")


def check_email(domain, report):
    mx_answer = dns_query(domain, "MX")
    mx = sorted(v.split()[-1].rstrip(".") for v in mx_answer.of_type(DNS_TYPES["MX"]))
    null_mx = mx == [""] or mx == ["."]
    has_mail = bool(mx) and not null_mx
    report.note("email", "mx", f"{len(mx)} mail server(s)" if has_mail else "Domain does not receive mail",
                ", ".join(mx[:8]))

    txts = txt_values(dns_query(domain, "TXT"))
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    evaluate_spf(txts, has_mail, report, spf_lookup_count(spf[0]) if len(spf) == 1 else None)

    dmarc_txts = txt_values(dns_query(f"_dmarc.{domain}", "TXT"))
    inherited = None
    labels = domain.split(".")
    for index in range(1, len(labels) - 1):
        if any(t.lower().startswith("v=dmarc1") for t in dmarc_txts):
            break
        parent = ".".join(labels[index:])
        dmarc_txts = txt_values(dns_query(f"_dmarc.{parent}", "TXT"))
        inherited = parent
    evaluate_dmarc(dmarc_txts, report, inherited)

    check_dkim(domain, report)

    if has_mail:
        if any(t.lower().startswith("v=stsv1") for t in txt_values(dns_query(f"_mta-sts.{domain}", "TXT"))):
            report.passed("email", "mta-sts", "MTA-STS is published")
        else:
            report.failed("email", "mta-sts", "No MTA-STS policy", "low",
                          "Inbound mail encryption can be downgraded by a network attacker.",
                          "Publish an MTA-STS policy and DNS record.")
    return mx if has_mail else []


# ---------------------------------------------------------------- TLS checks

def tls_probe(host, version):
    """Does the server accept this TLS version? True, False, or None if undetermined."""
    context = insecure_context()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            context.set_ciphers("ALL:@SECLEVEL=0")
            context.minimum_version = version
            context.maximum_version = version
        except (ValueError, ssl.SSLError):
            return None
    try:
        with open_socket(host, 443, 8) as sock:
            with context.wrap_socket(sock, server_hostname=host):
                return True
    except ssl.SSLError:
        return False
    except OSError:
        return None


def weak_cipher_accepted(host):
    context = insecure_context()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            context.set_ciphers("3DES:RC4:DES:EXP:NULL:aNULL:eNULL:@SECLEVEL=0")
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.maximum_version = ssl.TLSVersion.TLSv1_2
        except (ValueError, ssl.SSLError):
            return None, ""
    try:
        with open_socket(host, 443, 8) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return True, tls.cipher()[0]
    except ssl.SSLError:
        return False, ""
    except OSError:
        return None, ""


def evaluate_certificate(host, not_after_ts, issuer, report, now=None):
    days = int((not_after_ts - (now or time.time())) / 86400)
    target = [link(f"https://{host}/", f"issuer: {issuer}")]
    if days < 0:
        report.failed("network", "cert", "Certificate has expired", "high", "Browsers will show a security warning.",
                      "Renew the certificate and automate renewal.", target)
    elif days < 14:
        report.failed("network", "cert", f"Certificate expires in {days} days", "high", "",
                      "Renew now and automate renewal.", target)
    elif days < 30:
        report.failed("network", "cert", f"Certificate expires in {days} days", "medium", "",
                      "Renew soon and automate renewal.", target)
    else:
        report.passed("network", "cert", "Certificate is valid and not expiring soon", affected=[
            link(f"https://{host}/", f"{days} days left, issuer: {issuer}")])


# ---------------------------------------------------------------- post-quantum (PQC) readiness
PQC_GROUPS = {0x11EC: "X25519MLKEM768", 0x6399: "X25519Kyber768Draft00",
              0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
CLASSIC_GROUPS = {0x001d: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1"}


def _u16(n):
    return bytes([(n >> 8) & 0xff, n & 0xff])


def _pqc_client_hello(host):
    """A TLS 1.3 ClientHello with an EMPTY key_share, so the server replies with a
    HelloRetryRequest naming its single most-preferred supported group — revealing whether it
    prefers an ML-KEM hybrid, with no key generation needed."""
    groups = [0x11EC, 0x6399, 0x11EB, 0x11ED, 0x001d, 0x0017, 0x0018]
    exts = b"\x00\x2b" + _u16(3) + b"\x02\x03\x04"                     # supported_versions: TLS1.3
    gl = b"".join(_u16(g) for g in groups)
    exts += b"\x00\x0a" + _u16(len(gl) + 2) + _u16(len(gl)) + gl        # supported_groups
    sa = b"\x04\x03\x05\x03\x06\x03\x08\x04\x08\x05\x08\x06\x04\x01\x05\x01\x06\x01"
    exts += b"\x00\x0d" + _u16(len(sa) + 2) + _u16(len(sa)) + sa        # signature_algorithms
    exts += b"\x00\x33" + _u16(2) + _u16(0)                            # key_share: empty → force HRR
    h = host.encode("idna") if host else b""
    sni = _u16(len(h) + 3) + b"\x00" + _u16(len(h)) + h
    exts += b"\x00\x00" + _u16(len(sni)) + sni                        # server_name
    import os as _os
    body = (b"\x03\x03" + _os.urandom(32) + b"\x20" + _os.urandom(32) + _u16(6)
            + b"\x13\x01\x13\x02\x13\x03" + b"\x01\x00" + _u16(len(exts)) + exts)
    hs = b"\x01" + bytes([(len(body) >> 16) & 0xff, (len(body) >> 8) & 0xff, len(body) & 0xff]) + body
    return b"\x16\x03\x01" + _u16(len(hs)) + hs


def _pqc_selected_group(server_hello_body):
    """Read the selected group from a ServerHello/HelloRetryRequest key_share extension."""
    try:
        p = 4 + 2 + 32                                                # hs header + version + random
        p += 1 + server_hello_body[p]                                 # session id
        p += 2 + 1                                                    # cipher suite + compression
        ext_len = (server_hello_body[p] << 8) | server_hello_body[p + 1]
        p += 2
        end = min(len(server_hello_body), p + ext_len)
        while p + 4 <= end:
            et = (server_hello_body[p] << 8) | server_hello_body[p + 1]
            el = (server_hello_body[p + 2] << 8) | server_hello_body[p + 3]
            p += 4
            if et == 0x33 and el >= 2:                                # key_share: HRR carries the group
                return (server_hello_body[p] << 8) | server_hello_body[p + 1]
            p += el
    except (IndexError, ValueError):
        return None
    return None


def check_pqc(host, report):
    """Post-quantum readiness: does the server support/prefer a quantum-resistant (ML-KEM hybrid)
    TLS 1.3 key exchange? Informational hygiene check — 'not yet' is common and expected."""
    try:
        sock = open_socket(host, 443, 10)
    except (OSError, BlockedTarget, LookupFailed, ValueError) as exc:
        report.unknown("network", "pqc", "Post-quantum readiness not assessed", f"{host}:443 — {exc}")
        return
    try:
        sock.sendall(_pqc_client_hello(host))
        header = b""
        while len(header) < 5:
            chunk = sock.recv(5 - len(header))
            if not chunk:
                break
            header += chunk
        if len(header) < 5 or header[0] == 0x15:                      # alert → no TLS1.3 / rejected
            report.unknown("network", "pqc", "Post-quantum readiness not assessed",
                           f"{host}: no TLS 1.3 HelloRetryRequest (server does not support TLS 1.3 as offered)")
            return
        length = (header[3] << 8) | header[4]
        body = b""
        while len(body) < length:
            chunk = sock.recv(length - len(body))
            if not chunk:
                break
            body += chunk
    except OSError as exc:
        report.unknown("network", "pqc", "Post-quantum readiness not assessed", f"{host}: {exc}")
        return
    finally:
        sock.close()
    group = _pqc_selected_group(body) if body[:1] == b"\x02" else None
    url = f"https://{host}/"
    if group in PQC_GROUPS:
        report.passed("network", "pqc", f"Post-quantum key exchange supported ({PQC_GROUPS[group]})",
                      affected=[link(url, PQC_GROUPS[group])])
    elif group in CLASSIC_GROUPS:
        report.failed("network", "pqc", "No post-quantum key exchange (classical only)", "low",
                      "The server prefers a classical key exchange, so traffic captured today could be "
                      "decrypted by a future quantum computer ('harvest now, decrypt later').",
                      "Enable TLS 1.3 hybrid ML-KEM (X25519MLKEM768) key exchange once your stack/CDN supports it.",
                      [link(url, f"prefers {CLASSIC_GROUPS[group]}")])
    else:
        report.unknown("network", "pqc", "Post-quantum readiness inconclusive",
                       f"{host}: could not read a TLS 1.3 group from the handshake reply")


def check_tls(host, report):
    url = f"https://{host}/"
    try:
        with open_socket(host, 443, 8) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        message = exc.verify_message or str(exc)
        lowered = message.lower()
        if "expired" in lowered:
            title = "Certificate has expired"
        elif "self" in lowered:
            title = "Certificate is self-signed"
        elif "hostname" in lowered or "ip address" in lowered:
            title = "Certificate does not match the hostname"
        else:
            title = "Certificate failed validation"
        report.failed("network", "cert", title, "high", "Browsers will show a security warning.",
                      "Install a valid certificate from a trusted CA, with the full chain.", [link(url, message)])
        cert = None
    except ssl.SSLError as exc:
        report.unknown("network", "cert", "TLS handshake failed", f"{host}: {exc}")
        return False
    except OSError as exc:
        report.unknown("network", "cert", "HTTPS port is not reachable", f"{host}:443 — {exc}")
        return False

    if cert:
        issuer = dict(item[0] for item in cert.get("issuer", ())).get("organizationName", "unknown")
        evaluate_certificate(host, ssl.cert_time_to_seconds(cert["notAfter"]), issuer, report)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        legacy = {"TLS 1.0": ssl.TLSVersion.TLSv1, "TLS 1.1": ssl.TLSVersion.TLSv1_1}
    results = {name: tls_probe(host, version) for name, version in legacy.items()}
    accepted = [name for name, ok in results.items() if ok]
    if accepted:
        report.failed("network", "tls-legacy", f"Accepts deprecated {' and '.join(accepted)}", "medium",
                      "The server completed a handshake with a deprecated protocol.",
                      "Disable TLS 1.0 and 1.1 and require TLS 1.2 or newer.", [url])
    elif all(ok is False for ok in results.values()):
        report.passed("network", "tls-legacy", "Deprecated TLS versions are refused", affected=[url])
    else:
        report.unknown("network", "tls-legacy", "Could not test deprecated TLS versions", host)

    modern = tls_probe(host, ssl.TLSVersion.TLSv1_3)
    if modern:
        report.passed("network", "tls13", "TLS 1.3 is supported", affected=[url])
    elif modern is False:
        report.failed("network", "tls13", "TLS 1.3 is not supported", "low", "",
                      "Enable TLS 1.3 on the server or load balancer.", [url])
    else:
        report.unknown("network", "tls13", "Could not test TLS 1.3", host)

    weak, cipher = weak_cipher_accepted(host)
    if weak:
        report.failed("network", "cipher", "Accepts a weak cipher", "medium", "",
                      "Remove RC4, 3DES, DES, NULL and export ciphers.", [link(url, cipher)])
    elif weak is False:
        report.passed("network", "cipher", "Weak ciphers are refused", affected=[url])
    else:
        report.unknown("network", "cipher", "Could not test weak ciphers", host)
    return True


# ---------------------------------------------------------------- web checks

def evaluate_headers(page, report):
    headers = page.headers
    url = page.url
    hsts = headers.get("strict-transport-security", "")
    match = re.search(r"max-age=(\d+)", hsts, re.I)
    if not hsts or not match or int(match.group(1)) == 0:
        report.failed("web", "hsts", "HSTS is not enabled", "medium",
                      "Browsers may still try plain HTTP, which allows downgrade attacks.",
                      "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.", [url])
    elif int(match.group(1)) < 15552000:
        report.failed("web", "hsts", "HSTS max-age is under 6 months", "low", "", "Raise max-age to 31536000.",
                      [link(url, hsts)])
    else:
        report.passed("web", "hsts", "HSTS is enabled", affected=[url])

    csp = headers.get("content-security-policy", "")
    if not csp:
        report.failed("web", "csp", "No Content-Security-Policy", "medium",
                      "The browser has no policy limiting the damage from an XSS bug.",
                      "Deploy a CSP, starting with Content-Security-Policy-Report-Only.", [url])
    else:
        script = re.search(r"script-src[^;]*", csp) or re.search(r"default-src[^;]*", csp)
        if script and "'unsafe-inline'" in script.group(0) and "nonce-" not in script.group(0) \
                and "sha256-" not in script.group(0):
            report.failed("web", "csp", "CSP allows unsafe-inline scripts", "low",
                          "Injected inline scripts can still run, which removes most of CSP's XSS protection.",
                          "Use nonces or hashes instead of 'unsafe-inline'.", [link(url, script.group(0)[:300])])
        else:
            report.passed("web", "csp", "Content-Security-Policy is set", affected=[url])

    if "x-frame-options" in headers or "frame-ancestors" in csp:
        report.passed("web", "framing", "Clickjacking protection is set", affected=[url])
    else:
        report.failed("web", "framing", "No clickjacking protection", "low", "",
                      "Add CSP frame-ancestors or X-Frame-Options: DENY.", [url])

    if headers.get("x-content-type-options", "").lower() == "nosniff":
        report.passed("web", "nosniff", "X-Content-Type-Options is nosniff", affected=[url])
    else:
        report.failed("web", "nosniff", "X-Content-Type-Options is missing", "low", "",
                      "Send X-Content-Type-Options: nosniff.", [url])

    if "referrer-policy" in headers:
        report.passed("web", "referrer", "Referrer-Policy is set", affected=[url])
    else:
        report.failed("web", "referrer", "Referrer-Policy is missing", "low", "",
                      "Send Referrer-Policy: strict-origin-when-cross-origin.", [url])

    versions = [f"{name}: {headers[name]}" for name in ("server", "x-powered-by", "x-aspnet-version")
                if name in headers and re.search(r"\d+\.\d+", headers[name])]
    if versions:
        report.failed("web", "banner", "Server reveals software versions", "low", "",
                      "Remove version numbers from response headers.", [link(url, "; ".join(versions))])
    else:
        report.passed("web", "banner", "No software versions in headers", affected=[url])

    cookies = page.all("set-cookie")
    if cookies:
        insecure, script_readable, no_samesite = [], [], []
        for cookie in cookies:
            name = cookie.split("=", 1)[0].strip()
            attributes = [a.strip().lower() for a in cookie.split(";")[1:]]
            keys = {a.split("=", 1)[0] for a in attributes}
            if "secure" not in keys:
                insecure.append(name)
            if "httponly" not in keys and re.search(r"sess|auth|token|sid|login", name, re.I):
                script_readable.append(name)
            if "samesite" not in keys:
                no_samesite.append(name)
        if insecure:
            report.failed("web", "cookie-secure", "Cookies are missing the Secure flag", "medium", "",
                          "Set Secure on every cookie.", [link(url, "cookies: " + ", ".join(insecure))])
        if script_readable:
            report.failed("web", "cookie-httponly", "Session cookies are readable by scripts", "medium", "",
                          "Set HttpOnly on session cookies.", [link(url, "cookies: " + ", ".join(script_readable))])
        if no_samesite:
            report.failed("web", "cookie-samesite", "Cookies are missing SameSite", "low", "",
                          "Set SameSite=Lax or Strict.", [link(url, "cookies: " + ", ".join(no_samesite))])
        if not (insecure or script_readable or no_samesite):
            report.passed("web", "cookies", "Cookie flags are set correctly", affected=[url])


# ---------------------------------------------------------------- version → CVE (probe level)
# Curated product→CVE knowledge base. Each entry gates on the detected version, so a patched
# host (e.g. Confluence 9.2.28) matches nothing. Live CVSS/KEV is enriched via cve_info() at
# probe time ("do both": offline table + live authority). Detection only — no payloads fired.
_VER_RE = re.compile(r"\d+")


def _ver(value):
    parts = tuple(int(x) for x in _VER_RE.findall(str(value))[:4])
    return parts or (0,)


def _lt(v, s):
    return _ver(v) < _ver(s)


def _between(v, lo, hi):          # lo <= v < hi
    return _ver(lo) <= _ver(v) < _ver(hi)


# Which "<lang>2Shell" bucket each stack rolls up to, for reporting.
STACK_BUCKET = {"java": "Java2Shell", "php": "PHP2Shell", "node": "Node2Shell"}

# CISA KEV catalog, compiled locally by build_kev.py → fast offline comprehensive CVE lookup.
KEV_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kev.json")
# detected product -> tokens that must all appear in a KEV vendor+product string to match it.
KEV_MATCH = {
    "Atlassian Confluence": ["confluence"],
    "Atlassian Jira": ["jira"],
    "PHP": ["php"],
    "Node.js": ["node.js"],          # not bare "node" — that false-matched "…Network Node Manager"
}
_kev_cache = None


def load_kev():
    global _kev_cache
    if _kev_cache is None:
        try:
            with open(KEV_PATH) as fh:
                _kev_cache = json.load(fh)
        except (OSError, ValueError):
            _kev_cache = {"cves": [], "catalogVersion": None}
    return _kev_cache


def kev_for(product):
    """All CISA-KEV (actively-exploited) CVEs whose vendor/product matches a detected product."""
    tokens = KEV_MATCH.get(product, [])
    if not tokens:
        return []
    hits = []
    for entry in load_kev().get("cves", []):
        haystack = (entry["vendor"] + " " + entry["product"]).lower()
        if all(tok in haystack for tok in tokens):
            hits.append(entry)
    return hits

# product -> list of (cve, title, fallback_severity, is_vulnerable(version)->bool, fix, stack)
PRODUCT_CVES = {
    "Atlassian Confluence": [
        ("CVE-2021-26084", "OGNL pre-auth remote code execution", "critical",
         lambda v: _lt(v, "7.12.5"),
         "Upgrade to Confluence 7.13+ (or 6.13.23 / 7.4.11 / 7.11.6 / 7.12.5).", "java"),
        ("CVE-2022-26134", "OGNL injection remote code execution", "critical",
         lambda v: _lt(v, "7.18.1"),
         "Upgrade to Confluence 7.18.1+ (or 7.4.17 / 7.13.7 / 7.14.3 / 7.15.2 / 7.16.4 / 7.17.4).", "java"),
        ("CVE-2023-22515", "Broken access control / privilege escalation", "critical",
         lambda v: _between(v, "8.0.0", "8.5.2"),
         "Upgrade to Confluence 8.5.2+ (or 8.3.3 / 8.4.3).", "java"),
        ("CVE-2023-22527", "Template injection remote code execution", "critical",
         lambda v: _between(v, "8.0.0", "8.5.4"),
         "Upgrade to Confluence 8.5.4+ / 8.6+.", "java"),
        ("CVE-2024-21683", "Remote code execution via 'Add a new language'", "high",
         lambda v: _lt(v, "8.9.1"),
         "Upgrade to Confluence 8.9.1+ (or 8.5.9 LTS+).", "java"),
    ],
    "Atlassian Jira": [
        ("CVE-2019-11581", "Template injection remote code execution", "critical",
         lambda v: _lt(v, "8.2.3"),
         "Upgrade to Jira 8.2.3+ (or 7.6.14 / 7.13.5).", "java"),
        ("CVE-2022-0540", "Seraph authentication bypass", "critical",
         lambda v: _lt(v, "8.20.6"),
         "Upgrade to Jira 8.20.6+ (or 8.13.18 / 8.22.0).", "java"),
    ],
    "PHP": [
        ("CVE-2012-1823", "php-cgi query-string argument injection → remote code execution", "critical",
         lambda v: _lt(v, "5.4.2"),
         "Upgrade PHP to 5.4.2+ / a supported release; don't run PHP as CGI.", "php"),
        ("CVE-2019-11043", "php-fpm underflow → remote code execution", "critical",
         lambda v: _lt(v, "7.1.33") or _between(v, "7.2.0", "7.2.24") or _between(v, "7.3.0", "7.3.11"),
         "Upgrade PHP to 7.1.33 / 7.2.24 / 7.3.11+.", "php"),
        ("CVE-2024-4577", "PHP-CGI argument injection → remote code execution", "critical",
         lambda v: _lt(v, "8.1.29") or _between(v, "8.2.0", "8.2.20") or _between(v, "8.3.0", "8.3.8"),
         "Upgrade PHP to 8.1.29 / 8.2.20 / 8.3.8+; stop running php-cgi on Windows.", "php"),
    ],
    "Node.js": [
        ("CVE-2023-32002", "Module._load policy-model bypass → remote code execution", "high",
         lambda v: _lt(v, "16.20.2") or _between(v, "18.0.0", "18.17.1") or _between(v, "20.0.0", "20.5.1"),
         "Upgrade Node.js to 16.20.2 / 18.17.1 / 20.5.1+.", "node"),
    ],
}


def detect_products(page):
    """Fingerprint product + version from an already-fetched page (no extra request)."""
    body = page.body.decode("latin-1", "ignore") if isinstance(page.body, (bytes, bytearray)) else (page.body or "")
    low = body.lower()
    headers = page.headers
    out = []
    # Java apps: Atlassian exposes an exact version in an ajs-version-number meta.
    meta = re.search(r'ajs-version-number"\s*content="([0-9][0-9.]+)"', body)
    if meta:
        version = meta.group(1)
        if "x-arequestid" in headers or "jira-core" in low or "/secure/" in low or "atlassian.jira" in low:
            out.append(("Atlassian Jira", version))
        else:
            out.append(("Atlassian Confluence", version))
    # PHP: X-Powered-By / Server reliably leak the exact PHP version.
    php = re.search(r"php/([0-9]+\.[0-9]+\.[0-9]+)",
                    (headers.get("x-powered-by", "") + " " + headers.get("server", "")), re.I)
    if php:
        out.append(("PHP", php.group(1)))
    else:
        # No version banner, but a PHPSESSID cookie still proves PHP is in use (version-suppressed).
        cookies = " ".join(page.all("set-cookie")).lower() if hasattr(page, "all") else headers.get("set-cookie", "").lower()
        if "phpsessid" in cookies:
            out.append(("PHP", ""))              # KEV cross-ref applies; version gate skipped
    # Node.js: X-Powered-By: Express marks the stack; a version only sometimes appears.
    powered = headers.get("x-powered-by", "").lower()
    nodever = re.search(r"node(?:\.js)?/?\s*v?([0-9]+\.[0-9]+\.[0-9]+)",
                        (headers.get("x-powered-by", "") + " " + headers.get("server", "")), re.I)
    if nodever:
        out.append(("Node.js", nodever.group(1)))
    elif "express" in powered:
        out.append(("Node.js", ""))               # framework known, version not exposed
    return out


def _cve_severity(cve, fallback):
    """Prefer live CVSS/KEV from cve_info(); fall back to the curated severity."""
    info = cve_info(cve)
    if not info:
        return fallback, ""
    cvss = info.get("cvss") or 0
    sev = ("critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4
           else "low" if cvss > 0 else fallback)
    extra = score_label(info)
    if info.get("kev"):
        sev, extra = "critical", extra + " — on CISA KEV (actively exploited)"
    return sev, extra


def check_versions(page, report):
    """Probe-level CVE check: for each fingerprinted product+version, test EVERY known critical-RCE
    CVE and record the result explicitly — a red fail if the version is in range, a green pass if it
    was checked and is not affected. Labelled by its <lang>2Shell bucket (Java2Shell / PHP2Shell / …)."""
    for product, version in detect_products(page):
        shown = f"{product} {version}".strip()
        where = [link(page.url, shown)]
        # 1) curated, version-gated checks → definitive red (affected) / green (checked, clean).
        covered = set()
        for cve, title, fallback, vulnerable, fix, stack in PRODUCT_CVES.get(product, []):
            bucket = STACK_BUCKET.get(stack, stack)
            covered.add(cve)
            if not version:                       # version not exposed → can't version-gate; KEV below covers it
                continue
            try:
                affected = vulnerable(version)
            except Exception:  # noqa: BLE001
                affected = False
            if affected:
                severity, extra = _cve_severity(cve, fallback)
                report.failed("patching", f"cve-{cve.lower()}",
                              f"[{bucket}] {shown} affected by {cve} — {title}", severity,
                              f"The reported version {version} is within the affected range for {cve}{extra}. "
                              "Version-based match (no exploit was attempted); confirm the live patch level.",
                              fix, where)
            else:
                report.passed("patching", f"cve-{cve.lower()}",
                              f"[{bucket}] {shown} not affected by {cve} ({title})",
                              detail=f"{cve} RCE checked against version {version} — not in the affected range.",
                              affected=where)
        # 2) CISA KEV cross-reference: surface EVERY known-exploited CVE for this product that the
        #    version gate above didn't already evaluate — comprehensive, flagged to verify since KEV
        #    carries no version range. Uses passed() so it also shows on subdomains (SubdomainReport
        #    drops note()/add()).
        bucket = STACK_BUCKET.get({"Atlassian Confluence": "java", "Atlassian Jira": "java",
                                   "PHP": "php", "Node.js": "node"}.get(product, ""), product)
        extra_kev = [e for e in kev_for(product) if e["cve"] not in covered]
        if extra_kev:
            assets = [link(page.url, f"{e['cve']} — {e['name']}" + (" [ransomware]" if e["ransomware"] else ""))
                      for e in extra_kev]
            vlabel = f"version {version}" if version else "version not exposed over HTTP"
            report.passed("patching", f"kev-{product.lower().replace(' ', '-')}",
                          f"[{bucket}] {product}: {len(extra_kev)} more CISA-KEV CVE(s) checked — verify patch ({vlabel})",
                          detail=f"Actively-exploited CVEs for {product} in the CISA KEV catalog "
                                 f"(v{load_kev().get('catalogVersion')}) that can't be version-matched from HTTP. "
                                 "Confirm the running build is patched against each.",
                          affected=assets)


def check_web(host, report, domain=None):
    """With domain set, host is an extra subdomain: redirects off the domain aren't assessed."""
    https_url, http_url = f"https://{host}/", f"http://{host}/"
    https_chain = http_chain = None
    https_error = http_error = ""
    try:
        https_chain = follow(https_url)
    except (OSError, http.client.HTTPException, LookupFailed, BlockedTarget, ValueError) as exc:
        https_error = str(exc)
    try:
        http_chain = follow(http_url)
    except (OSError, http.client.HTTPException, LookupFailed, BlockedTarget, ValueError) as exc:
        http_error = str(exc)

    if not https_chain and not http_chain:
        report.unknown("web", "reachable", "No website responded", f"HTTPS: {https_error}; HTTP: {http_error}")
        return
    if not https_chain:
        report.failed("web", "https", "Website has no working HTTPS", "high", "",
                      "Serve the site over HTTPS with a valid certificate.", [link(http_url, https_error)])
        return
    report.passed("web", "https", "Website is served over HTTPS", affected=[https_url])

    if http_chain:
        if http_chain[-1].url.startswith("https://"):
            report.passed("web", "redirect", "HTTP redirects to HTTPS", affected=[http_url])
        else:
            status = http_chain[-1].status
            if status >= 400:  # no content is served in the clear, so this is hygiene, not exposure
                report.failed("web", "redirect", "HTTP returns an error instead of redirecting to HTTPS", "low",
                              "No page is served over plain HTTP, but visitors get an error and not the secure site.",
                              "Redirect all HTTP requests to HTTPS with a 301.", [link(http_url, f"returned HTTP {status}")])
            else:
                report.failed("web", "redirect", "HTTP is not redirected to HTTPS", "high",
                              "Visitors arriving over plain HTTP stay unencrypted.",
                              "Redirect all HTTP requests to HTTPS with a 301.", [link(http_url, f"returned HTTP {status}")])
    else:
        report.passed("web", "redirect", "Plain HTTP is not offered", affected=[http_url])

    final = https_chain[-1]
    final_host = urllib.parse.urlsplit(final.url).hostname or ""
    if domain and final_host != domain and not final_host.endswith("." + domain):
        return  # sent to a third party such as an SSO provider, whose headers aren't this domain's
    if final.url != https_url:
        report.note("web", "final-url", "Headers were read from the final redirect target", final.url)
    if final.status >= 400:
        report.unknown("web", "headers", f"Security headers not assessed (site returned HTTP {final.status})",
                       "Likely a bot wall or error page, whose headers may not match the real site.")
    else:
        evaluate_headers(final, report)
        check_versions(final, report)        # probe-level version → critical-RCE CVE check

    if domain:
        return
    security_url = f"https://{host}/.well-known/security.txt"
    try:
        page = follow(security_url)[-1]
        if page.status == 200 and b"contact:" in page.body.lower():
            report.passed("web", "security-txt", "security.txt is published", affected=[security_url])
        else:
            report.failed("web", "security-txt", "No security.txt", "low",
                          "Researchers have no published way to report a vulnerability.",
                          "Publish /.well-known/security.txt (RFC 9116).", [link(security_url, f"returned HTTP {page.status}")])
    except (OSError, http.client.HTTPException, LookupFailed, BlockedTarget, ValueError):
        report.unknown("web", "security-txt", "Could not check security.txt")


# ---------------------------------------------------------------- attack surface

def clean_names(names, domain):
    found = set()
    for name in names:
        for piece in str(name).lower().split():
            piece = piece.lstrip("*.").rstrip(".")
            if piece.endswith("." + domain) and DOMAIN_RE.match(piece):
                found.add(piece)
    return found


def certificate_names(domain):
    """Subdomains from certificate transparency: crt.sh, then Cert Spotter."""
    errors = []
    for attempt in range(2):
        try:
            query = urllib.parse.quote(f"%.{domain}")
            status, rows = http_json(f"https://crt.sh/?q={query}&output=json&exclude=expired", timeout=45)
            if status == 200 and isinstance(rows, list):
                return clean_names((r.get("name_value", "") for r in rows), domain), "crt.sh"
        except LookupFailed as exc:
            errors.append(str(exc))
        time.sleep(1 + attempt)
    try:
        query = urllib.parse.urlencode({"domain": domain, "include_subdomains": "true", "expand": "dns_names"})
        status, rows = http_json(f"https://api.certspotter.com/v1/issuances?{query}", timeout=30)
        if status == 200 and isinstance(rows, list):
            names = [n for r in rows for n in r.get("dns_names", [])]
            return clean_names(names, domain), "Cert Spotter (partial)"
    except LookupFailed as exc:
        errors.append(str(exc))
    raise LookupFailed("; ".join(errors) or "no certificate data")


def is_sensitive(name, domain):
    labels = name[: -len(domain) - 1].split(".")
    return any(token in SENSITIVE_LABELS for label in labels for token in re.split(r"[-_]", label))


def check_surface(domain, report):
    """Returns {subdomain: [public IPv4 addresses]} for hosts that are live."""
    names, source = certificate_names(domain)
    ordered = sorted(names, key=lambda n: (not is_sensitive(n, domain), len(n), n))
    sample = ordered[:MAX_SUBDOMAINS]

    def resolve(name):
        try:
            return name, dns_query(name, "A")
        except LookupFailed:
            return name, None

    with cf.ThreadPoolExecutor(12) as pool:
        answers = list(pool.map(resolve, sample))

    live, dangling, private, failed = {}, [], [], 0
    for name, answer in answers:
        if answer is None:
            failed += 1
            continue
        cnames = answer.of_type(DNS_TYPES["CNAME"])
        addresses = answer.of_type(DNS_TYPES["A"])
        if answer.status == 3 and cnames:
            dangling.append(f"{name} → CNAME {cnames[-1].rstrip('.')}")
        elif addresses:
            public = []
            for address in addresses:
                try:
                    if ipaddress.ip_address(address).is_global:
                        public.append(address)
                    elif name not in private:
                        private.append(name)
                except ValueError:
                    pass
            if public:
                live[name] = public

    checked = len(sample) - failed
    scope = f"Found {len(names)} names in {source}; checked {checked}."
    report.note("surface", "inventory", f"{len(live)} live subdomains found", scope)
    if len(names) > len(sample):
        report.note("surface", "sample", f"Only {len(sample)} of {len(names)} subdomains were checked",
                    "Sensitive-looking names are checked first. These were not examined: "
                    + ", ".join(ordered[len(sample):]))
    if dangling:
        report.failed("surface", "dangling", f"{len(dangling)} dangling DNS record(s)", "high",
                      "These CNAMEs point at names that no longer exist. If a target can be registered, "
                      "an attacker can take over the subdomain.", "Delete the records or reclaim the targets.", dangling)
    else:
        report.passed("surface", "dangling", "No dangling CNAME records", scope)
    exposed = sorted(n for n in live if is_sensitive(n, domain))
    if exposed:
        report.failed("surface", "sensitive", f"{len(exposed)} non-production or admin hostname(s) are public",
                      "low", "The name alone doesn't prove exposure, so review each one.",
                      "Put these behind a VPN or SSO, or remove them if unused.", [f"https://{n}/" for n in exposed])
    else:
        report.passed("surface", "sensitive", "No admin or non-production hostnames are live")
    if private:
        report.failed("surface", "private-ip", f"{len(private)} public DNS name(s) reveal internal addresses", "low",
                      "", "Move internal records to private DNS.", private)
    return live, len(names), checked


# ---------------------------------------------------------------- IP intelligence

def internetdb(ip):
    for attempt in range(3):
        try:
            status, data = http_json(f"https://internetdb.shodan.io/{ip}", timeout=12)
            return "ok" if status == 200 else "nodata", data
        except LookupFailed:
            time.sleep(1.5 * (attempt + 1))
    return "error", None


_cve_cache = {}
_cve_lock = threading.Lock()


def cve_info(cve):
    """CVSS and known-exploited status. Failures are retried and never cached, so rate
    limiting can't quietly turn a known-exploited CVE into an unrated low finding."""
    with _cve_lock:
        if cve in _cve_cache:
            return _cve_cache[cve]
    for attempt in range(4):
        try:
            status, data = http_json(f"https://cvedb.shodan.io/cve/{cve}", timeout=12)
        except LookupFailed:
            time.sleep(1 + 2 * attempt)
            continue
        info = {"cvss": (data or {}).get("cvss_v3") or (data or {}).get("cvss") or 0,
                "kev": bool((data or {}).get("kev"))} if status == 200 else None
        with _cve_lock:
            _cve_cache[cve] = info
        return info
    return None


def score_label(info):
    return f" (CVSS {info['cvss']})" if info and info.get("cvss") else ""


def evaluate_ip_intel(intel, cve_details, report):
    """intel: {ip: {"state", "data", "hosts"}}. Scores open ports, CVEs and tags."""
    answered = {ip: v for ip, v in intel.items() if v["state"] == "ok"}
    no_data = [ip for ip, v in intel.items() if v["state"] == "nodata"]
    errors = [ip for ip, v in intel.items() if v["state"] == "error"]
    coverage = f"{len(answered)} of {len(intel)} IPs had Shodan data"
    coverage += f"; {len(errors)} lookups failed." if errors else "."

    def label(ip):
        return f"{ip} ({', '.join(sorted(intel[ip]['hosts']))})"

    shared = {}
    own = {}
    for ip, value in answered.items():
        data = value["data"]
        cpes = " ".join(data.get("cpes", [])).lower()
        if "cdn" in data.get("tags", []) or any(name in cpes for name in SHARED_CPE):
            shared[ip] = data
        else:
            own[ip] = data
    if shared:
        report.note("network", "shared", f"{len(shared)} IP(s) belong to a shared CDN",
                    "Ports and CVEs on CDN addresses describe the provider, so they are not scored.")

    if not answered:
        detail = "Shodan had no data for these IPs, so absence of findings proves nothing." if no_data and not errors \
            else "Shodan lookups failed."
        report.unknown("network", "ports", "Exposed ports could not be assessed", detail)
        report.unknown("patching", "cves", "Known vulnerabilities could not be assessed", detail)
        report.unknown("reputation", "tags", "Shodan host tags could not be assessed", detail)
        return

    by_severity = {}
    for ip, data in own.items():
        for port in data.get("ports", []):
            if port in RISKY_PORTS:
                service, severity = RISKY_PORTS[port]
                by_severity.setdefault(severity, []).append(f"{service} port {port} on {label(ip)}")
    for severity, items in by_severity.items():
        report.failed("network", f"ports-{severity}", f"{len(items)} risky service(s) exposed to the internet ({severity})",
                      severity, "Seen by Shodan's last scan, which may be weeks old.",
                      "Close these ports or restrict them to a VPN or allowlist.", items)
    if not by_severity:
        report.passed("network", "ports", "No risky ports seen by Shodan", coverage)

    cves = {}
    for ip, data in own.items():
        for cve in data.get("vulns", []):
            cves.setdefault(cve, []).append(ip)
    if not cves:
        report.passed("patching", "cves", "No known CVEs reported by Shodan", coverage)
    else:
        caveat = ("Shodan infers CVEs from software version banners and doesn't test them. "
                  "Vendors often backport fixes, so confirm each one.")
        tiers = {"kev": [], "critical": [], "high": [], "other": [], "unrated": []}
        for cve in sorted(cves):
            info = cve_details.get(cve)
            if info is None:
                tiers["unrated"].append(cve)
            elif info["kev"]:
                tiers["kev"].append(cve)
            elif info["cvss"] >= 9:
                tiers["critical"].append(cve)
            elif info["cvss"] >= 7:
                tiers["high"].append(cve)
            else:
                tiers["other"].append(cve)
        rules = (("kev", "critical", "on CISA's known-exploited list"), ("critical", "high", "with CVSS 9 or higher"),
                 ("high", "medium", "with CVSS 7 to 8.9"), ("other", "low", "with CVSS below 7"),
                 ("unrated", "low", "whose rating could not be retrieved"))
        for tier, severity, phrase in rules:
            items = tiers[tier]
            if items:
                affected = [asset(f"{cve}{score_label(cve_details.get(cve))} on {', '.join(label(ip) for ip in cves[cve])}",
                                  f"https://nvd.nist.gov/vuln/detail/{cve}") for cve in items]
                report.failed("patching", f"cve-{tier}", f"{len(items)} possible CVE(s) {phrase}", severity, caveat,
                              "Confirm the installed version and patch or upgrade.", affected)

    eol = [label(ip) for ip, data in own.items() if "eol-product" in data.get("tags", [])]
    if eol:
        report.failed("patching", "eol", "End-of-life software detected", "high", "",
                      "Upgrade to a supported release.", eol)

    self_signed = [label(ip) for ip, data in own.items() if "self-signed" in data.get("tags", [])]
    if self_signed:
        report.failed("network", "self-signed", "Self-signed certificate on an exposed service", "low", "",
                      "Use a certificate from a trusted CA.", self_signed)

    bad = [f"{label(ip)}: {', '.join(sorted(BAD_TAGS & set(data.get('tags', []))))}"
           for ip, data in own.items() if BAD_TAGS & set(data.get("tags", []))]
    if bad:
        report.failed("reputation", "tags", "Shodan tags an IP as compromised or malicious", "critical", "",
                      "Investigate these hosts as possible incidents.", bad)
    else:
        report.passed("reputation", "tags", "No compromise tags on scanned IPs", coverage)


def blocklist_listed(ip, zone):
    """True or False, or None if the list won't answer through this resolver."""
    reverse = ".".join(reversed(ip.split(".")))
    try:
        answer = dns_query(f"{reverse}.{zone}", "A")
    except LookupFailed:
        return None
    addresses = answer.of_type(DNS_TYPES["A"])
    if any(a.startswith("127.255.255.") for a in addresses):
        return None
    return any(a.startswith("127.") for a in addresses)


def check_blocklists(ips, report):
    zones = [z for z in ("bl.spamcop.net", "psbl.surriel.com") if blocklist_listed("127.0.0.2", z)]
    if not zones:
        report.unknown("reputation", "dnsbl", "Spam blocklists did not answer",
                       "The lists failed their built-in test entry, so results can't be trusted.")
        return
    listed, undetermined = [], 0
    for ip in ips:
        for zone in zones:
            result = blocklist_listed(ip, zone)
            if result:
                listed.append(f"{ip} on {zone}")
            elif result is None:
                undetermined += 1
    if listed:
        report.failed("reputation", "dnsbl", f"{len(listed)} spam blocklist hit(s)", "medium", "",
                      "Find the source of the abuse, then request delisting.", listed)
    elif undetermined:
        report.unknown("reputation", "dnsbl", "Blocklist check was incomplete", f"{undetermined} lookups failed.")
    else:
        report.passed("reputation", "dnsbl", "Not on checked spam blocklists",
                      f"{len(ips)} IP(s) against {', '.join(zones)}.")


def check_threat_feed(domain, report):
    """Cloudflare's malware-blocking resolver answers 0.0.0.0 for domains it classes as malicious."""
    resolver = ("https://security.cloudflare-dns.com/dns-query",)

    def blocked(name):
        return "0.0.0.0" in dns_query(name, "A", resolver).of_type(DNS_TYPES["A"])

    if not blocked("malware.testcategory.com"):
        report.unknown("reputation", "threat-feed", "Malware-domain feed failed its self-test")
    elif blocked(domain) or blocked(f"www.{domain}"):
        report.failed("reputation", "threat-feed", "Domain is classified as malicious", "critical",
                      "Cloudflare's security resolver blocks this domain.",
                      "Investigate for compromise, then request a review from Cloudflare.",
                      [f"https://{domain}/"])
    else:
        report.passed("reputation", "threat-feed", "Not blocked by Cloudflare's malware feed")


# ---------------------------------------------------------------- deep checks (authorized only)

EXPOSURE_PATHS = (
    ("/.git/HEAD", lambda b: b.startswith(b"ref: ") or re.fullmatch(rb"[0-9a-f]{40}\s*", b), "critical",
     "Git repository is publicly readable"),
    ("/.env", lambda b: re.match(rb"\s*(#.*\n\s*)*[A-Z][A-Z0-9_]*=", b) and b"<html" not in b.lower(), "critical",
     "An .env file is publicly readable"),
    ("/server-status", lambda b: b"Apache Server Status" in b, "medium", "Apache server-status is public"),
    ("/phpinfo.php", lambda b: b"phpinfo()" in b, "medium", "phpinfo page is public"),
    ("/.DS_Store", lambda b: b[:8] == b"\x00\x00\x00\x01Bud1", "low", "A .DS_Store file is public"),
)


def check_exposures(host, report):
    """Only the signature match is recorded. Response bodies are never stored."""
    hits = 0
    errors = 0
    for path, signature, severity, title in EXPOSURE_PATHS:
        try:
            page = fetch(f"https://{host}{path}", max_bytes=2048)
        except (OSError, http.client.HTTPException, LookupFailed, BlockedTarget, ValueError):
            errors += 1
            continue
        if page.status == 200 and signature(page.body):
            hits += 1
            report.failed("surface", f"exposed{path}", title, severity, "The file's contents were not stored.",
                          "Block this path at the web server and rotate any exposed secrets.", [f"https://{host}{path}"])
    if errors == len(EXPOSURE_PATHS):
        report.unknown("surface", "exposed", "Sensitive-file checks could not run")
    elif not hits:
        report.passed("surface", "exposed", "Sensitive files are not exposed",
                      ", ".join(p[0] for p in EXPOSURE_PATHS))


def check_direct_ports(host, report):
    def probe(port):
        try:
            with open_socket(host, port, 3):
                return port
        except (OSError, LookupFailed, BlockedTarget):
            return None

    with cf.ThreadPoolExecutor(8) as pool:
        open_ports = [p for p in pool.map(probe, RISKY_PORTS) if p]
    if not open_ports:
        report.passed("network", "direct-ports", "No risky ports answered a direct test", host)
        return
    for port in open_ports:
        service, severity = RISKY_PORTS[port]
        report.failed("network", f"direct-{port}", f"{service} port {port} is open", severity,
                      "The port accepted a TCP connection.", "Close the port or restrict it to a VPN or allowlist.",
                      [f"{host}:{port}"])


# ---------------------------------------------------------------- orchestration

def default_affected(finding, domain):
    """Where a DNS or email issue has to be fixed."""
    check = finding["check"]
    if check.startswith("dmarc"):
        return [asset(f"_dmarc.{domain} (TXT record)")]
    if check.startswith("spf"):
        return [asset(f"{domain} (TXT record)")]
    if check == "mta-sts":
        return [asset(f"_mta-sts.{domain} (TXT record)"), link(f"https://mta-sts.{domain}/.well-known/mta-sts.txt")]
    if check == "caa":
        return [asset(f"{domain} (CAA record)")]
    if check == "dnssec":
        return [asset(f"{domain} (DS record at the registrar)")]
    if check == "ns":
        return [asset(f"{domain} (NS records)")]
    return [asset(domain)]


def guarded(report, factor, check, title, function, *args):
    try:
        return function(*args)
    except Exception as exc:  # one failed source must not lose the rest of the scan
        report.unknown(factor, check, title, f"{type(exc).__name__}: {exc}")
        return None


def scan(domain, deep=False, progress=lambda stage: None):
    report = Report()
    started = time.time()

    progress("Resolving domain")
    try:
        apex = dns_query(domain, "A")
        www = dns_query(f"www.{domain}", "A")
        ns = dns_query(domain, "NS")
    except LookupFailed as exc:
        raise ScanError(f"DNS lookups failed: {exc}") from exc
    if apex.status == 3 and www.status == 3 and ns.status == 3:
        raise ScanError("This domain does not exist (NXDOMAIN).")

    primary = None
    for name, answer in ((domain, apex), (f"www.{domain}", www)):
        if answer.of_type(DNS_TYPES["A"]) and primary is None:
            primary = name
    primary = primary or domain

    progress("Checking DNS, email, TLS, web and subdomains")
    with cf.ThreadPoolExecutor(5) as pool:
        tasks = {
            "dns": pool.submit(guarded, report, "dns", "dns", "DNS checks failed", check_dns, domain, report),
            "email": pool.submit(guarded, report, "email", "email", "Email checks failed", check_email, domain, report),
            "tls": pool.submit(guarded, report, "network", "tls", "TLS checks failed", check_tls, primary, report),
            "pqc": pool.submit(guarded, report, "network", "pqc", "PQC readiness check failed", check_pqc, primary, report),
            "web": pool.submit(guarded, report, "web", "web", "Web checks failed", check_web, primary, report),
            "surface": pool.submit(guarded, report, "surface", "ct", "Subdomain discovery failed", check_surface,
                                   domain, report),
        }
        mx = tasks["email"].result() or []
        surface = tasks["surface"].result()
        for task in tasks.values():
            task.result()
    live, names_total, names_checked = surface or ({}, None, None)

    extra_hosts = [h for h in live if h != primary]
    www_name = f"www.{domain}"
    if www_name != primary and www_name not in extra_hosts and www.of_type(DNS_TYPES["A"]):
        extra_hosts.insert(0, www_name)
    tested_hosts = [primary] + extra_hosts[:MAX_HOST_CHECKS]
    if len(extra_hosts) > MAX_HOST_CHECKS:
        report.note("web", "host-sample", f"Web and TLS checks ran on {MAX_HOST_CHECKS + 1} of {len(extra_hosts) + 1} hosts",
                    "Sensitive-looking names go first. Not tested: " + ", ".join(extra_hosts[MAX_HOST_CHECKS:]))
    if extra_hosts:
        progress(f"Checking web and TLS on {len(tested_hosts) - 1} more hosts")
        secondary = SubdomainReport(report)

        def check_host(host):
            guarded(secondary, "network", "tls", "TLS checks failed", check_tls, host, secondary)
            guarded(secondary, "network", "pqc", "PQC readiness check failed", check_pqc, host, secondary)
            guarded(secondary, "web", "web", "Web checks failed", check_web, host, secondary, domain)

        with cf.ThreadPoolExecutor(8) as pool:
            list(pool.map(check_host, tested_hosts[1:]))

    progress("Looking up IP intelligence")
    ip_hosts = {}

    def add_ips(host, addresses):
        for address in addresses:
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if parsed.version == 4 and parsed.is_global:
                ip_hosts.setdefault(address, set()).add(host)

    add_ips(domain, apex.of_type(DNS_TYPES["A"]))
    add_ips(f"www.{domain}", www.of_type(DNS_TYPES["A"]))
    reputation_seed_hosts = []
    for host in mx[:4]:
        try:
            addresses = dns_query(host, "A").of_type(DNS_TYPES["A"])
            add_ips(host, addresses)
            reputation_seed_hosts.extend(addresses)
        except LookupFailed:
            pass
    core_ips = list(ip_hosts)
    for host, addresses in live.items():
        add_ips(host, addresses)

    selected = core_ips + [ip for ip in ip_hosts if ip not in core_ips]
    skipped = max(0, len(selected) - MAX_IPS)
    selected = selected[:MAX_IPS]
    if skipped:
        report.note("network", "ip-sample", f"Only {MAX_IPS} of {MAX_IPS + skipped} IPs were looked up")

    if selected:
        with cf.ThreadPoolExecutor(6) as pool:
            looked_up = dict(zip(selected, pool.map(internetdb, selected)))
        intel = {ip: {"state": looked_up[ip][0], "data": looked_up[ip][1], "hosts": ip_hosts[ip]} for ip in selected}
        cves = sorted({c for v in intel.values() if v["data"] for c in v["data"].get("vulns", [])})
        with cf.ThreadPoolExecutor(3) as pool:
            details = dict(zip(cves[:MAX_CVE_LOOKUPS], pool.map(cve_info, cves[:MAX_CVE_LOOKUPS])))
        guarded(report, "network", "intel", "IP intelligence failed", evaluate_ip_intel, intel, details, report)
    else:
        report.unknown("network", "ports", "No public IPv4 addresses to look up")
        report.unknown("patching", "cves", "No public IPv4 addresses to look up")

    progress("Checking reputation feeds")
    guarded(report, "reputation", "threat-feed", "Malware feed could not be checked", check_threat_feed, domain, report)
    blocklist_ips = list(dict.fromkeys(core_ips + reputation_seed_hosts))[:10]
    if blocklist_ips:
        guarded(report, "reputation", "dnsbl", "Blocklists could not be checked", check_blocklists, blocklist_ips, report)

    progress("Checking brand & exposure")
    guarded(report, "surface", "mna-lookalike", "Lookalike check failed", check_lookalikes, domain, report)
    guarded(report, "reputation", "mna-exposure", "Exposure check failed", check_exposure, domain, report)

    if deep:
        progress("Running authorized deep checks")
        guarded(report, "surface", "exposed", "Sensitive-file checks failed", check_exposures, primary, report)
        guarded(report, "network", "direct-ports", "Direct port test failed", check_direct_ports, primary, report)

    findings = sorted(report.findings, key=lambda f: (SEVERITY_ORDER[f["severity"]], f["factor"], f["title"]))
    for finding in findings:
        finding["factor_name"] = FACTORS[finding["factor"]][0]
        if finding["status"] == "fail" and not finding["affected"]:
            finding["affected"] = default_affected(finding, domain)
    scores = compute_scores(findings)
    return {
        "domain": domain, "deep": deep, "started": started, "finished": time.time(),
        **scores, "findings": findings, "compromise": compromise_assessment(findings),
        "ma": ma_assessment(findings),
        "assets": {
            "primary_host": primary, "mail_servers": mx, "ips": sorted(ip_hosts),
            "subdomains_found": names_total, "subdomains_checked": names_checked,
            "live_subdomains": sorted(live), "hosts_tested": tested_hosts,
        },
    }
