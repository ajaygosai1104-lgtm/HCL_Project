"""
DNS & WHOIS Information Gathering Tool  (OSINT, passive only)
Backend: Flask + dnspython + python-whois.
Only public DNS records and public WHOIS data are queried. No port scanning.
"""
import re
import time
from datetime import datetime

import dns.exception
import dns.resolver
import whois
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# ---------- Configuration ----------
DNS_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
RESOLVER_TIMEOUT = 5          # seconds per DNS query
RATE_LIMIT = 15               # max lookups per IP ...
RATE_WINDOW = 60              # ... per this many seconds
_hits = {}                    # simple in-memory rate limiter {ip: [timestamps]}

# Domain format: labels of letters/digits/hyphens, a TLD of 2+ letters (or punycode)
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
)


def clean_domain(raw: str) -> str:
    """Normalise user input: strip scheme, path, port, 'www.' is kept as typed."""
    d = (raw or "").strip().lower()
    d = re.sub(r"^[a-z]+://", "", d)       # remove http://, https://
    d = d.split("/")[0].split("?")[0].split(":")[0].rstrip(".")
    try:
        d = d.encode("idna").decode("ascii")   # support internationalised names
    except UnicodeError:
        pass
    return d


def rate_limited(ip: str) -> bool:
    now = time.time()
    recent = [t for t in _hits.get(ip, []) if now - t < RATE_WINDOW]
    recent.append(now)
    _hits[ip] = recent
    return len(recent) > RATE_LIMIT


# ---------- DNS ----------
def get_dns(domain: str) -> dict:
    """Query each record type. Returns {TYPE: {"records": [...], "error": str|None}}."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = RESOLVER_TIMEOUT
    resolver.lifetime = RESOLVER_TIMEOUT
    out = {}
    for rtype in DNS_TYPES:
        entry = {"records": [], "error": None}
        try:
            answers = resolver.resolve(domain, rtype)
            for r in answers:
                if rtype == "MX":
                    entry["records"].append(f"{r.preference} {r.exchange.to_text()}")
                elif rtype == "TXT":
                    # TXT data comes as several byte strings; join them
                    entry["records"].append(b"".join(r.strings).decode("utf-8", "replace"))
                elif rtype == "SOA":
                    entry["records"].append(
                        f"Primary NS: {r.mname}  |  Admin: {r.rname}  |  Serial: {r.serial}  |  "
                        f"Refresh: {r.refresh}  |  Retry: {r.retry}  |  Expire: {r.expire}  |  Min TTL: {r.minimum}"
                    )
                else:
                    entry["records"].append(r.to_text())
        except dns.resolver.NXDOMAIN:
            entry["error"] = "NXDOMAIN"
        except dns.resolver.NoAnswer:
            entry["error"] = "No record found"
        except dns.exception.Timeout:
            entry["error"] = "Query timed out"
        except Exception as e:  # network down, SERVFAIL, etc.
            entry["error"] = f"Lookup failed ({type(e).__name__})"
        out[rtype] = entry
    return out


# ---------- WHOIS ----------
def _fmt(value):
    """python-whois returns str, datetime, list or None. Convert to a clean value."""
    if value is None or value == "" or value == []:
        return None
    if isinstance(value, (list, tuple, set)):
        items = [_fmt(v) for v in value]
        items = [i for i in items if i]
        # Registries often list the same date twice; keep the first
        if items and all(re.match(r"\d{4}-\d\d-\d\d", str(i)) for i in items):
            return items[0]
        return list(dict.fromkeys(items)) or None
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S UTC")
    return str(value).strip() or None


def get_whois(domain: str) -> dict:
    """Return public WHOIS fields. Missing / redacted data is reported, never invented."""
    try:
        w = whois.whois(domain)
    except Exception as e:
        return {"error": f"WHOIS lookup failed ({type(e).__name__}). The registry may be rate-limiting or unsupported."}

    if not w or not (w.get("domain_name") or w.get("registrar")):
        return {"error": "No WHOIS record returned for this domain."}

    ns = _fmt(w.get("name_servers"))
    if isinstance(ns, str):
        ns = [ns]
    if ns:
        ns = sorted({n.lower() for n in ns})
    dn = _fmt(w.get("domain_name"))
    if isinstance(dn, list):
        dn = dn[0]

    fields = {
        "domain_name": dn.lower() if dn else None,
        "registrar": _fmt(w.get("registrar")),
        "creation_date": _fmt(w.get("creation_date")),
        "expiration_date": _fmt(w.get("expiration_date")),
        "updated_date": _fmt(w.get("updated_date")),
        "status": _fmt(w.get("status")),
        "name_servers": ns,
        "registrant_org": _fmt(w.get("org")),
    }
    # Mark privacy-protected values clearly
    org = fields["registrant_org"]
    if isinstance(org, str) and re.search(r"redact|privacy|proxy|withheld|protect", org, re.I):
        fields["registrant_org"] = f"Privacy protected ({org})"
    return {"error": None, "fields": fields}


# ---------- Routes ----------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/lookup")
def lookup():
    if rate_limited(request.remote_addr or "?"):
        return jsonify(error="Too many requests. Please wait a minute and try again."), 429

    domain = clean_domain(request.args.get("domain", ""))
    if not domain:
        return jsonify(error="Please enter a domain name, e.g. example.com"), 400
    if not DOMAIN_RE.match(domain):
        return jsonify(error=f"'{domain}' is not a valid domain name. Use the format example.com"), 400

    dns_result = get_dns(domain)
    # If every DNS type says NXDOMAIN the domain does not exist
    if all(v["error"] == "NXDOMAIN" for v in dns_result.values()):
        return jsonify(error=f"'{domain}' does not exist (NXDOMAIN). Check the spelling."), 404
    if all(v["error"] and v["error"].startswith(("Query timed out", "Lookup failed")) for v in dns_result.values()):
        return jsonify(error="DNS queries failed. Check your internet connection and try again."), 502

    return jsonify(
        domain=domain,
        generated=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        dns=dns_result,
        whois=get_whois(domain),
    )


if __name__ == "__main__":
    # debug=False: never run the Werkzeug debugger on a network-reachable address
    app.run(host="127.0.0.1", port=5000, debug=False)
    