"""Deterministic SOC threat-intelligence helpers: IOC extraction, defanging,
CISA KEV lookup/refresh, and MITRE ATT&CK technique mapping & verification.

Pure Python standard library so it runs offline with zero extra dependencies.
"""
import ipaddress
import json
import os
import re
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .config import DATA_DIR

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

_IGNORED_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)

_FILE_EXTENSIONS = frozenset({
    "py", "txt", "log", "json", "yaml", "yml", "md", "php", "sh", "exe",
    "dll", "xlsm", "xlsx", "docx", "pdf", "pptx", "csv", "db", "conf",
    "cfg", "ini", "locked",
})

_RE_IPV4 = re.compile(r"(?<![.\d])(?:\d{1,3}\.){3}\d{1,3}(?![.\d])")
_RE_URL = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)
_RE_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_RE_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)
_RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_RE_MD5 = re.compile(r"(?<![A-Za-z0-9_-])[0-9a-fA-F]{32}(?![A-Za-z0-9_-])")
_RE_SHA256 = re.compile(r"(?<![A-Za-z0-9_-])[0-9a-fA-F]{64}(?![A-Za-z0-9_-])")
_RE_SUSPICIOUS_FILE = re.compile(
    r"\b[A-Za-z0-9_.-]+\.(?:xlsm|docm|pptm|exe|ps1|bat|vbs|sh|php|jsp|aspx)\b",
    re.IGNORECASE,
)
_RE_ATTACK_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)

_BUILTIN_KEV_SEED: Dict[str, Dict[str, str]] = {
    "CVE-2024-21887": {
        "cveID": "CVE-2024-21887",
        "vendorProject": "Ivanti",
        "product": "Connect Secure and Policy Secure",
        "vulnerabilityName": "Ivanti Connect Secure and Policy Secure Command Injection Vulnerability",
        "dateAdded": "2024-01-10",
        "dueDate": "2024-01-31",
        "knownRansomwareCampaignUse": "Known",
        "requiredAction": "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
    },
    "CVE-2021-44228": {
        "cveID": "CVE-2021-44228",
        "vendorProject": "Apache",
        "product": "Log4j2",
        "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
        "dateAdded": "2021-12-10",
        "dueDate": "2021-12-24",
        "knownRansomwareCampaignUse": "Known",
        "requiredAction": "Apply updates per vendor instructions.",
    },
    "CVE-2023-34362": {
        "cveID": "CVE-2023-34362",
        "vendorProject": "Progress",
        "product": "MOVEit Transfer",
        "vulnerabilityName": "Progress MOVEit Transfer SQL Injection Vulnerability",
        "dateAdded": "2023-06-02",
        "dueDate": "2023-06-23",
        "knownRansomwareCampaignUse": "Known",
        "requiredAction": "Apply updates per vendor instructions.",
    },
    "CVE-2023-4966": {
        "cveID": "CVE-2023-4966",
        "vendorProject": "Citrix",
        "product": "NetScaler ADC and NetScaler Gateway",
        "vulnerabilityName": "Citrix NetScaler ADC and NetScaler Gateway Buffer Overflow Vulnerability",
        "dateAdded": "2023-10-18",
        "dueDate": "2023-11-08",
        "knownRansomwareCampaignUse": "Known",
        "requiredAction": "Apply updates per vendor instructions.",
    },
    "CVE-2024-3400": {
        "cveID": "CVE-2024-3400",
        "vendorProject": "Palo Alto Networks",
        "product": "PAN-OS",
        "vulnerabilityName": "Palo Alto Networks PAN-OS Command Injection Vulnerability",
        "dateAdded": "2024-04-12",
        "dueDate": "2024-04-19",
        "knownRansomwareCampaignUse": "Unknown",
        "requiredAction": "Apply updates per vendor instructions.",
    },
}

_ATTACK_CATALOG_CACHE: Optional[Dict[str, Dict[str, Any]]] = None


def _is_valid_domain(candidate: str) -> bool:
    host = candidate.strip(".").lower()
    if not host or "." not in host:
        return False
    try:
        ipaddress.IPv4Address(host)
        return False
    except ValueError:
        pass
    parts = host.split(".")
    tld = parts[-1]
    if tld in _FILE_EXTENSIONS:
        return False
    if any(not p for p in parts):
        return False
    if all(p.isdigit() for p in parts):
        return False
    return True


def extract_iocs(text: str) -> Dict[str, Any]:
    """Extract sorted, deduplicated IOCs from log, email, advisory, or config text."""
    raw = text or ""

    external_ips = set()
    internal_ips = set()
    for m in _RE_IPV4.findall(raw):
        try:
            addr = ipaddress.IPv4Address(m)
        except ValueError:
            continue
        if any(addr in net for net in _IGNORED_NETS) or m.startswith("255."):
            continue
        if any(addr in net for net in _RFC1918_NETS):
            internal_ips.add(m)
        else:
            external_ips.add(m)

    urls = sorted({u.rstrip(".,;:") for u in _RE_URL.findall(raw)})
    emails = sorted({e.lower() for e in _RE_EMAIL.findall(raw)})

    domains = set()
    for d in _RE_DOMAIN.findall(raw):
        if _is_valid_domain(d):
            domains.add(d.lower())
    for e in emails:
        host = e.split("@", 1)[1]
        if _is_valid_domain(host):
            domains.add(host)
    for u in urls:
        host = u.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].split("?", 1)[0]
        if _is_valid_domain(host):
            domains.add(host.lower())

    cves = sorted({c.upper() for c in _RE_CVE.findall(raw)})
    md5s = sorted({h.lower() for h in _RE_MD5.findall(raw) if not h.isdigit()})
    sha256s = sorted({h.lower() for h in _RE_SHA256.findall(raw) if not h.isdigit()})
    suspicious_files = sorted(set(_RE_SUSPICIOUS_FILE.findall(raw)))

    return {
        "external_ips": sorted(external_ips),
        "internal_ips": sorted(internal_ips),
        "urls": urls,
        "emails": emails,
        "domains": sorted(domains),
        "cves": cves,
        "hashes": {"md5": md5s, "sha256": sha256s},
        "suspicious_files": suspicious_files,
    }


def defang(value: str) -> str:
    """Safely defang an IP, domain, URL, or email so it cannot be clicked accidentally."""
    out = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    out = out.replace("@", "[@]").replace(".", "[.]")
    return out


def defang_iocs(iocs: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of `iocs` with external IPs, URLs, domains, and emails defanged."""
    return {
        "external_ips": [defang(v) for v in iocs.get("external_ips", [])],
        "internal_ips": list(iocs.get("internal_ips", [])),
        "urls": [defang(v) for v in iocs.get("urls", [])],
        "emails": [defang(v) for v in iocs.get("emails", [])],
        "domains": [defang(v) for v in iocs.get("domains", [])],
        "cves": list(iocs.get("cves", [])),
        "hashes": {
            "md5": list(iocs.get("hashes", {}).get("md5", [])),
            "sha256": list(iocs.get("hashes", {}).get("sha256", [])),
        },
        "suspicious_files": list(iocs.get("suspicious_files", [])),
    }


def _kev_cache_path() -> str:
    override = os.getenv("FORTIS_KEV_PATH")
    if override:
        return override
    return os.path.join(DATA_DIR, "threat_intel", "cisa_kev.json")


def load_kev_catalog() -> Tuple[Dict[str, Dict[str, Any]], str]:
    """Load the cached CISA KEV JSON if valid, otherwise fall back to built-in seed."""
    cache_path = _kev_cache_path()
    if os.path.isfile(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            vulns = data.get("vulnerabilities")
            if isinstance(vulns, list) and vulns:
                by_cve = {
                    str(v["cveID"]).upper(): v
                    for v in vulns
                    if isinstance(v, dict) and v.get("cveID")
                }
                if by_cve:
                    return by_cve, "cisa_kev_cache"
        except (OSError, json.JSONDecodeError, TypeError, KeyError):
            pass
    return {k: dict(v) for k, v in _BUILTIN_KEV_SEED.items()}, "builtin_kev_seed"


def refresh_kev_catalog(timeout: float = 15.0) -> Dict[str, Any]:
    """Fetch the latest CISA KEV JSON feed and persist it locally."""
    req = urllib.request.Request(
        CISA_KEV_URL,
        headers={"User-Agent": "Fortis-SOC-Advisor/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw_bytes = resp.read()
    data = json.loads(raw_bytes.decode("utf-8"))
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns:
        raise ValueError("Invalid CISA KEV payload: missing non-empty 'vulnerabilities' list")

    cache_path = _kev_cache_path()
    parent = os.path.dirname(os.path.abspath(cache_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(cache_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)

    return {
        "count": len(vulns),
        "catalog_version": data.get("catalogVersion"),
        "path": cache_path,
        "source": "cisa_live",
    }


def enrich_cves(cves: List[str]) -> List[Dict[str, Any]]:
    """Check each CVE against the CISA KEV catalog and return structured metadata."""
    catalog, source = load_kev_catalog()
    results: List[Dict[str, Any]] = []
    for cve in sorted({c.upper() for c in cves}):
        hit = catalog.get(cve)
        if hit:
            results.append({
                "cve_id": cve,
                "in_cisa_kev": True,
                "vendor": hit.get("vendorProject"),
                "product": hit.get("product"),
                "vulnerability_name": hit.get("vulnerabilityName"),
                "date_added": hit.get("dateAdded"),
                "due_date": hit.get("dueDate"),
                "known_ransomware_use": hit.get("knownRansomwareCampaignUse"),
                "required_action": hit.get("requiredAction"),
                "source": source,
            })
        else:
            results.append({
                "cve_id": cve,
                "in_cisa_kev": False,
                "vendor": None,
                "product": None,
                "vulnerability_name": None,
                "date_added": None,
                "due_date": None,
                "known_ransomware_use": None,
                "required_action": None,
                "source": source,
            })
    return results


def load_attack_catalog() -> Dict[str, Dict[str, Any]]:
    """Load Fortis's seeded MITRE ATT&CK catalog keyed by uppercase technique/tactic ID."""
    global _ATTACK_CATALOG_CACHE
    if _ATTACK_CATALOG_CACHE is None:
        path = os.path.join(os.path.dirname(__file__), "frameworks", "mitre_attack.json")
        with open(path, "r", encoding="utf-8") as fh:
            entries = json.load(fh)
        _ATTACK_CATALOG_CACHE = {
            str(item["id"]).upper(): item
            for item in entries
            if isinstance(item, dict) and item.get("id")
        }
    return _ATTACK_CATALOG_CACHE


def _accepted_valid_account(text: str) -> bool:
    has_accepted = bool(re.search(r"Accepted password", text, re.IGNORECASE))
    if not has_accepted:
        return False
    return bool(re.search(r"Failed password|\bsvc_[A-Za-z0-9_-]+", text, re.IGNORECASE))


_ATTACK_RULES: List[Tuple[str, str, str]] = [
    (r"Failed password", "T1110", "Repeated SSH failed password attempts"),
    (r"\b(?:useradd|adduser|net\s+user\s+\S+\s+/add)\b", "T1136", "Local account creation command observed"),
    (r"\b(?:cron\[|crontab|schtasks)\b", "T1053", "Scheduled task or cron job modification"),
    (r"(?:dport=445|\bSMB\b|TCP\s*3389|\bRDP\b)", "T1021", "Remote service lateral movement indicator (SMB/RDP)"),
    (r"(?:curl\s+.*\|\s*(?:ba)?sh|wget\s+http|beacon\.sh)", "T1105", "Remote tool/payload transfer command"),
    (r"(?:curl\s+.*\|\s*(?:ba)?sh|wget\s+http|beacon\.sh)", "T1059", "Shell script execution via curl/shell"),
    (r"(?:spf=fail|dkim=fail|dmarc=fail|Enable Content|\.xlsm\b)", "T1566", "Phishing authentication failure or macro attachment"),
    (r"\b(?:Nikto|sqlmap|Nmap)\b", "T1595", "Automated vulnerability or web scanner User-Agent"),
    (
        r"(?:UNION\s+SELECT|\.\./\.\./etc/passwd|cmd\.php|CVE-2024-21887|command injection)",
        "T1190",
        "Public-facing application exploit pattern (SQLi/traversal/webshell/RCE)",
    ),
    (r"(?:/etc/shadow|\bmimikatz\b|\blsass\b)", "T1003", "Credential store or OS secret access"),
    (r"(?:-EncodedCommand\b|\s-enc\b|powershell\.exe)", "T1027", "Encoded or obfuscated PowerShell indicator"),
    (r"(?:-EncodedCommand\b|\s-enc\b|powershell\.exe)", "T1059", "PowerShell command interpreter execution"),
    (r"(?:\.locked\b|ransom note|file encryption)", "T1486", "Ransomware file encryption indicator"),
]


def map_indicators_to_attack(text: str) -> List[Dict[str, str]]:
    """Map observed log/advisory patterns to verified MITRE ATT&CK techniques."""
    raw = text or ""
    catalog = load_attack_catalog()
    matched_by_id: Dict[str, Dict[str, str]] = {}

    def _add(tid: str, reason: str) -> None:
        entry = catalog.get(tid.upper())
        if not entry or tid in matched_by_id:
            return
        matched_by_id[tid] = {
            "id": tid,
            "title": entry["title"],
            "reason": reason,
            "source_url": entry.get("source_url", ""),
        }

    for pattern, tid, reason in _ATTACK_RULES:
        if re.search(pattern, raw, re.IGNORECASE):
            _add(tid, reason)

    if _accepted_valid_account(raw):
        _add("T1078", "Accepted login following brute force or on service account")

    return list(matched_by_id.values())


def verify_attack_ids(text: str) -> Dict[str, List[str]]:
    """Extract all TXXXX[.XXX] IDs from text and check base IDs against mitre_attack.json."""
    catalog = load_attack_catalog()
    cited = sorted({m.upper() for m in _RE_ATTACK_ID.findall(text or "")})
    verified: List[str] = []
    unverified: List[str] = []
    for tid in cited:
        base_id = tid.split(".", 1)[0]
        if base_id in catalog:
            verified.append(tid)
        else:
            unverified.append(tid)
    return {"cited": cited, "verified": verified, "unverified": unverified}


def analyze_soc_artifacts(text: str) -> Dict[str, Any]:
    """Run full deterministic SOC intelligence extraction and enrichment on text."""
    iocs = extract_iocs(text)
    defanged_iocs = defang_iocs(iocs)
    kev_enrichment = enrich_cves(iocs["cves"])
    attack_mappings = map_indicators_to_attack(text)

    return {
        "iocs": iocs,
        "defanged_iocs": defanged_iocs,
        "kev_enrichment": kev_enrichment,
        "attack_mappings": attack_mappings,
        "summary": {
            "external_ip_count": len(iocs["external_ips"]),
            "internal_ip_count": len(iocs["internal_ips"]),
            "domain_count": len(iocs["domains"]),
            "url_count": len(iocs["urls"]),
            "cve_count": len(iocs["cves"]),
            "kev_hit_count": sum(1 for item in kev_enrichment if item["in_cisa_kev"]),
            "attack_technique_count": len(attack_mappings),
        },
    }
