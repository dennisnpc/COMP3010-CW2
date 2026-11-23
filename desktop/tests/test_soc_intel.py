"""Offline unit tests for core/soc_intel.py (IOC extraction, defanging, CISA KEV, ATT&CK)."""
import json
import os

from core import soc_intel

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SOC_DIR = os.path.join(REPO_ROOT, "evaluation", "soc_dataset")
LAB_DIR = os.path.join(REPO_ROOT, "training", "sample-lab-docs")


def _read_fixture(base_dir: str, filename: str) -> str:
    with open(os.path.join(base_dir, filename), "r", encoding="utf-8") as fh:
        return fh.read()


def test_soc_01_auth_bruteforce_iocs_and_attack():
    text = _read_fixture(SOC_DIR, "soc_01_auth_bruteforce.log")
    result = soc_intel.analyze_soc_artifacts(text)

    assert result["iocs"]["external_ips"] == ["185.220.101.42"]
    assert result["iocs"]["internal_ips"] == ["10.10.10.5", "10.10.20.15"]
    assert "185[.]220[.]101[.]42" in result["defanged_iocs"]["external_ips"]
    assert "beacon.sh" not in result["iocs"]["domains"]
    assert "beacon.sh" in result["iocs"]["suspicious_files"]

    tids = {m["id"] for m in result["attack_mappings"]}
    assert {"T1110", "T1078", "T1136", "T1053", "T1021", "T1105"}.issubset(tids)


def test_soc_02_phishing_email_defang_and_attack():
    text = _read_fixture(SOC_DIR, "soc_02_phishing_email.txt")
    result = soc_intel.analyze_soc_artifacts(text)

    assert "198.51.100.77" in result["iocs"]["external_ips"]
    assert "203.0.113.88" in result["iocs"]["external_ips"]
    assert "micros0ft-verify-login.com" in result["iocs"]["domains"]
    assert "evil-mailer.ru" in result["iocs"]["domains"]
    assert "Q4_Remittance_Macro_Invoice.xlsm" not in result["iocs"]["domains"]
    assert "Q4_Remittance_Macro_Invoice.xlsm" in result["iocs"]["suspicious_files"]
    assert (
        "hxxp://198[.]51[.]100[.]77/office365/reverify-login"
        in result["defanged_iocs"]["urls"]
    )

    tids = {m["id"] for m in result["attack_mappings"]}
    assert "T1566" in tids


def test_soc_03_web_attack_log_iocs_and_attack():
    text = _read_fixture(SOC_DIR, "soc_03_web_attack_access.log")
    result = soc_intel.analyze_soc_artifacts(text)

    assert result["iocs"]["external_ips"] == ["91.214.124.88"]
    assert "cmd.php" not in result["iocs"]["domains"]
    assert "products.php" not in result["iocs"]["domains"]
    assert "cmd.php" in result["iocs"]["suspicious_files"]

    tids = {m["id"] for m in result["attack_mappings"]}
    assert {"T1595", "T1190", "T1003"}.issubset(tids)


def test_soc_04_cve_advisory_and_custom_kev_cache(tmp_path, monkeypatch):
    text = _read_fixture(SOC_DIR, "soc_04_cve_advisory.txt")

    # Point FORTIS_KEV_PATH to a nonexistent file to test built-in seed fallback first
    missing_cache = tmp_path / "missing_kev.json"
    monkeypatch.setenv("FORTIS_KEV_PATH", str(missing_cache))

    result = soc_intel.analyze_soc_artifacts(text + "\nCVE-2099-99999")
    kev_by_id = {row["cve_id"]: row for row in result["kev_enrichment"]}

    assert kev_by_id["CVE-2024-21887"]["in_cisa_kev"] is True
    assert kev_by_id["CVE-2024-21887"]["source"] == "builtin_kev_seed"
    assert kev_by_id["CVE-2099-99999"]["in_cisa_kev"] is False

    # Now write a custom KEV cache JSON and verify it overrides the seed
    custom_cache = tmp_path / "custom_kev.json"
    custom_cache.write_text(
        json.dumps(
            {
                "catalogVersion": "test-1.0",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2099-99999",
                        "vendorProject": "Acme",
                        "product": "Gateway",
                        "vulnerabilityName": "Custom Test KEV Entry",
                        "dateAdded": "2024-01-01",
                        "dueDate": "2024-01-15",
                        "knownRansomwareCampaignUse": "Unknown",
                        "requiredAction": "Patch immediately.",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("FORTIS_KEV_PATH", str(custom_cache))

    enriched = soc_intel.enrich_cves(["CVE-2024-21887", "CVE-2099-99999"])
    enriched_map = {row["cve_id"]: row for row in enriched}
    assert enriched_map["CVE-2099-99999"]["in_cisa_kev"] is True
    assert enriched_map["CVE-2099-99999"]["source"] == "cisa_kev_cache"
    assert enriched_map["CVE-2099-99999"]["vendor"] == "Acme"
    assert enriched_map["CVE-2024-21887"]["in_cisa_kev"] is False


def test_verify_attack_ids_flags_unverified():
    reply = "Observed T1110 brute force and T1059.001 shell, plus bogus T1076.001."
    res = soc_intel.verify_attack_ids(reply)

    assert res["cited"] == ["T1059.001", "T1076.001", "T1110"]
    assert res["verified"] == ["T1059.001", "T1110"]
    assert res["unverified"] == ["T1076.001"]


def test_hash_extraction_excludes_api_keys():
    md5_sample = "d41d8cd98f00b204e9800998ecf8427e"
    sha256_sample = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    vuln_app_text = _read_fixture(LAB_DIR, "vulnerable-app.py")

    combined = f"{vuln_app_text}\nmd5={md5_sample}\nsha256={sha256_sample}\n"
    iocs = soc_intel.extract_iocs(combined)

    assert iocs["hashes"]["md5"] == [md5_sample]
    assert iocs["hashes"]["sha256"] == [sha256_sample]
    assert "1234567890abcdef1234567890abcdef" not in iocs["hashes"]["md5"]
