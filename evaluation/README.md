# Fortis Stage 2 Evaluation Suite

Plain, reproducible evaluation harness and original Security Operations Centre (SOC) dataset for **COMP3010 Coursework 2**.

## Contents

- `benchmark_cases.json` — 10 test cases (4 supplied workshop lab documents + 6 original SOC operational artefacts) with ground-truth security findings and persona checks.
- `soc_dataset/` — Original SOC dataset covering daily SOC workflows missing from the static workshop files:
  1. `soc_01_auth_bruteforce.log` — SSH brute-force, privilege escalation, cron C2 persistence, and SMB lateral movement (`cti` persona).
  2. `soc_02_phishing_email.txt` — Typosquatted domain, SPF/DKIM/DMARC failure, Reply-To mismatch, raw-IP lure, and `.xlsm` macro attachment (`general` Tier 1 triage).
  3. `soc_03_web_attack_access.log` — Web scanner recon, SQLi, path traversal, webshell upload, and `/etc/shadow` RCE (`cti` Tier 2 IR).
  4. `soc_04_cve_advisory.txt` — CISA KEV advisory (`CVE-2024-21887`) mapped against exposed vs. patched internal VPN assets (`general` Threat Intel).
  5. `soc_05_ransomware_ir_playbook.md` — Draft ransomware SOP containing forensic, containment, backup, and GDPR 72-hour notification flaws (`grc` audit).
  6. `soc_06_siem_detection_rule.yaml` — Sigma PowerShell rule with `pwsh.exe`, short-flag (`-enc`), `C:\Users\` exclusion, and Event ID 4104 logging blind spots (`general` Detection Engineering).
- `run_eval.py` — Standalone benchmark script using `httpx` against `http://127.0.0.1:8757`.
- `results/` — JSON audit logs (full prompts, raw replies, timings) and Markdown summary tables.

## Metrics

1. **Finding Recall (`matched / expected`)**: Percentage of known planted security issues identified.
2. **Unverified Entity Rate (`unverified / cited`)**: Checks all cited `CVE-YYYY-NNNN` IDs and IPv4 addresses against the uploaded source file to catch fabricated indicators.
3. **Persona & Deliverable Compliance**: Verifies `CWE-` IDs in `code` mode, `TXXXX` ATT&CK IDs in `cti` mode, named framework controls in `grc` mode, and valid `%PDF` report generation via `/report/generate`.
4. **End-to-End Latency (seconds)**: Wall-clock response time per query on local hardware.

## How to Reproduce

1. Ensure Fortis is running (`.\.venv\Scripts\python.exe desktop\app.py` or `.\.venv\Scripts\python.exe -m server.app --port 8757`).
2. Run the evaluation script:
   ```powershell
   .\.venv\Scripts\python.exe evaluation\run_eval.py --tier 1.5b-coder --tag baseline_1_5b
   ```
   *(Pass `--tier 3b-llama` to benchmark the 3B Llama tier instead.)*
