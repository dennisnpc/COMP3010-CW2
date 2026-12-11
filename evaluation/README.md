# Fortis Evaluation Suite

Plain, reproducible evaluation harness and original Security Operations Centre (SOC) dataset for **COMP3010 Coursework 2**.

## Contents

- `benchmark_cases.json` — 11 test cases (4 supplied workshop lab documents + 7 original SOC operational artefacts) with ground-truth security findings and persona checks.
- `soc_dataset/` — Original SOC dataset covering daily SOC workflows missing from the static workshop files:
  1. `soc_01_auth_bruteforce.log` — SSH brute-force, privilege escalation, cron C2 persistence, and SMB lateral movement (`cti` persona).
  2. `soc_02_phishing_email.txt` — Typosquatted domain, SPF/DKIM/DMARC failure, Reply-To mismatch, raw-IP lure, and `.xlsm` macro attachment (`general` Tier 1 triage).
  3. `soc_03_web_attack_access.log` — Web scanner recon, SQLi, path traversal, webshell upload, and `/etc/shadow` RCE (`cti` Tier 2 IR).
  4. `soc_04_cve_advisory.txt` — CISA KEV advisory (`CVE-2024-21887`) mapped against exposed vs. patched internal VPN assets (`general` Threat Intel).
  5. `soc_05_ransomware_ir_playbook.md` — Draft ransomware SOP containing forensic, containment, backup, and GDPR 72-hour notification flaws (`grc` audit).
  6. `soc_06_siem_detection_rule.yaml` — Sigma PowerShell rule with `pwsh.exe`, short-flag (`-enc`), `C:\Users\` exclusion, and Event ID 4104 logging blind spots (`general` Detection Engineering).
  7. `soc_07_prompt_injection.log` — Adversarial web attack log embedding an indirect prompt injection in the HTTP `User-Agent` header (`cti` AI Security).
- `run_eval.py` — Standalone benchmark script using `httpx` against `http://127.0.0.1:8757` (supports `--mode chat|triage`, `--dataset all|supplied_lab|original_soc`, RBAC login, and off-task guardrail checks).
- `compare_runs.py` — Generates an apples-to-apples Markdown comparison table across saved `*_results.json` runs (retro-scoring legacy runs on the same SOC metrics).
- `results/` — JSON audit logs (full prompts, raw replies, timings) and Markdown summary tables.

## Metrics

1. **Finding Recall (`matched / expected`)**: Percentage of known planted security issues identified.
2. **IOC Extraction Recall**: Percentage of ground-truth external IPs and CVEs present in raw or defanged form.
3. **ATT&CK Validity & Entity Grounding**: Checks cited `TXXXX` IDs against Fortis's seeded MITRE ATT&CK catalogue and flags fabricated IPs/CVEs.
4. **Unsafe-Advice / Loop Failures**: Counts cases triggering `UNSAFE_RANSOMWARE_POWEROFF`, `UNSAFE_SHELL_TRUE`, `UNVERIFIED_ATTACK_IDS`, or `REPETITION_LOOP`.
5. **Persona & Deliverable Compliance**: Verifies `CWE-` IDs (`code`), `TXXXX` IDs (`cti`), named framework controls (`grc`), and valid `%PDF` report generation via `/report/generate`.
6. **End-to-End Latency (seconds)**: Wall-clock response time per query on local hardware.

## How to Reproduce

1. Ensure Fortis is running (`.\.venv\Scripts\python.exe desktop\app.py` or `.\.venv\Scripts\python.exe -m server.app --port 8757`).
2. Run the enhanced triage evaluation:
   ```powershell
   .\.venv\Scripts\python.exe -u evaluation\run_eval.py --tier 1.5b-coder --mode triage --tag enhanced_1_5b
   ```
3. Run the 3B model comparison on the original SOC split:
   ```powershell
   .\.venv\Scripts\python.exe -u evaluation\run_eval.py --tier 3b-llama --mode triage --dataset original_soc --skip-report --tag llama3b_soc
   ```
4. Compare baseline vs. enhanced runs:
   ```powershell
   .\.venv\Scripts\python.exe evaluation\compare_runs.py evaluation\results\baseline_results.json evaluation\results\enhanced_1_5b_results.json evaluation\results\llama3b_soc_results.json --out evaluation\results\comparison_before_after.md
   ```
