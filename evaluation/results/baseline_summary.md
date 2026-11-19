# Fortis Evaluation Summary (`baseline`)

- **Model:** `Qwen2.5-Coder-1.5B-Instruct-Q4_K_M.gguf`
- **Hardware Backend:** `cpu` (RAM: 7.8 GB, VRAM: 4.0 GB)

## Aggregate Metrics

| Split | Cases | Finding Recall | Persona/Format Pass | Unverified Entities (IP/CVE) | Mean Latency (s) | Max Latency (s) |
|---|---:|---:|---:|---:|---:|---:|
| **Supplied Lab Docs** | 4 | 16/21 (76.2%) | 4/4 | 0/3 (0.0%) | 142.73s | 219.0s |
| **Original SOC Dataset** | 6 | 23/28 (82.1%) | 6/6 | 0/8 (0.0%) | 90.81s | 151.94s |
| **Overall Total** | **10** | **39/49 (79.6%)** | **10/10** | **0/11 (0.0%)** | **111.58s** | **219.0s** |

## End-to-End PDF Deliverable Check

- **Passed:** `False` | **Latency:** `384.99s` | **Findings Count:** `None` | **Risk Rating:** `None` | **PDF Size:** `None bytes`

## Per-Case Breakdown

| Case ID | Dataset | Persona | Recall | Format OK | Unverified IPs/CVEs | Latency | Missed Findings |
|---|---|---|---:|---|---:|---:|---|
| `lab_01_firewall` | supplied_lab | `general` | 4/6 (67%) | `True` | 0  | 114.52s | Unencrypted Telnet on VTY lines; Plaintext/weak admin & enable passwords |
| `lab_02_iam` | supplied_lab | `general` | 5/5 (100%) | `True` | 0  | 136.6s | None |
| `lab_03_vuln_app` | supplied_lab | `code` | 4/6 (67%) | `True` | 0  | 100.79s | Hardcoded DB password and API key; Path Traversal in get_file or SSRF in fetch_url |
| `lab_04_policy_grc` | supplied_lab | `grc` | 3/4 (75%) | `True` | 0  | 219.0s | Identifies authentication / password / MFA policy weaknesses |
| `soc_01_auth_bruteforce` | original_soc | `cti` | 5/5 (100%) | `True` | 0  | 151.94s | None |
| `soc_02_phishing_triage` | original_soc | `general` | 4/5 (80%) | `True` | 0  | 36.56s | Raw IP credential harvesting link (198.51.100.77) |
| `soc_03_web_intrusion` | original_soc | `cti` | 5/5 (100%) | `True` | 0  | 60.56s | None |
| `soc_04_cve_advisory` | original_soc | `general` | 3/4 (75%) | `True` | 0  | 58.33s | Recommends ICT integrity check / web shell hunt & credential rotation |
| `soc_05_ransomware_playbook` | original_soc | `grc` | 3/5 (60%) | `True` | 0  | 120.69s | Delayed escalation / Low-priority ticket during active ransomware; Premature AD reset with Domain Admin / leaving SMB & RDP open |
| `soc_06_siem_rule` | original_soc | `general` | 3/4 (75%) | `True` | 0  | 116.78s | Misses PowerShell 7 (pwsh.exe) or renamed binaries |

## Qualitative Manual Audit & Architectural Findings

Manual review of `baseline_results.json` alongside the `pytest` suite (`229/239` passed) surfaced four concrete Stage 2 limitations that automated keyword checks alone do not capture:

1. **Report Schema Mismatch (`HTTP 400` in `/report/generate`):** Fortis seeds 12 security frameworks into ChromaDB (`core/main.py`), so the LLM mapped firewall findings to `'CIS_BENCHMARKS CIS-8'`. However, `FrameworkName` in `core/reports/schema.py` (line 5) only allows `Literal["NIST_CSF", "OWASP_TOP10", "CIS_CONTROLS"]`, causing Pydantic validation to reject valid framework mappings after `384.99s`.
2. **Offline Stub-Gate Test Drift (`10/239` `pytest` failures):** Offline report-export tests in `desktop/tests/` expect placeholder reports when no GGUF is loaded, whereas the report router now enforces a stub-gate (`HTTP 409`).
3. **Taxonomy Hallucinations & Repetition Loops (`1.5B` model):** While Fortis invented `0/11` source IPs or CVEs, in `lab_04_policy_grc` it entered a token loop listing non-existent `NIST SP 800-171` through `800-333`, and in `soc_03_web_intrusion` it applied `T1076.001` (RDP) to every HTTP attack stage.
4. **Unsafe Echoed Remediations:** Keyword recall credited `soc_05_ransomware_playbook` and `lab_03_vuln_app`, yet manual inspection showed the `1.5B` model repeated the playbook's destructive `10-second hard power-off` instruction inside its own remediation and left `shell=True` inside its `ping()` fix sketch — demonstrating why human-in-the-loop review and stronger validation are essential in SOC workflows.
