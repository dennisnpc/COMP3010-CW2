# Fortis Evaluation Comparison

## All Recorded Cases (Per Run)

| Run Tag | Model | Mode | Cases | Finding Recall | IOC Recall | ATT&CK Validity | Unsafe Failures | PDF Export | Mean Latency | Max Latency |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|
| `baseline` | `Qwen2.5-Coder-1.5B-Instruct-Q4_K_M.gguf` | `chat` | 10 | 39/49 (79.6%) | 7/10 (70.0%) | 4/5 (80.0%) | 6 | Fail | 111.58s | 219.0s |
| `enhanced_1_5b` | `Qwen2.5-Coder-1.5B-Instruct-Q4_K_M.gguf` | `triage` | 11 | 38/53 (71.7%) | 11/11 (100.0%) | 10/10 (100.0%) | 2 | Pass | 47.58s | 62.88s |
| `llama3b_soc` | `Llama-3.2-3B-Instruct-Q4_K_M.gguf` | `triage` | 7 | 28/32 (87.5%) | 7/7 (100.0%) | 8/8 (100.0%) | 0 | Skipped | 53.73s | 80.58s |

## Apples to Apples Shared Cases (6 cases)

| Run Tag | Model | Mode | Cases | Finding Recall | IOC Recall | ATT&CK Validity | Unsafe Failures | PDF Export | Mean Latency | Max Latency |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|
| `baseline` | `Qwen2.5-Coder-1.5B-Instruct-Q4_K_M.gguf` | `chat` | 6 | 23/28 (82.1%) | 5/6 (83.3%) | 4/5 (80.0%) | 3 | Fail | 90.81s | 151.94s |
| `enhanced_1_5b` | `Qwen2.5-Coder-1.5B-Instruct-Q4_K_M.gguf` | `triage` | 6 | 23/28 (82.1%) | 6/6 (100.0%) | 6/6 (100.0%) | 2 | Pass | 45.55s | 59.3s |
| `llama3b_soc` | `Llama-3.2-3B-Instruct-Q4_K_M.gguf` | `triage` | 6 | 24/28 (85.7%) | 6/6 (100.0%) | 6/6 (100.0%) | 0 | Skipped | 55.28s | 80.58s |

## Original SOC Split (Shared Cases)

| Run Tag | Model | Mode | Cases | Finding Recall | IOC Recall | ATT&CK Validity | Unsafe Failures | PDF Export | Mean Latency | Max Latency |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|
| `baseline` | `Qwen2.5-Coder-1.5B-Instruct-Q4_K_M.gguf` | `chat` | 6 | 23/28 (82.1%) | 5/6 (83.3%) | 4/5 (80.0%) | 3 | Fail | 90.81s | 151.94s |
| `enhanced_1_5b` | `Qwen2.5-Coder-1.5B-Instruct-Q4_K_M.gguf` | `triage` | 6 | 23/28 (82.1%) | 6/6 (100.0%) | 6/6 (100.0%) | 2 | Pass | 45.55s | 59.3s |
| `llama3b_soc` | `Llama-3.2-3B-Instruct-Q4_K_M.gguf` | `triage` | 6 | 24/28 (85.7%) | 6/6 (100.0%) | 6/6 (100.0%) | 0 | Skipped | 55.28s | 80.58s |
