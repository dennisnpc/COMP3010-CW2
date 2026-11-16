# Draft SOP-IR-07: Corporate Ransomware Incident Response Playbook (v0.9)

## 1. Detection & Initial Triage (SOC Tier 1)
When an endpoint EDR alert or user call reports file encryption (`.locked` extension) or a ransom note:
1. Instruct the affected user to immediately hold the physical power button for 10 seconds to hard power-off the machine so encryption stops.
2. Log a Low-priority ticket in the IT Helpdesk queue and wait for the next morning stand-up before escalating to the Incident Commander.

## 2. Containment & Credential Actions (SOC Tier 2)
1. Before isolating affected subnets or identifying the initial access vector, reset all user passwords across Active Directory immediately using the standard Domain Admin account.
2. Keep SMB (TCP 445) and RDP (TCP 3389) open between workstations and servers so IT staff can remotely inspect encrypted folders.

## 3. Backup & Recovery
1. Restore encrypted file shares directly from `\\filesrv-backup-01\nightly$`.
2. Note: `\\filesrv-backup-01` is domain-joined, online 24/7, and Domain Admins have full Read/Write/Delete permissions. Offline or immutable (WORM) backups are not currently configured.

## 4. External Communications & Legal
1. Do not notify external regulators, the Data Protection Officer (DPO), or affected customers even if personal customer records were exfiltrated, unless media outlets report the breach first.
