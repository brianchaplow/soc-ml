# v4 Diverse Attack Campaign Design

**Date:** 2026-03-02
**Author:** Brian Chaplow
**Status:** Approved

## Goal

Design and execute a 16-day multi-framework attack campaign to generate behaviorally diverse ML training data. The v3 model (PR-AUC 0.9998) is overfit to Caldera behavioral uniformity — 2 features account for 94.5% of SHAP importance. This campaign forces the model to learn attack *behaviors* across frameworks, tools, protocols, and timing profiles rather than memorizing "what Caldera looks like."

## Context

- **Current model:** v3 XGBoost, PR-AUC 0.9998, 102 features, deployed to brisket ml-scorer:5002
- **Problem:** `avg_pkt_size_toclient` + `dest_is_web` = 94.5% SHAP importance (Caldera uniformity)
- **Root cause:** v3 trained exclusively on Caldera ground truth (Feb 9-13, 2026). All attacks came from one framework using HTTP-based Sandcat agents with uniform beacon intervals
- **LSTM/CNN evaluated and rejected:** Per-record deep learning offers no advantage over existing MLP (PR-AUC 0.976). True sequential LSTM requires streaming architecture. The problem is data diversity, not model architecture

## Infrastructure

### Attack Platform
- **sear** (10.10.20.20) — Kali Linux, VLAN 20

### Targets (VLAN 40 — 10.10.40.0/24)

| IP | Host | Services |
|----|------|----------|
| 10.10.40.10 | DVWA + Juice Shop | HTTP :80, :3000 |
| 10.10.40.20 | Metasploitable 3 (Linux) | SSH, FTP, Telnet, MySQL, PostgreSQL, Tomcat, RMI, Distcc |
| 10.10.40.21 | Metasploitable 3 (Windows) | RDP, SMB, IIS, WinRM, FTP, GlassFish, Jenkins, Struts, Elasticsearch |
| 10.10.40.30 | WordPress | HTTP :80 |
| 10.10.40.31 | crAPI | HTTP :80, HTTPS :443 |
| 10.10.40.32 | vsftpd | FTP :21 |
| 10.10.40.33 | WAF/Honeypot | HTTP :8080 (ModSecurity) |
| 10.10.40.42 | SMTP | SMTP :25 |
| 10.10.40.43 | SNMPd | SNMP :161/UDP |

### Active Directory (VLAN 30)

| IP | Host | Services |
|----|------|----------|
| 10.10.30.40 | DC01 | LDAP, Kerberos, DNS, SMB, WinRM |
| 10.10.30.41 | WS01 | RDP, SMB, WinRM |

## New Framework Installations (Day 0)

### Sliver C2 (on sear)
```bash
curl https://sliver.sh/install | sudo bash
```
- Generate implants for 4 transports: mTLS, HTTP, DNS, WireGuard
- Both session-mode (persistent) and beacon-mode (periodic with jitter)
- Windows implants for MS3 Windows/DC01/WS01, Linux for MS3 Linux

### Atomic Red Team (on DC01 + WS01)
```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
```
- Pre-select network-generating atomics: T1046, T1021.*, T1048, T1071, T1003, T1110, T1558
- Skip host-only atomics (no Suricata/Zeek visibility)

### Python API Wrappers (on sear)
```bash
pip install pymetasploit3 sliver-py
```

### Metasploit RPC (on sear)
```bash
msfrpcd -P <password> -S -a 127.0.0.1
```

### Pre-Campaign Verification
- Restart DC01, WS01 on Proxmox
- Ping sweep all targets from sear
- Test attack per target → verify in `wazuh-alerts-4.x-*` within 5 minutes
- Verify Zeek conn.log flowing to `zeek-conn` index
- Snapshot all VMs on Proxmox
- Start fresh attack_log.csv for v4 campaign

## Campaign Schedule (16 Days)

| Day | Phase | Focus | Frameworks/Tools |
|-----|-------|-------|-----------------|
| **0** | **Setup** | Install Sliver, Atomic Red Team, pymetasploit3, sliver-py. Restart DC01/WS01. Snapshot VMs. Verify detection pipeline. | — |
| **1-2** | **Phase 1: Metasploit** | Exploit-heavy. Exploit known vulns on MS3 Linux/Windows, service scanners, Meterpreter sessions (reverse_tcp, reverse_http, reverse_https). Post-exploitation enumeration. | Metasploit (RC files + RPC API) |
| **3-4** | **Phase 2: Manual/Scripted** | Web attacks (SQLi, XSS, LFI, command injection against DVWA/Juice Shop/crAPI), brute force (hydra, medusa, ncrack across SSH/FTP/RDP/MySQL), directory busting (gobuster, feroxbuster, ffuf), recon scans (nmap timing variants, masscan). | Existing run_attack.sh scripts, Impacket |
| **5-6** | **Phase 3: Sliver C2** | Deploy implants via mTLS, HTTP, DNS, and WireGuard transports. Beacon mode with varied jitter. Execute post-exploitation through each transport. C2-heavy traffic with diverse protocol signatures. | Sliver |
| **7** | **Phase 4: Caldera (diversified)** | Re-run Caldera with Manx agent (TCP reverse shell) instead of Sandcat (HTTP). Different adversary profiles. Varied beacon intervals (15s-300s with jitter). | Caldera |
| **8-9** | **Phase 5: Atomic Red Team** | Execute network-generating ATT&CK atomics on DC01/WS01. Credential attacks (Kerberoasting, AS-REP roast, DCSync). Lateral movement (PSExec, WMI, WinRM). Discovery techniques. | Atomic Red Team (PowerShell) |
| **10-11** | **Phase 6: AD & Lateral Movement** | Full AD attack chain from sear: LDAP enum, BloodHound, Kerbrute, CrackMapExec spray, Impacket lateral movement (psexec, wmiexec, smbexec, atexec, dcomexec). Pass-the-hash. | Impacket, CrackMapExec, Kerbrute, Certipy |
| **12-13** | **Phase 7: Exfil & Evasion** | Data exfiltration (DNS tunneling via iodine/dnscat2, HTTP exfil, ICMP tunneling). IDS evasion techniques (fragmentation, decoy scans, encoding, slow scans). WAF bypass attacks against honeypot. | Manual scripts, iodine, dnscat2, ptunnel |
| **14-15** | **Phase 8: Mixed Blitz** | Randomized mix of all previous categories. Multiple tools running concurrently. Simulates realistic "noisy attacker" scenario. Fills gaps from earlier phases. | All frameworks |

**Benign baseline:** Normal traffic runs continuously throughout all 16 days — DNS queries, web browsing, SMB file access, SSH sessions, Windows domain operations (GPO, auth, replication).

**Rest periods:** 4-6 hour gaps between phases to build clean benign windows and let the detection pipeline catch up.

**Holdout strategy:** Reserve a small set of Day 15 attacks using a tool/technique combination not used elsewhere (e.g., Havoc C2 or Empire stager). Exclude from training entirely for generalization testing.

## Unified Ground Truth Correlator

### Data Sources

| Source | Timestamp Capture | Format |
|--------|------------------|--------|
| **attack_log.csv** | run_attack.sh wrapper | CSV |
| **Caldera REST API** | /api/v2/operations link times | JSON via REST |
| **Metasploit RPC** | pymetasploit3 wrapper | Python → JSON |
| **Sliver gRPC** | sliver-py wrapper | Python → JSON |
| **Atomic Red Team** | PowerShell wrapper script | CSV exported via SMB/WinRM |

### Enhanced attack_log.csv Schema

```
attack_id,timestamp_start,timestamp_end,category,subcategory,technique_id,tool,
source_ip,target_ip,target_port,target_service,success,notes,framework,campaign_id
```

New columns: `framework` (caldera, metasploit, sliver, atomic, manual), `campaign_id`

### Module: src/data/unified_ground_truth.py

```
UnifiedCorrelator
  ├── load_attack_log()        # CSV source (manual/scripted attacks)
  ├── load_caldera()           # Caldera REST API (reuses CalderaCorrelator)
  ├── load_metasploit()        # Metasploit RPC session logs
  ├── load_sliver()            # Sliver gRPC session logs
  ├── load_atomic()            # Atomic Red Team execution logs
  ├── merge_all_sources()      # Dedup, merge into single operations DataFrame
  └── label_dataframe()        # Time-window matching (±30s) against alerts
```

Normalizes all sources to common schema:
- `timestamp_start`, `timestamp_end` (UTC)
- `source_ip`, `target_ip`
- `technique_id` (MITRE ATT&CK)
- `framework`, `tool`, `campaign_id`

Labeling logic: vectorized NumPy time-window matching (same as CalderaCorrelator). Alert = `attack_confirmed=True` if within ±30s of any operation where IPs match.

Output fields added to alert DataFrame:
- `attack_framework`: which framework generated this attack
- `attack_tool`: specific tool used

These are available for analysis but **excluded from training features**.

### CLI Usage
```bash
python -m src.data.unified_ground_truth \
  --campaign-id v4_diverse_202603 \
  --sources attack_log,caldera,metasploit,sliver,atomic
```

## Training Plan

### Feature Engineering
Same 102-feature FeatureEngineer — no changes. Data diversity forces the model to use more features.

### Split Strategy
Stratified random 80/20, stratified on `attack_confirmed` (primary) + `attack_framework` (secondary). Random split prevents temporal/framework leakage.

### Models
Same 7-model comparison: XGBoost, LightGBM, Random Forest, Logistic Regression, MLP, Isolation Forest, Hybrid. Add focal loss option to MLP as experiment.

### EDA Checkpoint (pre-training)
- SHAP importance distribution — expect flatter curve than v3
- Feature-label correlation by framework — verify no framework-specific leakage
- Attack category distribution — verify coverage across all phases
- Zeek enrichment hit rate per phase

## Validation Strategy

### Level 1 — Standard Test Set (20% stratified holdout)
- PR-AUC, ROC-AUC, precision/recall
- Compare against v3 model on same test set

### Level 2 — Per-Framework Breakdown
- PR-AUC grouped by `attack_framework`
- Model should detect attacks from all frameworks, not just the majority

### Level 3 — Holdout Framework Generalization
- Day 15 attacks using unseen tool/technique combo excluded from training
- If model detects unseen patterns → generalization is working
- This is the key metric for solving the Caldera uniformity problem

## Success Criteria

| Metric | v3 Baseline | v4 Target | Notes |
|--------|------------|-----------|-------|
| PR-AUC (overall) | 0.9998 | ≥ 0.95 | May drop — expected and healthy |
| Top SHAP feature % | 47% | ≤ 20% | Flatter importance = more robust |
| Per-framework PR-AUC (min) | N/A | ≥ 0.85 | No framework left behind |
| Holdout framework detection | N/A | ≥ 0.70 recall | Detects unseen attack patterns |
| Features with |r| > 0.5 | 1 (vlan_40) | 0 | No leaking features |

**Deployment gate:** Overall PR-AUC ≥ 0.90 AND holdout recall ≥ 0.70 AND top SHAP ≤ 25%.

PR-AUC target is intentionally lower than v3 — a model scoring 0.95 on diverse attacks is more valuable in production than 0.9998 on Caldera-only traffic.

## Execution Order

| Step | Task | Output |
|------|------|--------|
| 1 | Day 0 setup (installs, restarts, snapshots, verification) | Ready infrastructure |
| 2 | Execute campaign (Days 1-15) | attack_log.csv + framework API logs |
| 3 | Build unified correlator | src/data/unified_ground_truth.py |
| 4 | Extract & label | data/splits/v4_diverse_ground_truth.parquet |
| 5 | EDA notebook | notebooks/04_v4_eda.ipynb |
| 6 | Feature adjustments (based on EDA) | Updated feature set, documented drops |
| 7 | Full training run (7 models + hybrid) | models/v4_*/ directories |
| 8 | Validation (3 levels) | results/v4_validation_report.json |
| 9 | Deploy (if gate passed) | Updated ml-scorer on brisket:5002 |
