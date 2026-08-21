\# Endpoint Detection using Wazuh



A hands-on Endpoint Detection and Response (EDR) lab built on \*\*Wazuh\*\*, demonstrating real-time File Integrity Monitoring (FIM), Sysmon-based process execution monitoring, and MITRE ATT\&CK-mapped detection logic — deployed under real hardware constraints (8GB RAM, single-host virtualization).



\---



\## Objective



Build a working, monitored endpoint detection pipeline that:

\- Detects unauthorized or suspicious file changes in real time (FIM)

\- Captures process creation, command-line execution, and parent-child process chains (Sysmon)

\- Maps detected activity to MITRE ATT\&CK techniques and tactics for SOC-relevant context

\- Runs entirely on constrained hardware without cloud dependency, mirroring real-world resource-limited SOC lab conditions



\---



\## Architecture



```

┌─────────────────────────────┐

│   Windows 11 Host            │

│   (8GB RAM, VirtualBox)      │

│                               │

│   ┌───────────────────────┐ │

│   │ Docker (Wazuh Stack)   │ │

│   │  - wazuh.manager       │ │

│   │  - wazuh.indexer       │ │

│   │  - wazuh.dashboard     │ │

│   └───────────┬───────────┘ │

│               │ TCP 1514/1515│

│   ┌───────────▼───────────┐ │

│   │ VirtualBox NAT Network │ │

│   │      soc-lab-net       │ │

│   │      10.0.2.0/24       │ │

│   │                         │ │

│   │  ┌───────────────────┐│ │

│   │  │ Windows Agent VM   ││ │

│   │  │ (windows-victim)   ││ │

│   │  │ - Wazuh Agent      ││ │

│   │  │ - Sysmon           ││ │

│   │  │   (SwiftOnSecurity ││ │

│   │  │    config)         ││ │

│   │  └───────────────────┘│ │

│   └───────────────────────┘ │

└─────────────────────────────┘

```



\*\*Design constraint:\*\* the host has only 8GB RAM, so Wazuh runs via Docker directly on the Windows host (instead of a dedicated Linux VM) to leave enough memory for a single Windows agent VM to run at a time. This is a deliberate workaround, not a default deployment pattern, and is documented here so the trade-off is explicit.



\---



\## Environment



| Component | Detail |

|---|---|

| Host OS | Windows 11 Home, 8GB DDR4 RAM |

| Virtualization | VirtualBox 7.2.4 |

| Network | NAT Network `soc-lab-net` (10.0.2.0/24) |

| Wazuh version | 4.9.0 (Docker single-node deployment) |

| Agent OS | Windows (agent name: `windows-victim`) |

| Endpoint telemetry | Sysmon (SwiftOnSecurity config) |



\---



\## What Was Implemented



\### 1. Wazuh Manager, Indexer, and Dashboard (Docker)

Deployed as a single-node Docker stack on the Windows host. Manager exposes ports `1514/1515` (agent communication) and `55000` (API); dashboard accessible at `https://localhost`.



\### 2. Windows Agent Enrollment

Wazuh agent installed on a Windows VM, connected over the NAT Network to the host-based manager. Verified `Active` status on the dashboard's Endpoints page.



\### 3. File Integrity Monitoring (FIM)

Configured `<syscheck>` in `ossec.conf` to monitor a dedicated test directory (`C:\\wazuh-fim-test`) in real time:



```xml

<syscheck>

&#x20;   <disabled>no</disabled>

&#x20;   <frequency>300</frequency>

&#x20;   <directories check\_all="yes" realtime="yes" report\_changes="yes">C:\\wazuh-fim-test</directories>

</syscheck>

```



\*\*Verified detections:\*\*

\- File added → Rule 554

\- File modified → Rule 550

\- File deleted → Rule 553



Each event captured full metadata: SHA1 hash, owner, permissions, modification timestamp — confirmed in both the FIM dashboard widget and raw Discover logs.



\### 4. Sysmon Deployment (Process Execution Monitoring)

Installed Sysmon using the industry-standard \*\*SwiftOnSecurity\*\* configuration (no custom rule modifications), and forwarded its event channel to Wazuh:



```xml

<localfile>

&#x20; <location>Microsoft-Windows-Sysmon/Operational</location>

&#x20; <log\_format>eventchannel</log\_format>

</localfile>

```



This gave visibility into process creation (Event ID 1), including command lines, parent-child process chains, file hashes, and integrity levels — data not available from Windows Event Logs alone.



\### 5. MITRE ATT\&CK-Mapped Detection

Wazuh's Sysmon ruleset independently flagged a live process chain as suspicious behavior:



\- \*\*Detected activity:\*\* `powershell.exe` spawning `SecEdit.exe` (a legitimate Windows binary, invoked via `secedit /export /cfg` — a pattern also seen in LOLBin-style technique abuse)

\- \*\*Rule ID:\*\* 92066

\- \*\*Rule description:\*\* \*"SecEdit.exe binary in a suspicious location launched by powershell.exe"\*

\- \*\*MITRE Technique:\*\* T1059.001 — Command and Scripting Interpreter: PowerShell

\- \*\*MITRE Tactic:\*\* Execution



This demonstrates the pipeline isn't just collecting logs — it's applying detection logic and attributing behavior to a recognized adversary technique.



The MITRE ATT\&CK dashboard (aggregated over 24h) additionally surfaced tactic coverage across \*\*Discovery, Defense Evasion, Persistence, Privilege Escalation, and Initial Access\*\*, driven by Wazuh's default ruleset reacting to normal agent/OS activity — useful context for understanding baseline noise vs. genuine anomalies in a live environment.



\---



\## Detection Evidence



| Screenshot | Description |

|---|---|

| `screenshots/sysmon-mitre-detection.png` | Expanded Discover log showing Rule 92066, MITRE T1059.001 mapping, full command line and parent process chain |

| `screenshots/fim-discover-events.png` | Discover view filtered on `rule.groups: syscheck`, showing the 3 FIM lifecycle events (add/modify/delete) with hash and permission metadata |

| `screenshots/agent-overview-fim.png` | Agent summary page (`windows-victim`) showing FIM recent events table and MITRE ATT\&CK top tactics panel |

| `screenshots/mitre-attack-dashboard.png` | MITRE ATT\&CK module dashboard — tactic/technique breakdown for the agent over 24h |



\*(Add the four screenshots to a `/screenshots` folder in the repo and rename them to match the table above, or update the paths to match your actual filenames.)\*



\---



\## Challenges \& Fixes



| Issue | Root Cause | Fix |

|---|---|---|

| Docker daemon unreachable | Docker Desktop not running | Started Docker Desktop before running compose commands |

| Agent showed "connection refused" | `ossec.conf` pointed to a stale/old host IP | Updated `<address>` to the host's current active IP; verified reachability with `Test-NetConnection` before editing |

| FIM dashboard widget showed no data despite events existing | Dashboard widget rendering quirk (index pattern lag) in Wazuh 4.9 | Confirmed data was correctly indexed via \*\*Discover\*\* tab with a `rule.groups: syscheck` filter — used as the primary evidence source instead |

| Sysmon logs not visible in Event Viewer immediately after install | Needed explicit `<localfile>` entry in `ossec.conf` pointing to the Sysmon operational channel | Added the eventchannel config and restarted the Wazuh agent service |

| Agent disconnected after VM resume from lag/shutdown | Wazuh Agent service state was inconsistent after abrupt VM restart | Forced a clean `net stop` / `net start` cycle and re-verified via `ossec.log` and the dashboard Endpoints page |



\---



\## Hardware-Constrained Design Notes



This lab was intentionally built to work within an 8GB RAM, single-host limitation rather than a full multi-VM SOC stack:

\- Wazuh manager/indexer/dashboard run via \*\*Docker directly on the host\*\* instead of a dedicated Linux VM, freeing RAM for the Windows agent VM.

\- Only \*\*one VM is run at a time\*\* (Windows agent VM for this project); Kali and Ubuntu VMs from the broader home-lab are left off unless specifically needed (e.g., future Splunk forwarding).

\- This trade-off is documented here explicitly rather than presented as an ideal architecture, since resource-constrained deployment decisions are themselves a relevant discussion point in interviews.



\---



\## Future Work



\- Forward Wazuh alerts to Splunk (Ubuntu VM) for cross-platform correlation and a unified SIEM view

\- Add custom Sysmon detection rules beyond the SwiftOnSecurity baseline (e.g., LOLBin abuse, suspicious parent-child chains)

\- Extend FIM coverage to sensitive system paths (registry keys, startup folders)

\- Simulate a small attack chain (e.g., recon commands → persistence attempt) to generate a multi-stage MITRE ATT\&CK narrative



\---



\## Author



\*\*Parag Dharmadhikari\*\*

Final-year Electronics \& Telecommunication Engineering (Cybersecurity Honours)

\[LinkedIn](https://linkedin.com/in/parag-dharmadhikari-8b408427b) • \[GitHub](https://github.com/prxg0007) • \[TryHackMe](https://tryhackme.com/p/black4nite)

