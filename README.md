# AI-Powered Purple Team Detection Platform

An Elastic and KQL-focused platform for running controlled MITRE ATT&CK validations, collecting telemetry, and generating explainable detections with AI assistance.

The repository includes the full application codebase in [frontend/](frontend/) and supporting documentation in [docs/](docs/).

## Project Overview

This project connects purple-team attack execution with Elastic telemetry analysis and AI-assisted detection engineering. The current implementation is centered on authorized Windows lab environments where Red Canary Atomic Red Team tests are executed through a Kali control node, telemetry is shipped into Elasticsearch and reviewed in Kibana, and the application generates ECS-aligned KQL from the resulting evidence.

Current support:

- Windows target attack execution using Red Canary Atomic Red Team over Evil-WinRM
- Elastic and Kibana telemetry review
- MITRE ATT&CK-aligned KQL generation
- AI-assisted log interpretation and detection guidance

## Feature List

- MITRE ATT&CK technique and Red Canary Atomic Red Team test selection from the web UI
- Remote execution workflow routed through a Kali control VM
- Windows attack execution through PowerShell and `Invoke-AtomicTest`
- Elastic telemetry retrieval from Elasticsearch
- Kibana-friendly KQL generation using ECS-style fields
- AI-assisted analyst explanations and validation guidance
- Detection workflow designed for repeatable purple-team use

## Architecture Diagram

```mermaid
flowchart LR
    A["User UI"] --> B["Backend API"]
    B --> C["Kali Control VM"]
    C --> D["Evil-WinRM"]
    D --> E["Windows Target"]
    E --> F["Red Canary Atomic Red Team / Invoke-AtomicTest"]
    F --> G["Windows Telemetry"]
    G --> H["Winlogbeat"]
    H --> I["Elasticsearch"]
    I --> J["Kibana"]
    I --> K["Log Analysis in UI"]
    B --> L["AI-Assisted Detection Generation"]
    K --> L
    L --> M["Elastic KQL Output"]
```

## Backend Workflow

The backend workflow is designed to keep execution, telemetry collection, and AI reasoning separate but connected:

1. A user selects a MITRE ATT&CK technique and Red Canary Atomic Red Team test in the UI.
2. The app calls backend API routes in the Next.js server layer.
3. The backend connects to the Kali control VM over SSH.
4. Kali launches `evil-winrm` to reach the Windows target.
5. The Windows target runs a Red Canary Atomic Red Team test through `Invoke-AtomicTest` for the selected technique.
6. Windows telemetry is produced by native logs and optional Sysmon.
7. Winlogbeat ships telemetry into Elasticsearch.
8. The app queries Elasticsearch for execution-related telemetry.
9. The AI-assisted detection layer generates and explains KQL based on MITRE context and retrieved signals.
10. The UI presents telemetry, analyst guidance, and reusable KQL.

## Backend Architecture

Core backend responsibilities:

- `GET /api/atomic-tests`
  - discovers or caches Red Canary Atomic Red Team tests available through the configured remote execution path
- `POST /api/run-attack`
  - launches the selected Red Canary Atomic Red Team test through the Kali-to-Windows workflow
- `GET /api/logs`
  - retrieves execution-related telemetry from Elasticsearch
- `POST /api/detection`
  - builds Elastic KQL using MITRE context, observed telemetry, and deterministic validation
- `POST /api/assistant`
  - explains telemetry, detections, and attack behavior in analyst-friendly language

Detailed architecture notes are in [docs/backend-architecture.md](docs/backend-architecture.md).

## MITRE Attack Execution Overview

The current attack execution model is:

```text
User selects MITRE ATT&CK technique
-> User selects Red Canary Atomic Red Team test
-> Backend API launches execution
-> SSH to Kali control VM
-> Kali runs evil-winrm
-> Windows PowerShell session starts
-> Invoke-AtomicTest executes
-> Windows telemetry is generated
-> Winlogbeat ships telemetry to Elasticsearch
-> UI queries Elastic and generates KQL
```

This keeps the execution model explicit and reproducible for purple-team validation.

## Kali Control VM

The Kali control VM acts as the operator bridge between the app backend and the Windows target.

Typical responsibilities:

- receive SSH commands from the backend
- run `evil-winrm`
- run validation tools such as `curl` and `nmap`
- host helper scripts or orchestration wrappers for controlled execution

The Kali node can also be integrated with generic AI-controlled SSH workflows, including agent-style execution patterns and MCP-based SSH control.

## Evil-WinRM Workflow

The current Windows execution path depends on Evil-WinRM:

```text
Backend API
-> SSH to Kali
-> evil-winrm
-> Windows PowerShell
-> Invoke-AtomicTest
```

This allows the project to treat Kali as the operator box while keeping attack execution on the target system.

## Atomic Red Team Execution

Red Canary Atomic Red Team provides the technique-level test content used for ATT&CK validation.

In the current implementation:

- the user chooses a technique and test
- the backend triggers `Invoke-AtomicTest`
- the Windows target runs the relevant PowerShell-driven test
- resulting telemetry becomes the basis for Elastic review and KQL generation

## Elasticsearch and Kibana Telemetry Flow

Telemetry flow:

```text
Windows logs / Sysmon
-> Winlogbeat
-> Elasticsearch
-> Kibana for manual validation
-> Application log retrieval and analysis
```

Elasticsearch is the system of record for telemetry retrieval. Kibana is the companion analyst surface for manual validation, field inspection, and query testing.

## AI-Assisted Detection Generation

The detection layer uses AI to turn ATT&CK context and observed telemetry into reusable Elastic detections.

The AI generation goal is to produce:

- KQL instead of vendor-specific pipeline syntax
- ECS-aligned field usage such as `process.name`, `process.command_line`, `host.name`, `source.ip`, and `destination.ip`
- concise analyst-facing explanations of what the query is looking for

## Why the AI Assistant Matters

The assistant is designed to help analysts move faster from ATT&CK technique selection to useful detection content without replacing analyst judgment.

Practical benefits:

- explains suspicious behavior in clear analyst-facing language
- highlights which telemetry is most relevant to the selected technique or test
- helps connect execution evidence to ECS-aligned fields
- turns observed behavior into draft KQL that can be reviewed and refined
- supports iterative detection engineering rather than one-shot query generation

The goal is to reduce the time between attack validation, telemetry review, and usable detection logic while keeping the analyst in control of the final query.

## AI Validation Pipeline

The AI-assisted validation pipeline is designed to refine relevance rather than replace analyst review:

1. The app retrieves telemetry from Elasticsearch.
2. Signals are normalized for downstream reasoning.
3. AI helps identify the most relevant logs for the selected ATT&CK behavior.
4. The detection layer generates or improves KQL from those signals.
5. The UI presents both the telemetry context and the generated KQL for analyst review.

## Screenshots

Dashboard overview:

![Dashboard overview](docs/images/dashboard-overview.png)

MITRE ATT&CK matrix and Atomic Red Team coverage view:

![MITRE ATT&CK matrix and Atomic Red Team coverage](docs/images/mitre-atomic-tests.png)

Planned future additions:

- remote execution console screenshot
- Elastic telemetry review screenshot
- generated KQL and assistant guidance screenshot

## Setup Overview

High-level setup flow:

1. Provision a Kali control VM, a Windows target VM, and an Elastic/Kibana VM.
2. Put all systems on the same isolated lab network.
3. Configure SSH access to Kali.
4. Enable WinRM on Windows.
5. Install Red Canary Atomic Red Team, Winlogbeat, and optional Sysmon on Windows.
6. Point Winlogbeat at Elasticsearch.
7. Configure the app environment variables.
8. Start the app from `frontend/`.

Lab setup details are in [docs/lab-setup.md](docs/lab-setup.md).

## Roadmap

- Expand documentation and screenshots for public GitHub use
- Improve lab deployment repeatability
- Add richer Kibana validation examples
- Add detection content export and sharing workflows
- Extend support for more ATT&CK execution paths

## Linux Support Roadmap

Linux execution is not implemented in the current version.

Future work should add:

- `LINUX_TARGET_IP`
- `LINUX_TARGET_USER`
- `LINUX_TARGET_SSH_KEY` or password-based authentication
- a backend route for Linux execution
- an attack router that chooses:
  - Windows technique -> Evil-WinRM
  - Linux technique -> SSH
- Linux telemetry collection via:
  - `auditd`
  - Sysmon for Linux
  - Elastic Agent or Filebeat

## Environment Variables

Common public configuration variables:

- `KALI_SSH_HOST`
- `KALI_SSH_USER`
- `KALI_SSH_KEY_PATH`
- `WINDOWS_TARGET_IP`
- `WINDOWS_TARGET_USER`
- `WINDOWS_TARGET_PASSWORD`
- `ELASTICSEARCH_URL`
- `ELASTICSEARCH_USERNAME`
- `ELASTICSEARCH_PASSWORD`
- `ELASTICSEARCH_API_KEY`
- `KIBANA_URL`
- `OPENAI_API_KEY`

The current app also supports bridge-oriented names such as:

- `EXECUTION_BRIDGE_HOST`
- `EXECUTION_BRIDGE_USER`
- `WINRM_TARGET_HOST`
- `WINRM_TARGET_USER`
- `WINRM_TARGET_PASSWORD`
- `ATOMIC_RED_TEAM_MODULE_PATH`

See [.env.example](.env.example) for a starter template.

## Contribution

Contributions are welcome, especially in these areas:

- documentation improvements
- Elastic/KQL detection content
- lab automation and setup reproducibility
- telemetry enrichment and validation
- Linux support planning and implementation

When contributing:

1. Open an issue or discussion describing the change.
2. Keep execution logic changes clearly scoped and documented.
3. Prefer environment-driven configuration over hardcoded infrastructure details.
4. Preserve the Elastic and KQL-focused direction of the project.

## Security Disclaimer

This project is intended only for authorized lab environments, purple-team validation, and detection engineering research. Do not run attack simulations against systems you do not own or have explicit permission to test.
