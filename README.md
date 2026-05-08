# AI-Assisted Detection Engineering Platform for Elastic/Kibana

This project is a public-safe detection engineering lab that connects attack simulation, Elastic telemetry collection, KQL generation, and AI-assisted analysis in a single workflow. The application UI lives in [frontend/README.md](</E:/ai project/ai purple lab - Copy/frontend/README.md>), while this repository-level README explains the overall lab architecture and setup model for the public GitHub version.

## Project Overview

The platform is designed for purple-team validation and detection engineering against an authorized Windows lab target. A Next.js UI lets an operator select a MITRE ATT&CK technique and Atomic Red Team test, trigger remote execution through a Kali control node, retrieve telemetry from Elasticsearch, and generate Elastic KQL detections with OpenAI-assisted reasoning.

Current version supports:

- Windows target attack execution using Atomic Red Team over Evil-WinRM

Planned and extensible support:

- Linux target execution through SSH
- Linux Atomic Red Team tests
- Linux auditd and Sysmon for Linux telemetry
- Linux logs into Elastic

## Backend Architecture

The end-to-end flow is:

User UI
-> Backend API
-> Kali control VM
-> Evil-WinRM to Windows target
-> Atomic Red Team execution
-> Windows telemetry
-> Winlogbeat
-> Elasticsearch
-> Detection and log analysis in UI

The major backend components are:

- Frontend UI: Next.js application for ATT&CK navigation, execution control, telemetry review, and KQL display
- Backend API routes: server-side routes that discover Atomic tests, launch executions, query Elasticsearch, and call OpenAI for KQL generation
- Kali control node: AI-controlled operator box used as the remote execution bridge
- Windows target: lab endpoint where Atomic Red Team tests run through PowerShell and WinRM
- Elasticsearch and Kibana: telemetry storage and validation layer
- OpenAI-assisted detection generation: AI layer that converts observed behavior and MITRE context into ECS-oriented KQL

More detail is in [docs/backend-architecture.md](</E:/ai project/ai purple lab - Copy/docs/backend-architecture.md>).

## Lab Topology

Recommended lab layout:

- `Kali control VM`
- `Windows target VM`
- `Elastic/Kibana VM`

Network assumptions:

- all VMs are on the same host-only or internal lab network
- static IPs are recommended for repeatable automation
- example IP values are placeholders only and should be replaced in your own lab

Illustrative placeholders:

- `KALI_IP=10.50.0.10`
- `WINDOWS_TARGET_IP=10.50.0.20`
- `ELASTIC_IP=10.50.0.40`

Full setup guidance is in [docs/lab-setup.md](</E:/ai project/ai purple lab - Copy/docs/lab-setup.md>).

## Windows Attack Support

The current supported execution path is:

- Backend connects to Kali over SSH
- Kali runs `evil-winrm` against the Windows target
- Windows PowerShell loads `Invoke-AtomicRedTeam`
- `Invoke-AtomicTest` executes the selected ATT&CK test
- Windows telemetry is generated
- Winlogbeat ships telemetry into Elasticsearch
- The app queries Elasticsearch and generates KQL for review in the UI

This is the only implemented attack execution path in the current public version.

## Linux Support Roadmap

Linux execution is not implemented in the current version.

To support Linux attacks in future code, the platform should add:

- `LINUX_TARGET_IP`
- `LINUX_TARGET_USER`
- `LINUX_TARGET_SSH_KEY` or password-based auth
- a backend route for Linux execution
- an attack router that chooses Windows techniques for Evil-WinRM and Linux techniques for SSH
- Linux telemetry collection via `auditd`, Sysmon for Linux, and Elastic Agent or Filebeat

## Environment Variables

Suggested public-safe configuration variables:

- `KALI_SSH_HOST`
- `KALI_SSH_USER`
- `KALI_SSH_KEY_PATH`
- `WINDOWS_TARGET_IP`
- `WINDOWS_TARGET_USER`
- `WINDOWS_TARGET_PASSWORD`
- `LINUX_TARGET_IP`
- `LINUX_TARGET_USER`
- `LINUX_TARGET_SSH_KEY_PATH`
- `ELASTICSEARCH_URL`
- `ELASTICSEARCH_USERNAME`
- `ELASTICSEARCH_PASSWORD`
- `ELASTICSEARCH_API_KEY`
- `KIBANA_URL`
- `OPENAI_API_KEY`

The current app code also uses bridge-oriented variables such as:

- `EXECUTION_BRIDGE_HOST`
- `EXECUTION_BRIDGE_USER`
- `WINRM_TARGET_HOST`
- `WINRM_TARGET_USER`
- `WINRM_TARGET_PASSWORD`
- `ATOMIC_RED_TEAM_MODULE_PATH`

See [.env.example](</E:/ai project/ai purple lab - Copy/.env.example>) for a starter template.

## Setup Steps

1. Build three authorized lab VMs: Kali control, Windows target, and Elastic/Kibana.
2. Put them on the same host-only or internal network.
3. Configure SSH access to Kali.
4. Enable WinRM on the Windows target and install Atomic Red Team prerequisites.
5. Install Winlogbeat on Windows and point it at Elasticsearch.
6. Verify telemetry appears in Kibana.
7. Fill in the environment variables from `.env.example`.
8. Start the Next.js app from `frontend/`.
9. Use the UI to select a technique, run an Atomic test, collect logs, and review generated KQL.

## Safety / Legal Disclaimer

This project is intended only for authorized lab environments, purple-team validation, and detection engineering research. Do not run attack simulations against systems you do not own or have explicit permission to test.
