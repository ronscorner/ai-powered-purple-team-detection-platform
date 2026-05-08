# Backend Architecture

## Overview

This platform combines a web application, backend API routes, a Kali control VM, a Windows target, Elastic telemetry infrastructure, and an AI-assisted KQL generation pipeline. The architecture is modular so operators can reproduce the workflow in their own authorized lab without changing the application code. The current Windows attack path is built around Red Canary Atomic Red Team test content.

## Architecture Diagram

```mermaid
flowchart TD
    UI["User UI"] --> API["Backend API Routes"]
    API --> KALI["Kali Control VM"]
    KALI --> WINRM["Evil-WinRM"]
    WINRM --> WIN["Windows Target"]
    WIN --> ATOMIC["Red Canary Atomic Red Team / Invoke-AtomicTest"]
    ATOMIC --> TELEMETRY["Windows Telemetry"]
    TELEMETRY --> BEAT["Winlogbeat"]
    BEAT --> ES["Elasticsearch"]
    ES --> KIB["Kibana"]
    ES --> LOGS["Application Log Analysis"]
    LOGS --> AI["AI Validation + KQL Generation"]
    AI --> UI
```

## End-to-End Workflow

```text
User UI
-> Backend API
-> Kali control VM
-> Evil-WinRM to Windows target
-> Red Canary Atomic Red Team execution
-> Windows telemetry
-> Winlogbeat
-> Elasticsearch
-> Detection and log analysis in UI
```

## Frontend UI

The frontend is a Next.js application that provides:

- MITRE ATT&CK technique and Red Canary Atomic Red Team test selection
- an execution console for remote orchestration
- Elastic telemetry review
- AI-assisted KQL generation and explanation
- a detection engineering workspace for analyst iteration

The UI does not execute attacks directly against targets. It triggers backend routes that manage execution and telemetry retrieval.

## Backend API Routes

The backend responsibilities are split across server routes:

- `GET /api/atomic-tests`
  - discovers or caches available Red Canary Atomic Red Team tests through the configured execution bridge
- `POST /api/run-attack`
  - launches the selected Red Canary Atomic Red Team test through the Kali-to-Windows path
- `GET /api/logs`
  - retrieves execution-related telemetry from Elasticsearch
- `POST /api/detection`
  - generates Elastic KQL from MITRE context and observed telemetry
- `POST /api/assistant`
  - explains detections, telemetry, and attack behavior to the analyst

## Kali Control VM

The Kali control VM is the operator bridge used by the backend.

Typical responsibilities:

- receive SSH commands from the backend
- launch `evil-winrm`
- run tools such as `nmap` and `curl`
- host orchestration helpers for controlled attack execution

This role is intentionally generic and open-source friendly. It can also support agent-style SSH control workflows for AI-assisted operation.

## Evil-WinRM Workflow

The current Windows execution path is:

```text
Backend API
-> SSH to Kali
-> evil-winrm
-> Windows PowerShell
-> Invoke-AtomicTest
```

This preserves a realistic operator path while keeping execution logic separate from the frontend.

## Atomic Red Team Execution

Red Canary Atomic Red Team provides the technique-aligned test content used for validation.

Execution flow:

1. The user selects a technique and test.
2. The backend triggers remote execution.
3. The Windows target runs `Invoke-AtomicTest`.
4. The resulting telemetry is collected into Elastic.
5. That telemetry becomes the input for KQL generation and analyst review.

## Windows Telemetry Flow

The current telemetry model is:

```text
Windows event sources / optional Sysmon
-> Winlogbeat
-> Elasticsearch
-> Kibana for manual validation
-> Application log retrieval and analysis
```

The application treats Elasticsearch as the telemetry source of record. Kibana is the companion interface for manual validation.

## Elasticsearch and Kibana

Elasticsearch stores the telemetry generated during attack execution. Kibana can be used to:

- validate ingestion
- inspect ECS field mappings
- test KQL manually
- compare UI results with direct Elastic observations

The application queries Elasticsearch directly and presents filtered telemetry in the UI.

## AI-Assisted Detection Generation

The AI-assisted detection layer is responsible for turning ATT&CK context and observed signals into reusable KQL.

Design goals:

- generate KQL rather than vendor-specific pipeline syntax
- prefer ECS-style fields
- explain the logic in analyst-friendly language
- keep detections aligned to observed behavior and MITRE technique intent

## AI Assistant Experience

Beyond query generation, the assistant is intended to act as an analyst copilot inside the detection workflow.

It can help:

- explain what a selected ATT&CK technique is doing from a detection perspective
- summarize execution-related telemetry returned from Elasticsearch
- point analysts toward the fields and events that matter most
- translate observed behavior into reviewable Elastic KQL
- support iterative refinement when the first draft needs tuning

This keeps the workflow grounded in telemetry and ATT&CK context instead of treating AI as an opaque black box.

## AI Validation Pipeline

The AI validation pipeline helps refine telemetry relevance before detection guidance is surfaced:

1. Execution-related logs are retrieved from Elasticsearch.
2. Signals are normalized for downstream analysis.
3. AI can help identify which logs are most relevant to the selected behavior.
4. Detection generation uses those signals plus MITRE context.
5. The resulting KQL and explanation are shown to the analyst in the UI.

## Current Support Boundary

Current implementation support:

- Windows attack execution through Red Canary Atomic Red Team over Evil-WinRM
- Elastic and Kibana telemetry review
- KQL generation for Elastic workflows

Not yet implemented:

- Linux target execution through SSH
- Linux Atomic execution workflows
- Linux telemetry routing into Elastic

Those items belong to the roadmap rather than the current support claim.
