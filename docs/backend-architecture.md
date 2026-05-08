# Backend Architecture

## Overview

This platform combines a web UI, server-side API routes, a remote control node, a Windows attack target, Elastic telemetry infrastructure, and OpenAI-assisted KQL generation. The design is intentionally modular so operators can reproduce the lab with their own infrastructure and environment variables rather than hardcoded internal settings.

## Architecture Flow

The overall execution and detection workflow is:

User UI
-> Backend API
-> Kali control VM
-> Evil-WinRM to Windows target
-> Atomic Red Team execution
-> Windows telemetry
-> Winlogbeat
-> Elasticsearch
-> Detection and log analysis in UI

## Frontend UI

The frontend is a Next.js application that provides:

- MITRE ATT&CK technique and Atomic test selection
- an execution console for remote attack orchestration
- Elastic log review and telemetry inspection
- AI-assisted KQL generation and explanation
- a detection engineering workspace for analyst iteration

The UI does not execute attacks directly against targets. It delegates that work to backend API routes.

## Backend API Routes

The backend is implemented through server routes in the Next.js app. The major responsibilities are:

- `GET /api/atomic-tests`
  - discovers or caches Atomic Red Team tests available on the Windows target through the remote bridge
- `POST /api/run-attack`
  - launches the selected Atomic Red Team test via the Kali control node and WinRM
- `GET /api/logs`
  - queries Elasticsearch for telemetry related to the execution window and run marker
- `POST /api/detection`
  - generates Elastic KQL using MITRE context, observed telemetry, and deterministic ECS-oriented guardrails
- `POST /api/assistant`
  - explains telemetry, detections, and MITRE context with OpenAI assistance

## Kali Control Node

Kali acts as the AI-controlled operator box. The backend connects to Kali over SSH and uses it as the execution bridge for Windows attack activity.

Typical Kali responsibilities include:

- running `evil-winrm`
- running `nmap`
- running `curl`
- running custom Atomic execution helpers
- acting as the control node for operator automation

Optional AI remote-control tooling can be layered on top of this model:

- Talos or Talon-style agent workflows
- MCP SSH workflows
- Claude or Codex automation that executes commands on Kali over SSH

This should remain generic and open-source friendly. Do not hardcode credentials or private infrastructure references in the public project.

## Windows Target

The Windows target is the current supported execution endpoint. The backend never attacks it directly from the UI host. Instead, the request path is:

Backend API
-> SSH to Kali
-> `evil-winrm`
-> Windows PowerShell
-> `Invoke-AtomicTest`

The Windows target is responsible for:

- running the Atomic Red Team test
- generating telemetry through Windows logging and optional Sysmon
- forwarding telemetry through Winlogbeat into Elasticsearch

## Elasticsearch and Kibana

Elasticsearch is the telemetry backend for the platform. The application queries the Elasticsearch API to collect logs related to each attack execution and then presents those logs in the UI. Kibana is used as the parallel analyst validation interface for manual log review, field inspection, and rule testing.

Primary roles:

- Elasticsearch stores attack telemetry
- Kibana supports manual validation and exploration
- the app consumes Elasticsearch search results for log analysis and KQL generation

## OpenAI-Assisted Detection Generation

The OpenAI-assisted layer is used for two main jobs:

- refining attack-relevant telemetry selection
- generating or explaining Elastic KQL detections

The design goal is not to let AI invent arbitrary logic. Instead, the system combines:

- MITRE ATT&CK context
- observed telemetry
- ECS-style field expectations
- deterministic validation rules

The result is a public-safe detection engineering workflow aimed at Elastic and Kibana rather than vendor-specific query languages.

## Current Support Boundary

Current implementation support:

- Windows attack execution through Atomic Red Team over Evil-WinRM

Not yet implemented:

- Linux target execution through SSH
- Linux Atomic execution workflows
- Linux telemetry routing into Elastic

Those items belong to the documented roadmap rather than the current support claim.
