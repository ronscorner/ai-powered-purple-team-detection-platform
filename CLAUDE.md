# AI-Assisted Detection Engineering Platform

## Environment

Remote execution, telemetry collection, and Elastic access must be configured through environment variables.

Recommended variables:

- `EXECUTION_BRIDGE_HOST`
- `EXECUTION_BRIDGE_USER`
- `WINRM_TARGET_HOST`
- `WINRM_TARGET_USER`
- `WINRM_TARGET_PASSWORD`
- `ATOMIC_RED_TEAM_MODULE_PATH`
- `ELASTICSEARCH_URL`
- `ELASTICSEARCH_INDEX`
- `ELASTICSEARCH_API_KEY` or `ELASTICSEARCH_USERNAME` and `ELASTICSEARCH_PASSWORD`

---

## Execution Path

Optional remote execution can follow a generic bridge workflow:

Execution host -> SSH bridge -> WinRM target -> Atomic Red Team test execution

Rules:

- Do not hardcode credentials, IP addresses, or internal hostnames
- Read all connection details from environment variables
- Prefer non-destructive Atomic Red Team tests
- Keep the execution layer modular so users can swap in their own bridge tooling

---

## Project Structure

`frontend/`

- Next.js app
- MITRE ATT&CK sidebar
- Attack execution panel
- Elastic log viewer
- AI assistant panel

---

## Core Goal

Build a dynamic MITRE-driven attack simulation and detection workflow:

1. Select an Atomic Red Team test from the MITRE ATT&CK sidebar
2. Run the attack through an optional remote execution bridge
3. Retrieve Elastic telemetry
4. Generate Elastic KQL detections
5. Display results in the UI

---

## Constraints

- Use dynamic Atomic Red Team discovery when remote execution is configured
- Keep all configuration public-safe and environment-driven
- Generate KQL for Elastic and Kibana using ECS-style fields
- Preserve MITRE logic, telemetry correlation, and AI-assisted validation
