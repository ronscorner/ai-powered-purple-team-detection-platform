# Project Progress

## Current State

- Next.js frontend is in place
- MITRE ATT&CK navigation is wired into the workspace
- Detection generation targets Elastic and Kibana
- Telemetry retrieval is designed around Elasticsearch and ECS-style fields
- Optional remote Atomic Red Team execution is environment-driven

---

## Architecture

Frontend UI

-> Optional execution bridge

-> Atomic Red Team test execution

-> Elastic telemetry collection

-> AI-assisted KQL generation

-> Detection and log review in the UI

---

## Next Steps

1. Keep Atomic test discovery dynamic when bridge settings are present
2. Run selected attacks through the configured execution workflow
3. Retrieve Elastic logs for the execution window
4. Generate reusable KQL detections mapped to MITRE ATT&CK
5. Validate detections and telemetry relevance with the AI pipeline

---

## Key Constraints

- No hardcoded credentials, private IPs, or internal hostnames
- Elastic settings must come from environment variables
- Queries must be KQL-first and ECS-compatible
- Logs should come from Elasticsearch, not local parsing

---

## Goal

Build a public-safe AI-assisted detection engineering platform for Elastic and Kibana that connects attack simulation, telemetry review, and reusable detection authoring.
