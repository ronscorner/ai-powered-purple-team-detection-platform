# AI-Assisted Detection Engineering Platform for Elastic/Kibana

A modern Next.js 14 App Router frontend for AI-assisted detection engineering with:

- MITRE ATT&CK sidebar with expandable techniques and Atomic Red Team tests
- attack execution console for optional remote execution workflows
- generated KQL detection queries derived from selected attack behavior and related telemetry
- AI assistant for log interpretation, detection tuning, and MITRE guidance
- Elastic-oriented log viewer with table and raw JSON modes
- example route handlers for attack execution, telemetry retrieval, detection generation, and assistant workflows

## Project structure

```text
.
|-- app
|   |-- api
|   |   |-- assistant
|   |   |   `-- route.ts
|   |   |-- atomic-tests
|   |   |   `-- route.ts
|   |   |-- detection
|   |   |   `-- route.ts
|   |   |-- logs
|   |   |   `-- route.ts
|   |   `-- run-attack
|   |       `-- route.ts
|   |-- globals.css
|   |-- home-page-client.tsx
|   |-- layout.tsx
|   `-- page.tsx
|-- components
|-- data
|-- lib
|-- next.config.mjs
|-- package.json
|-- postcss.config.js
|-- tailwind.config.ts
`-- tsconfig.json
```

## API integration

The UI calls these route handlers:

- `GET /api/atomic-tests`
  - returns dynamically discovered or cached Atomic Red Team tests
- `POST /api/run-attack`
  - starts an optional remote execution flow for the selected Atomic test
- `GET /api/logs`
  - queries Elasticsearch for telemetry related to the execution window
- `POST /api/detection`
  - generates an Elastic KQL detection query
- `POST /api/assistant`
  - explains telemetry, MITRE context, and detection logic

## Environment

Use public-safe environment variables for all external integrations:

- `OPENAI_API_KEY`
- `OPENAI_MODEL`
- `ELASTICSEARCH_URL`
- `ELASTICSEARCH_INDEX`
- `ELASTICSEARCH_API_KEY` or `ELASTICSEARCH_USERNAME` and `ELASTICSEARCH_PASSWORD`
- `ELASTICSEARCH_REJECT_UNAUTHORIZED`
- `EXECUTION_BRIDGE_HOST`
- `EXECUTION_BRIDGE_USER`
- `WINRM_TARGET_HOST`
- `WINRM_TARGET_USER`
- `WINRM_TARGET_PASSWORD`
- `ATOMIC_RED_TEAM_MODULE_PATH`

## Local run

```bash
npm install
npm run dev
```
