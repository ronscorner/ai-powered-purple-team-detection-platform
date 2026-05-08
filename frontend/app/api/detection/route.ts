import OpenAI from "openai";
import { NextRequest, NextResponse } from "next/server";

import { buildAttackProfileFromLogs, normalizeSignalTerm } from "@/lib/detection-signals";
import { mitreTechniqueLookup } from "@/lib/mitre-matrix";
import { AttackProfile, DetectionApiResponse, LogRecord } from "@/lib/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type DetectionRequest = {
  extracted_signals?: AttackProfile;
  filtered_logs?: LogRecord[];
  logs?: LogRecord[];
  tactic?: string;
  technique_id?: string;
  technique_name?: string;
  test_name?: string;
};

type DetectionType =
  | "authentication"
  | "cloud"
  | "credential_access"
  | "email"
  | "execution"
  | "network"
  | "registry";

type TechniqueContext = {
  description: string;
  tactic: string;
  techniqueId: string;
  techniqueName: string;
  testName: string;
};

type TechniqueDetectionPlan = {
  behaviorIndicators: string[];
  detectionType: DetectionType;
  fallbackQuery: string;
  requiredFields: string[];
  optionalSignals: AttackProfile;
};

const QUERY_MODEL = "gpt-4o-mini";
const ECS_FIELDS = [
  "process.name",
  "process.command_line",
  "host.name",
  "source.ip",
  "destination.ip",
  "user.name",
  "event.code",
  "event.category",
  "registry.path",
  "file.path"
];
const FORBIDDEN_QUERY_PATTERNS = [
  /\|/,
  /\bcalc\b/i,
  /\baggr\b/i,
  /\brex\b/i,
  /\blookup\b/i,
  /\bcontains_ci\b/i,
  /\bmessage\./i,
  /\bclass_uid\b/i,
  /\bsrc_endpoint\b/i,
  /\bdst_endpoint\b/i,
  /\bactor\.user\b/i
];

function uniqueSorted(values: Array<null | string | undefined>) {
  return Array.from(
    new Set(
      values
        .map((value) => value?.trim())
        .filter((value): value is string => Boolean(value))
    )
  ).sort((left, right) => left.localeCompare(right));
}

function normalizeText(value: string) {
  return value.trim().toLowerCase();
}

function escapeKqlValue(value: string) {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function toWildcardLiteral(value: string) {
  return `"*${escapeKqlValue(value)}*"`;
}

function hasSignals(signals: AttackProfile) {
  return (
    signals.processes.length > 0 ||
    signals.command_lines.length > 0 ||
    (signals.registry_paths?.length ?? 0) > 0 ||
    (signals.file_paths?.length ?? 0) > 0 ||
    (signals.network_ips?.length ?? 0) > 0 ||
    signals.event_ids.length > 0 ||
    signals.observables.length > 0
  );
}

function createEmptySignals(): AttackProfile {
  return {
    command_lines: [],
    event_ids: [],
    file_paths: [],
    network_ips: [],
    observables: [],
    processes: [],
    registry_paths: []
  };
}

function resolveTechniqueContext(requestBody: DetectionRequest) {
  const techniqueId = requestBody.technique_id?.trim() ?? "";
  const lookup = techniqueId ? mitreTechniqueLookup.get(techniqueId) : undefined;

  return {
    description: lookup?.technique.description?.trim() ?? "",
    tactic: requestBody.tactic?.trim() || lookup?.tactic.name || "Unknown tactic",
    techniqueId: techniqueId || "Unknown technique",
    techniqueName:
      requestBody.technique_name?.trim() ||
      lookup?.technique.name ||
      techniqueId ||
      "Unknown technique",
    testName: requestBody.test_name?.trim() || "Unknown test"
  } satisfies TechniqueContext;
}

function determineDetectionType(context: TechniqueContext) {
  const corpus = normalizeText(
    [context.techniqueId, context.techniqueName, context.tactic, context.description].join(" ")
  );

  if (/\b(email|phish|attachment|mailbox|inbox|smtp)\b/.test(corpus)) {
    return "email" as const;
  }

  if (/\b(auth|logon|login|credential|password|token|kerberoast|lsass)\b/.test(corpus)) {
    return /\b(lsass|sekurlsa|credential dump|os credential dumping)\b/.test(corpus)
      ? ("credential_access" as const)
      : ("authentication" as const);
  }

  if (/\b(registry|run key|autorun|runonce)\b/.test(corpus)) {
    return "registry" as const;
  }

  if (/\b(network|dns|proxy|remote service|lateral movement|c2|web service|exfil)\b/.test(corpus)) {
    return "network" as const;
  }

  if (/\b(cloud|iam|role|lambda|azure|aws|gcp)\b/.test(corpus)) {
    return "cloud" as const;
  }

  return "execution" as const;
}

function buildBehaviorIndicators(context: TechniqueContext, detectionType: DetectionType) {
  const corpus = normalizeText(
    [context.techniqueId, context.techniqueName, context.tactic, context.description].join(" ")
  );
  const indicators = new Set<string>();

  if (/\b(powershell|command and scripting interpreter)\b/.test(corpus)) {
    ["powershell", "pwsh", "encodedcommand", "downloadstring", "iex"].forEach((value) =>
      indicators.add(value)
    );
  }

  if (/\b(lsass|os credential dumping|mimikatz|sekurlsa)\b/.test(corpus)) {
    ["lsass", "sekurlsa", "procdump", "minidump", "comsvcs"].forEach((value) =>
      indicators.add(value)
    );
  }

  if (/\b(registry|run key|autorun|runonce)\b/.test(corpus)) {
    ["currentversion\\run", "runonce", "reg add", "reg save"].forEach((value) =>
      indicators.add(value)
    );
  }

  if (/\b(scheduled task|schtasks)\b/.test(corpus)) {
    ["schtasks", "/create"].forEach((value) => indicators.add(value));
  }

  if (/\b(wmic|windows management instrumentation)\b/.test(corpus)) {
    indicators.add("wmic");
  }

  if (/\b(rundll32)\b/.test(corpus)) {
    indicators.add("rundll32");
  }

  if (/\b(certutil)\b/.test(corpus)) {
    indicators.add("certutil");
  }

  if (/\b(remote service|service execution|sc.exe)\b/.test(corpus)) {
    ["sc.exe", "create", "start"].forEach((value) => indicators.add(value));
  }

  if (/\b(email|phishing|attachment)\b/.test(corpus)) {
    ["attachment", "invoice", "document", "link"].forEach((value) => indicators.add(value));
  }

  if (detectionType === "network") {
    ["curl", "wget", "bitsadmin", "http", "https"].forEach((value) => indicators.add(value));
  }

  if (indicators.size === 0) {
    context.techniqueName
      .split(/[^A-Za-z0-9]+/)
      .map((part) => normalizeText(part))
      .filter((part) => part.length >= 4)
      .slice(0, 3)
      .forEach((part) => indicators.add(part));
  }

  return uniqueSorted([...indicators]).slice(0, 6);
}

function buildEventClauses(context: TechniqueContext, detectionType: DetectionType) {
  const corpus = normalizeText(
    [context.techniqueId, context.techniqueName, context.tactic, context.description].join(" ")
  );

  if (/\b(lsass|mimikatz|sekurlsa|minidump|procdump|comsvcs)\b/.test(corpus)) {
    return ['event.code: ("10" or "4688")'];
  }

  if (/\b(powershell|pwsh|script block)\b/.test(corpus)) {
    return ['event.code: ("4104" or "4688" or "1")'];
  }

  if (detectionType === "registry" || /\b(registry|run key|autorun|runonce)\b/.test(corpus)) {
    return ['event.code: ("4657" or "13" or "4688")'];
  }

  if (detectionType === "authentication") {
    return ['event.code: ("4624" or "4625" or "4648")'];
  }

  if (detectionType === "network") {
    return ['event.code: ("3" or "4688" or "1")'];
  }

  if (detectionType === "email") {
    return ['event.category: ("email")'];
  }

  if (detectionType === "cloud") {
    return ['event.category: ("iam" or "authentication" or "configuration")'];
  }

  return ['event.code: ("4688" or "1" or "4104")'];
}

function buildSignalClauses(
  context: TechniqueContext,
  detectionType: DetectionType,
  optionalSignals: AttackProfile
) {
  const indicators = buildBehaviorIndicators(context, detectionType);
  const normalizedProcesses = uniqueSorted(
    optionalSignals.processes
      .map((value) => normalizeSignalTerm(value))
      .filter((value) => value.length >= 3)
      .slice(0, 6)
  );
  const commandTokens = uniqueSorted(
    optionalSignals.command_lines
      .flatMap((value) =>
        value
          .split(/[^A-Za-z0-9_.:\\/-]+/)
          .map((part) => normalizeText(part))
          .filter((part) => part.length >= 4)
      )
      .slice(0, 8)
  );
  const registryTerms = uniqueSorted(
    (optionalSignals.registry_paths ?? [])
      .map((value) => normalizeSignalTerm(value))
      .filter((value) => value.length >= 3)
      .slice(0, 5)
  );
  const fileTerms = uniqueSorted(
    (optionalSignals.file_paths ?? [])
      .map((value) => normalizeSignalTerm(value))
      .filter((value) => value.length >= 3)
      .slice(0, 5)
  );
  const ips = uniqueSorted((optionalSignals.network_ips ?? []).slice(0, 5));
  const processTerms = uniqueSorted([...indicators, ...normalizedProcesses]).slice(0, 8);
  const queryClauses: string[] = [];

  if (processTerms.length > 0) {
    queryClauses.push(
      `(process.name: (${processTerms.map((value) => `"${escapeKqlValue(value)}"`).join(" or ")}) or process.command_line: (${processTerms
        .map(toWildcardLiteral)
        .join(" or ")}))`
    );
  }

  if (commandTokens.length > 0) {
    queryClauses.push(
      `process.command_line: (${commandTokens.map(toWildcardLiteral).join(" or ")})`
    );
  }

  if (registryTerms.length > 0 && detectionType === "registry") {
    queryClauses.push(
      `registry.path: (${registryTerms.map(toWildcardLiteral).join(" or ")})`
    );
  }

  if (fileTerms.length > 0 && (detectionType === "credential_access" || detectionType === "execution")) {
    queryClauses.push(`file.path: (${fileTerms.map(toWildcardLiteral).join(" or ")})`);
  }

  if (ips.length > 0 && detectionType === "network") {
    queryClauses.push(
      `(source.ip: (${ips.map((value) => `"${escapeKqlValue(value)}"`).join(" or ")}) or destination.ip: (${ips
        .map((value) => `"${escapeKqlValue(value)}"`)
        .join(" or ")}))`
    );
  }

  if (detectionType === "authentication") {
    queryClauses.push('(event.outcome: ("failure" or "success") or user.name: *)');
  }

  if (detectionType === "email") {
    queryClauses.push(
      '(email.subject: (*attachment* or *invoice* or *document*) or email.from.address: *)'
    );
  }

  if (detectionType === "cloud") {
    queryClauses.push(
      '(cloud.provider: * or user.name: * or event.category: ("iam" or "authentication" or "configuration"))'
    );
  }

  return queryClauses;
}

function buildRequiredFields(detectionType: DetectionType) {
  switch (detectionType) {
    case "registry":
      return ["event.code", "registry.path", "process.command_line"];
    case "network":
      return ["event.code", "process.name", "source.ip", "destination.ip"];
    case "email":
      return ["event.category", "email.subject"];
    case "authentication":
      return ["event.code", "user.name"];
    case "credential_access":
      return ["event.code", "process.name", "process.command_line", "file.path"];
    case "cloud":
      return ["event.category", "user.name", "cloud.provider"];
    default:
      return ["event.code", "process.name", "process.command_line"];
  }
}

function buildFallbackQuery(context: TechniqueContext, optionalSignals: AttackProfile) {
  const detectionType = determineDetectionType(context);
  const eventClauses = buildEventClauses(context, detectionType);
  const signalClauses = buildSignalClauses(context, detectionType, optionalSignals);
  const combinedClauses = [...eventClauses, ...signalClauses];

  return {
    behaviorIndicators: buildBehaviorIndicators(context, detectionType),
    detectionType,
    fallbackQuery: combinedClauses.map((clause) => `(${clause})`).join("\nand "),
    requiredFields: buildRequiredFields(detectionType),
    optionalSignals
  } satisfies TechniqueDetectionPlan;
}

function stripCodeFence(value: string) {
  const match = value.match(/```(?:\w+)?\s*([\s\S]*?)```/);
  return match ? match[1].trim() : value.trim();
}

function validateDetectionQuery(query: string, plan: TechniqueDetectionPlan) {
  const normalizedQuery = query.trim();

  if (!normalizedQuery) {
    return "Query is empty.";
  }

  for (const pattern of FORBIDDEN_QUERY_PATTERNS) {
    if (pattern.test(normalizedQuery)) {
      return "Query contains forbidden non-KQL syntax or non-ECS fields.";
    }
  }

  if (!ECS_FIELDS.some((field) => normalizedQuery.includes(field))) {
    return "Query must reference ECS-style fields such as process.name, process.command_line, host.name, source.ip, destination.ip, user.name, event.code, registry.path, or file.path.";
  }

  if (!plan.requiredFields.some((field) => normalizedQuery.includes(field))) {
    return `Query must include at least one of the required fields for this technique: ${plan.requiredFields.join(", ")}.`;
  }

  return null;
}

function buildPrompt(context: TechniqueContext, plan: TechniqueDetectionPlan) {
  return `
You are a senior detection engineer for Elastic and Kibana.

Generate a clean reusable KQL detection query for the selected MITRE ATT&CK technique.

Hard requirements:
- Use the MITRE technique as the primary source of detection logic
- Do not rely on the logs alone to define the behavior
- Build a reusable Elastic SIEM detection
- Use KQL only
- Use ECS-style fields such as process.name, process.command_line, host.name, source.ip, destination.ip, user.name, file.path, registry.path, and event.code
- Do not use SQL, calc, aggr, rex, lookup syntax, or legacy pipeline operators
- Keep the logic specific enough to express the behavior but broad enough to be reusable
- Return only the KQL query

Technique context:
${JSON.stringify(
    {
      technique_id: context.techniqueId,
      technique_name: context.techniqueName,
      tactic: context.tactic,
      description: context.description
    },
    null,
    2
  )}

Primary behavior indicators:
${JSON.stringify(plan.behaviorIndicators, null, 2)}

Optional secondary context:
${JSON.stringify(
    {
      processes: plan.optionalSignals.processes,
      command_lines: plan.optionalSignals.command_lines,
      registry_paths: plan.optionalSignals.registry_paths ?? [],
      file_paths: plan.optionalSignals.file_paths ?? [],
      network_ips: plan.optionalSignals.network_ips ?? [],
      event_codes: plan.optionalSignals.event_ids
    },
    null,
    2
  )}

Deterministic baseline query:
${plan.fallbackQuery}
`.trim();
}

async function generateDetectionQuery(client: OpenAI, prompt: string) {
  const response = await client.chat.completions.create({
    model: QUERY_MODEL,
    messages: [{ role: "user", content: prompt }]
  });

  return stripCodeFence(response.choices[0]?.message?.content ?? "");
}

export async function POST(request: NextRequest) {
  const body = (await request.json().catch(() => ({}))) as DetectionRequest;
  const logs = Array.isArray(body.filtered_logs)
    ? body.filtered_logs
    : Array.isArray(body.logs)
      ? body.logs
      : [];
  const context = resolveTechniqueContext(body);

  if (context.techniqueId === "Unknown technique") {
    return NextResponse.json(
      {
        error:
          "A MITRE technique ID is required to generate a technique-driven detection query."
      } satisfies DetectionApiResponse,
      { status: 400 }
    );
  }

  const optionalSignals =
    body.extracted_signals && hasSignals(body.extracted_signals)
      ? body.extracted_signals
      : logs.length > 0
        ? buildAttackProfileFromLogs(logs)
        : createEmptySignals();

  const plan = buildFallbackQuery(context, optionalSignals);
  const apiKey = process.env.OPENAI_API_KEY;
  let detectionQuery = plan.fallbackQuery;

  if (apiKey) {
    try {
      const client = new OpenAI({ apiKey });
      const prompt = buildPrompt(context, plan);
      const aiQuery = await generateDetectionQuery(client, prompt);
      const validationError = aiQuery
        ? validateDetectionQuery(aiQuery, plan)
        : "Query is empty.";

      if (!validationError) {
        detectionQuery = aiQuery;
      }
    } catch {
      detectionQuery = plan.fallbackQuery;
    }
  }

  const finalValidationError = validateDetectionQuery(detectionQuery, plan);
  if (finalValidationError) {
    detectionQuery = plan.fallbackQuery;
  }

  return NextResponse.json(
    {
      detection_query: detectionQuery
    } satisfies DetectionApiResponse,
    { status: 200 }
  );
}
