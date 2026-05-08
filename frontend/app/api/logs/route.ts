import https from "node:https";

import OpenAI from "openai";
import { NextRequest, NextResponse } from "next/server";

import { mitreTechniqueLookup } from "@/lib/mitre-matrix";
import {
  LogFieldDistribution,
  LogRecord,
  LogsApiResponse,
  NormalizedLogMessage,
  NormalizedObservable
} from "@/lib/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const DEFAULT_RESULT_SIZE = 400;
const RELATED_LOG_RESULT_LIMIT = 200;
const START_OFFSET_MS = 5 * 60_000;
const END_OFFSET_MS = 10 * 60_000;
const COMMON_SYSTEM_NOISE = new Set([
  "svchost.exe",
  "msmpeng.exe",
  "services.exe",
  "system"
]);
const TECHNIQUE_ID_PATTERN = /\bT\d{4}(?:\.\d{3})?\b/i;
const LOG_VALIDATION_MODEL = "gpt-4o-mini";

type ElasticConfig = {
  apiKey: string;
  index: string;
  password: string;
  rejectUnauthorized: boolean;
  url: string;
  username: string;
};

type ElasticsearchHit = {
  _id?: string;
  _source?: Record<string, unknown>;
};

type ElasticsearchResponse = {
  hits?: {
    hits?: ElasticsearchHit[];
  };
};

type TechniqueQueryContext = {
  description: string;
  tactic: string;
  techniqueId: string;
  techniqueName: string;
  testName: string;
};

type TechniqueTelemetryCategory =
  | "command_control"
  | "credential_access"
  | "defense_evasion"
  | "discovery"
  | "execution"
  | "exfiltration"
  | "lateral_movement"
  | "persistence"
  | "persistence_registry";

type TechniqueTelemetryPolicy = {
  allowedEventCodes: string[];
  category: TechniqueTelemetryCategory;
  includeCloud: boolean;
  includeNetwork: boolean;
  includeWindows: boolean;
  requireLogonTypes: string[];
};

type AiLogValidationResult = {
  reasoning: string;
  relevant_ids: string[];
};

function getElasticConfig(): null | ElasticConfig {
  const url = process.env.ELASTICSEARCH_URL?.trim() ?? "";
  const index = process.env.ELASTICSEARCH_INDEX?.trim() ?? "logs-*";
  const apiKey = process.env.ELASTICSEARCH_API_KEY?.trim() ?? "";
  const username = process.env.ELASTICSEARCH_USERNAME?.trim() ?? "";
  const password = process.env.ELASTICSEARCH_PASSWORD?.trim() ?? "";
  const rejectUnauthorized =
    (process.env.ELASTICSEARCH_REJECT_UNAUTHORIZED?.trim() ?? "false").toLowerCase() ===
    "true";

  if (!url || (!apiKey && (!username || !password))) {
    return null;
  }

  return {
    apiKey,
    index,
    password,
    rejectUnauthorized,
    url,
    username
  };
}

function createEmptyNormalizedMessage(): NormalizedLogMessage {
  return {
    actor: {
      user: {
        name: null,
        uid: null,
        type: null,
        email_addr: null
      }
    },
    subject: {
      user: {
        name: null,
        uid: null
      }
    },
    target: {
      user: {
        name: null,
        uid: null
      }
    },
    src_endpoint: {
      ip: null,
      port: null,
      country: null
    },
    dst_endpoint: {
      ip: null,
      port: null
    },
    client: {
      ip: null
    },
    process: {
      name: null,
      parent: {
        name: null
      },
      command_line: null
    },
    application: {
      name: null
    },
    http_request: {
      user_agent: null
    },
    status: null,
    status_code: null,
    status_detail: null,
    status_id: null,
    outcome: {
      result: null
    },
    authentication: {
      requirement: null,
      result: null
    },
    mfa: {
      result: null
    },
    device: {
      uid: null
    },
    cloud: {
      provider: null,
      region: null,
      account: {
        uid: null
      },
      project_uid: null
    },
    resource: {
      name: null,
      type: null
    },
    service: {
      name: null
    },
    category_uid: null,
    category_name: null,
    class_uid: null,
    class_name: null,
    type_uid: null,
    type_name: null,
    activity_id: null,
    activity_name: null,
    severity: null,
    severity_id: null,
    observables: [],
    raw_data: null
  };
}

function queryElasticsearch(config: ElasticConfig, query: object) {
  const target = new URL(config.url);
  const requestBody = JSON.stringify(query);
  const authorization = config.apiKey
    ? `ApiKey ${config.apiKey}`
    : `Basic ${Buffer.from(`${config.username}:${config.password}`).toString("base64")}`;

  return new Promise<{ statusCode: number; body: string }>((resolve, reject) => {
    const request = https.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port ? Number(target.port) : target.protocol === "https:" ? 443 : 80,
        path: `/${config.index}/_search`,
        method: "POST",
        agent: new https.Agent({ rejectUnauthorized: config.rejectUnauthorized }),
        headers: {
          Authorization: authorization,
          "Content-Length": Buffer.byteLength(requestBody),
          "Content-Type": "application/json"
        }
      },
      (response) => {
        let body = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => {
          body += chunk;
        });
        response.on("end", () => {
          resolve({ statusCode: response.statusCode ?? 500, body });
        });
      }
    );

    request.on("error", reject);
    request.write(requestBody);
    request.end();
  });
}

function buildMarkerQuery(marker: string) {
  return {
    size: 50,
    sort: [{ "@timestamp": "desc" as const }],
    query: {
      bool: {
        should: [
          { query_string: { query: `message:"${marker}"` } },
          { query_string: { query: `event.original:"${marker}"` } },
          { query_string: { query: `winlog.event_data.param1:"${marker}"` } }
        ],
        minimum_should_match: 1
      }
    }
  };
}

function buildTimeWindowQuery(startIso: string, endIso: string) {
  return {
    size: DEFAULT_RESULT_SIZE,
    sort: [{ "@timestamp": "desc" as const }],
    query: {
      range: {
        "@timestamp": {
          gte: startIso,
          lte: endIso
        }
      }
    }
  };
}

function getNested(source: Record<string, unknown> | undefined, path: string): unknown {
  let current: unknown = source;
  for (const segment of path.split(".")) {
    if (!current || typeof current !== "object" || !(segment in current)) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

function getPrimitive(source: Record<string, unknown> | undefined, path: string): null | number | string {
  const value = getNested(source, path);
  if (typeof value === "string" || typeof value === "number") {
    return value;
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  return null;
}

function getArrayJoined(source: Record<string, unknown> | undefined, path: string): string {
  const value = getNested(source, path);
  if (Array.isArray(value)) {
    return value
      .map((item) => (typeof item === "string" || typeof item === "number" ? String(item) : ""))
      .filter(Boolean)
      .join(", ");
  }
  const primitive = getPrimitive(source, path);
  return primitive == null ? "" : String(primitive);
}

function getString(source: Record<string, unknown> | undefined, path: string): string {
  const value = getPrimitive(source, path);
  return value == null ? "" : String(value);
}

function coalescePrimitive(...values: Array<null | number | string | undefined>) {
  return values.find((value) => value !== null && value !== undefined && String(value).trim() !== "") ?? null;
}

function coalesceString(...values: Array<null | number | string | undefined>) {
  const value = coalescePrimitive(...values);
  return value == null ? null : String(value);
}

function toBaseName(value: string | null) {
  const trimmed = (value ?? "").trim();
  if (!trimmed) {
    return "";
  }

  const parts = trimmed.replace(/\//g, "\\").split("\\");
  return parts[parts.length - 1];
}

function uniqueSorted(values: Iterable<string>) {
  return Array.from(new Set(Array.from(values).filter(Boolean))).sort();
}

function buildAttackTimeWindow(startTime: string, startOffsetMs: number, endOffsetMs: number) {
  const attackTs = Date.parse(startTime);
  if (Number.isNaN(attackTs)) {
    return {
      startIso: new Date(Date.now() - startOffsetMs).toISOString(),
      endIso: new Date(Date.now() + endOffsetMs).toISOString()
    };
  }

  return {
    startIso: new Date(attackTs - startOffsetMs).toISOString(),
    endIso: new Date(attackTs + endOffsetMs).toISOString()
  };
}

function resolveTechniqueContext(request: NextRequest) {
  const techniqueId = request.nextUrl.searchParams.get("technique_id")?.trim() ?? "";
  const testName = request.nextUrl.searchParams.get("test_name")?.trim() ?? "Unknown test";
  const lookup = techniqueId ? mitreTechniqueLookup.get(techniqueId) : undefined;

  return {
    description: lookup?.technique.description?.trim() ?? "",
    tactic: lookup?.tactic.name ?? "Unknown tactic",
    techniqueId: techniqueId || "Unknown technique",
    techniqueName: lookup?.technique.name ?? (techniqueId || "Unknown technique"),
    testName
  } satisfies TechniqueQueryContext;
}

function getNormalizedProcessName(source: Record<string, unknown> | undefined) {
  return (
    getString(source, "process.name") ||
    toBaseName(coalesceString(getPrimitive(source, "winlog.event_data.Image"))) ||
    toBaseName(coalesceString(getPrimitive(source, "winlog.event_data.NewProcessName"))) ||
    toBaseName(coalesceString(getPrimitive(source, "process.executable")))
  ).toLowerCase();
}

function getCommandLine(source: Record<string, unknown> | undefined) {
  return getString(source, "process.command_line") || getString(source, "winlog.event_data.CommandLine");
}

function getMessageText(source: Record<string, unknown> | undefined) {
  return getString(source, "message");
}

function getFilePath(source: Record<string, unknown> | undefined) {
  return (
    getString(source, "file.path") ||
    getString(source, "winlog.event_data.TargetFilename") ||
    getString(source, "process.executable")
  );
}

function getRegistryPath(source: Record<string, unknown> | undefined) {
  return getString(source, "registry.path") || getString(source, "winlog.event_data.ObjectName");
}

function getDestinationIp(source: Record<string, unknown> | undefined) {
  return getString(source, "winlog.event_data.DestinationIp") || getString(source, "destination.ip");
}

function getSourceIp(source: Record<string, unknown> | undefined) {
  return (
    getString(source, "winlog.event_data.IpAddress") ||
    getString(source, "source.ip") ||
    getString(source, "client.ip")
  );
}

function getEventCode(source: Record<string, unknown> | undefined) {
  return getString(source, "winlog.event_id") || getString(source, "event.code");
}

function getLogonType(source: Record<string, unknown> | undefined) {
  return getString(source, "winlog.event_data.LogonType");
}

function determineTechniqueTelemetryCategory(context: TechniqueQueryContext) {
  const corpus = uniqueSorted(
    [context.techniqueId, context.techniqueName, context.tactic, context.description]
      .join(" ")
      .toLowerCase()
      .split(/[^a-z0-9_.:\\/-]+/)
  ).join(" ");

  if (/\b(registry|run key|autorun|runonce)\b/.test(corpus)) {
    return "persistence_registry" as const;
  }

  if (/\b(credential|lsass|sekurlsa|mimikatz|dumping|kerberoast|password)\b/.test(corpus)) {
    return "credential_access" as const;
  }

  if (/\b(lateral movement|remote service|psexec|winrm|rdp|smb|remote desktop)\b/.test(corpus)) {
    return "lateral_movement" as const;
  }

  if (/\b(exfil|exfiltration|archive collected data|transfer)\b/.test(corpus)) {
    return "exfiltration" as const;
  }

  if (/\b(command and control|c2|beacon|proxy|web service)\b/.test(corpus)) {
    return "command_control" as const;
  }

  if (/\b(defense evasion|masquerad|obfuscat|indicator removal)\b/.test(corpus)) {
    return "defense_evasion" as const;
  }

  if (/\b(discovery|enumeration|system owner|account discovery|network service scanning)\b/.test(corpus)) {
    return "discovery" as const;
  }

  if (/\b(persistence|scheduled task|service|startup|boot)\b/.test(corpus)) {
    return "persistence" as const;
  }

  return "execution" as const;
}

function buildTechniqueTelemetryPolicy(context: TechniqueQueryContext) {
  const category = determineTechniqueTelemetryCategory(context);

  switch (category) {
    case "persistence_registry":
      return {
        allowedEventCodes: ["4657", "13", "4688"],
        category,
        includeCloud: false,
        includeNetwork: false,
        includeWindows: true,
        requireLogonTypes: []
      } satisfies TechniqueTelemetryPolicy;
    case "credential_access":
      return {
        allowedEventCodes: ["10", "4688", "4624", "4625"],
        category,
        includeCloud: false,
        includeNetwork: false,
        includeWindows: true,
        requireLogonTypes: []
      } satisfies TechniqueTelemetryPolicy;
    case "lateral_movement":
      return {
        allowedEventCodes: ["4624", "4648", "4688"],
        category,
        includeCloud: false,
        includeNetwork: true,
        includeWindows: true,
        requireLogonTypes: ["3", "10"]
      } satisfies TechniqueTelemetryPolicy;
    case "command_control":
      return {
        allowedEventCodes: ["3", "4688"],
        category,
        includeCloud: false,
        includeNetwork: true,
        includeWindows: true,
        requireLogonTypes: []
      } satisfies TechniqueTelemetryPolicy;
    case "exfiltration":
      return {
        allowedEventCodes: ["3", "11", "4688"],
        category,
        includeCloud: true,
        includeNetwork: true,
        includeWindows: true,
        requireLogonTypes: []
      } satisfies TechniqueTelemetryPolicy;
    case "defense_evasion":
      return {
        allowedEventCodes: ["4688", "1", "13", "4657"],
        category,
        includeCloud: false,
        includeNetwork: false,
        includeWindows: true,
        requireLogonTypes: []
      } satisfies TechniqueTelemetryPolicy;
    case "discovery":
      return {
        allowedEventCodes: ["4688", "1"],
        category,
        includeCloud: false,
        includeNetwork: true,
        includeWindows: true,
        requireLogonTypes: []
      } satisfies TechniqueTelemetryPolicy;
    case "persistence":
      return {
        allowedEventCodes: ["4688", "1", "11"],
        category,
        includeCloud: false,
        includeNetwork: false,
        includeWindows: true,
        requireLogonTypes: []
      } satisfies TechniqueTelemetryPolicy;
    case "execution":
    default:
      return {
        allowedEventCodes: ["4688", "1", "4104"],
        category,
        includeCloud: false,
        includeNetwork: false,
        includeWindows: true,
        requireLogonTypes: []
      } satisfies TechniqueTelemetryPolicy;
  }
}

function isAtomicNoiseHit(hit: ElasticsearchHit) {
  const source = hit._source;
  if (!source) {
    return false;
  }

  const commandLine = getCommandLine(source).toLowerCase();
  const processName = getNormalizedProcessName(source).toLowerCase();
  const message = getMessageText(source).toLowerCase();
  const filePath = getFilePath(source).toLowerCase();

  return (
    commandLine.includes("invoke-atomictest") ||
    commandLine.includes("atomic.ps1") ||
    processName.includes("atomic") ||
    message.includes("atomicrunner") ||
    filePath.includes("atomicredteam") ||
    TECHNIQUE_ID_PATTERN.test(commandLine)
  );
}

function isCommonSystemNoiseHit(hit: ElasticsearchHit) {
  const source = hit._source;
  if (!source) {
    return false;
  }

  return COMMON_SYSTEM_NOISE.has(getNormalizedProcessName(source));
}

function isRelevantEventTypeHit(hit: ElasticsearchHit, policy: TechniqueTelemetryPolicy) {
  const source = hit._source;
  if (!source) {
    return false;
  }

  const eventCode = getEventCode(source);
  const channel = getString(source, "winlog.channel").toLowerCase();
  const eventModule = getString(source, "event.module").toLowerCase();
  const eventDataset = getString(source, "event.dataset").toLowerCase();
  const sourceIp = getSourceIp(source);
  const destinationIp = getDestinationIp(source);
  const isWindowsSource =
    channel.includes("security") ||
    channel.includes("powershell") ||
    channel.includes("sysmon") ||
    eventModule.includes("winlogbeat") ||
    eventDataset.includes("windows");
  const isCloudSource =
    channel.includes("azure") ||
    eventModule.includes("cloud") ||
    eventDataset.includes("cloud");
  const isNetworkSource =
    eventDataset.includes("network") || channel.includes("network") || Boolean(destinationIp || sourceIp);

  if (policy.includeCloud && isCloudSource) {
    return true;
  }

  if (policy.includeNetwork && isNetworkSource) {
    return true;
  }

  if (policy.includeWindows && isWindowsSource) {
    if (!eventCode || !policy.allowedEventCodes.includes(eventCode)) {
      return false;
    }

    if (policy.requireLogonTypes.length > 0 && eventCode === "4624") {
      return policy.requireLogonTypes.includes(getLogonType(source));
    }

    return true;
  }

  return eventCode ? policy.allowedEventCodes.includes(eventCode) : false;
}

function hasMeaningfulTelemetry(hit: ElasticsearchHit) {
  const source = hit._source;
  if (!source) {
    return false;
  }

  return Boolean(
    getCommandLine(source) ||
      getFilePath(source) ||
      getRegistryPath(source) ||
      getSourceIp(source) ||
      getDestinationIp(source) ||
      getEventCode(source)
  );
}

function matchesTechniqueCategorySignal(hit: ElasticsearchHit, policy: TechniqueTelemetryPolicy) {
  const source = hit._source;
  if (!source) {
    return false;
  }

  const commandLine = getCommandLine(source).toLowerCase();
  const processName = getNormalizedProcessName(source);
  const eventCode = getEventCode(source);
  const filePath = getFilePath(source).toLowerCase();
  const registryPath = getRegistryPath(source).toLowerCase();
  const sourceIp = getSourceIp(source);
  const destinationIp = getDestinationIp(source);
  const hasNetwork = Boolean(sourceIp || destinationIp);

  switch (policy.category) {
    case "persistence_registry":
      return Boolean(registryPath || filePath || ["13", "4657", "4688", "1"].includes(eventCode));
    case "credential_access":
      return (
        processName.includes("procdump") ||
        commandLine.includes("lsass") ||
        filePath.includes("lsass") ||
        eventCode === "10"
      );
    case "lateral_movement":
      return (
        hasNetwork ||
        commandLine.includes("psexec") ||
        commandLine.includes("winrm") ||
        commandLine.includes("sc.exe")
      );
    case "command_control":
      return hasNetwork || commandLine.includes("http") || commandLine.includes("curl");
    case "exfiltration":
      return hasNetwork || filePath.includes(".zip") || filePath.includes(".7z");
    case "defense_evasion":
      return (
        commandLine.includes("rundll32") ||
        commandLine.includes("reg ") ||
        registryPath.includes("run")
      );
    case "discovery":
      return (
        commandLine.includes("whoami") ||
        commandLine.includes("net user") ||
        commandLine.includes("systeminfo") ||
        commandLine.includes("tasklist")
      );
    case "persistence":
      return (
        commandLine.includes("schtasks") ||
        commandLine.includes("sc.exe") ||
        filePath.includes("startup")
      );
    case "execution":
    default:
      return Boolean(commandLine || processName);
  }
}

function filterNoiseHits(hits: ElasticsearchHit[]) {
  return hits.filter((hit) => !isAtomicNoiseHit(hit) && !isCommonSystemNoiseHit(hit));
}

function buildCandidatePool(hits: ElasticsearchHit[], policy: TechniqueTelemetryPolicy) {
  return hits.filter(
    (hit) =>
      hasMeaningfulTelemetry(hit) &&
      isRelevantEventTypeHit(hit, policy) &&
      matchesTechniqueCategorySignal(hit, policy)
  );
}

function sortHitsAscending(hits: ElasticsearchHit[]) {
  return [...hits].sort((left, right) => {
    const leftValue = Date.parse(getString(left._source, "@timestamp"));
    const rightValue = Date.parse(getString(right._source, "@timestamp"));

    if (Number.isNaN(leftValue) || Number.isNaN(rightValue)) {
      return getString(left._source, "@timestamp").localeCompare(getString(right._source, "@timestamp"));
    }

    return leftValue - rightValue;
  });
}

function pushObservable(observables: NormalizedObservable[], name: string, value: null | number | string, type: string) {
  if (value == null || String(value).trim() === "") {
    return;
  }

  const normalizedValue = typeof value === "number" ? value : String(value);
  if (observables.some((item) => item.name === name && item.value === normalizedValue && item.type === type)) {
    return;
  }

  observables.push({
    name,
    value: normalizedValue,
    type
  });
}

function normalizeLogRecord(hit: ElasticsearchHit, index: number): LogRecord {
  const source = hit._source ?? {};
  const message = createEmptyNormalizedMessage();
  const processName = coalesceString(
    getPrimitive(source, "process.name"),
    toBaseName(coalesceString(getPrimitive(source, "winlog.event_data.Image"))),
    toBaseName(coalesceString(getPrimitive(source, "winlog.event_data.NewProcessName"))),
    toBaseName(coalesceString(getPrimitive(source, "process.executable")))
  );
  const parentProcessName = coalesceString(
    toBaseName(coalesceString(getPrimitive(source, "winlog.event_data.ParentImage"))),
    getPrimitive(source, "winlog.event_data.ParentProcessName"),
    getPrimitive(source, "process.parent.name"),
    toBaseName(coalesceString(getPrimitive(source, "process.parent.executable")))
  );
  const commandLine = coalesceString(
    getPrimitive(source, "process.command_line"),
    getPrimitive(source, "winlog.event_data.CommandLine")
  );
  const srcIp = coalesceString(
    getPrimitive(source, "winlog.event_data.IpAddress"),
    getPrimitive(source, "source.ip"),
    getPrimitive(source, "client.ip")
  );
  const dstIp = coalesceString(
    getPrimitive(source, "winlog.event_data.DestinationIp"),
    getPrimitive(source, "destination.ip")
  );
  const srcPort = coalescePrimitive(
    getPrimitive(source, "winlog.event_data.SourcePort"),
    getPrimitive(source, "source.port")
  );
  const dstPort = coalescePrimitive(
    getPrimitive(source, "winlog.event_data.DestinationPort"),
    getPrimitive(source, "destination.port")
  );
  const resourceName = coalesceString(
    getPrimitive(source, "winlog.event_data.TargetFilename"),
    getPrimitive(source, "file.path"),
    getPrimitive(source, "winlog.event_data.ObjectName"),
    getPrimitive(source, "registry.path")
  );
  const rawText = coalesceString(getPrimitive(source, "message"));

  message.actor.user.name = coalesceString(getPrimitive(source, "winlog.user.name"), getPrimitive(source, "user.name"));
  message.actor.user.uid = coalesceString(getPrimitive(source, "winlog.user.identifier"), getPrimitive(source, "user.id"));
  message.actor.user.type = coalesceString(getPrimitive(source, "winlog.user.type"), getPrimitive(source, "user.type"));
  message.actor.user.email_addr = coalesceString(getPrimitive(source, "user.email"), getPrimitive(source, "winlog.user.email"));

  message.subject.user.name = coalesceString(
    getPrimitive(source, "winlog.event_data.SubjectUserName"),
    getPrimitive(source, "subject.user.name")
  );
  message.subject.user.uid = coalesceString(
    getPrimitive(source, "winlog.event_data.SubjectUserSid"),
    getPrimitive(source, "subject.user.uid")
  );

  message.target.user.name = coalesceString(
    getPrimitive(source, "winlog.event_data.TargetUserName"),
    getPrimitive(source, "target.user.name")
  );
  message.target.user.uid = coalesceString(
    getPrimitive(source, "winlog.event_data.TargetUserSid"),
    getPrimitive(source, "target.user.uid")
  );

  message.src_endpoint.ip = srcIp;
  message.src_endpoint.port = srcPort;
  message.src_endpoint.country = coalesceString(
    getPrimitive(source, "source.geo.country_name"),
    getPrimitive(source, "client.geo.country_name")
  );
  message.dst_endpoint.ip = dstIp;
  message.dst_endpoint.port = dstPort;
  message.client.ip = coalesceString(getPrimitive(source, "client.ip"), srcIp);

  message.process.name = processName;
  message.process.parent.name = parentProcessName;
  message.process.command_line = commandLine;

  message.application.name = coalesceString(
    getPrimitive(source, "application.name"),
    getPrimitive(source, "winlog.provider_name"),
    getPrimitive(source, "provider_name"),
    processName
  );
  message.http_request.user_agent = coalesceString(
    getPrimitive(source, "user_agent.original"),
    getPrimitive(source, "http.request.user_agent"),
    getPrimitive(source, "winlog.event_data.UserAgent")
  );

  message.status = coalesceString(getPrimitive(source, "event.outcome"), getPrimitive(source, "status"));
  message.status_code = coalescePrimitive(
    getPrimitive(source, "winlog.event_data.Status"),
    getPrimitive(source, "http.response.status_code")
  );
  message.status_detail = coalesceString(
    getPrimitive(source, "winlog.event_data.StatusDescription"),
    rawText
  );
  message.status_id = coalescePrimitive(
    getPrimitive(source, "winlog.event_id"),
    getPrimitive(source, "event.code")
  );

  message.outcome.result = coalesceString(
    getPrimitive(source, "event.outcome"),
    getPrimitive(source, "winlog.event_data.Result")
  );
  message.authentication.requirement = coalesceString(
    getPrimitive(source, "winlog.event_data.AuthenticationPackageName"),
    getPrimitive(source, "winlog.event_data.LogonProcessName")
  );
  message.authentication.result = coalesceString(
    getPrimitive(source, "winlog.event_data.Status"),
    getPrimitive(source, "event.outcome")
  );
  message.mfa.result = coalesceString(
    getPrimitive(source, "winlog.event_data.MfaResult"),
    getPrimitive(source, "winlog.event_data.AuthenticationDetails")
  );

  message.device.uid = coalesceString(
    getPrimitive(source, "host.name"),
    getPrimitive(source, "winlog.computer_name"),
    getPrimitive(source, "device.id"),
    getPrimitive(source, "agent.name")
  );

  message.cloud.provider = coalesceString(getPrimitive(source, "cloud.provider"));
  message.cloud.region = coalesceString(getPrimitive(source, "cloud.region"));
  message.cloud.account.uid = coalesceString(
    getPrimitive(source, "cloud.account.id"),
    getPrimitive(source, "cloud.account.uid")
  );
  message.cloud.project_uid = coalesceString(
    getPrimitive(source, "cloud.project.id"),
    getPrimitive(source, "cloud.project_uid")
  );

  message.resource.name = resourceName;
  message.resource.type = coalesceString(
    getPrimitive(source, "resource.type"),
    resourceName
      ? getString(source, "winlog.event_data.TargetFilename")
        ? "file"
        : getString(source, "registry.path") || getString(source, "winlog.event_data.ObjectName")
          ? "registry"
          : "resource"
      : null
  );
  message.service.name = coalesceString(
    getPrimitive(source, "winlog.event_data.ServiceName"),
    getPrimitive(source, "service.name")
  );

  message.category_uid = coalescePrimitive(getPrimitive(source, "event.category_id"));
  message.category_name = coalesceString(getArrayJoined(source, "event.category"), getPrimitive(source, "event.kind"));
  message.class_uid = coalescePrimitive(getPrimitive(source, "event.dataset"));
  message.class_name = coalesceString(
    getPrimitive(source, "winlog.channel"),
    getPrimitive(source, "event.module")
  );
  message.type_uid = coalescePrimitive(
    getPrimitive(source, "winlog.record_id"),
    getPrimitive(source, "event.sequence")
  );
  message.type_name = coalesceString(
    getPrimitive(source, "event.action"),
    getPrimitive(source, "winlog.task")
  );
  message.activity_id = coalescePrimitive(
    getPrimitive(source, "winlog.event_id"),
    getPrimitive(source, "event.code")
  );
  message.activity_name = coalesceString(
    getPrimitive(source, "event.action"),
    getPrimitive(source, "event.reason"),
    rawText
  );

  message.severity = coalesceString(
    getPrimitive(source, "log.level"),
    getPrimitive(source, "event.severity_label"),
    getPrimitive(source, "winlog.level")
  );
  message.severity_id = coalescePrimitive(
    getPrimitive(source, "event.severity"),
    getPrimitive(source, "log.syslog.severity.code")
  );

  message.raw_data = source;

  pushObservable(message.observables, "process.name", message.process.name, "process");
  pushObservable(message.observables, "process.parent.name", message.process.parent.name, "process");
  pushObservable(message.observables, "process.command_line", message.process.command_line, "command_line");
  pushObservable(message.observables, "actor.user.name", message.actor.user.name, "user");
  pushObservable(message.observables, "src_endpoint.ip", message.src_endpoint.ip, "ip");
  pushObservable(message.observables, "dst_endpoint.ip", message.dst_endpoint.ip, "ip");
  pushObservable(message.observables, "resource.name", message.resource.name, "resource");
  pushObservable(message.observables, "service.name", message.service.name, "service");

  return {
    id: hit._id ?? `${getString(source, "@timestamp") || "log"}-${index}`,
    timestamp: getString(source, "@timestamp"),
    message
  };
}

function buildAiLogSummary(log: LogRecord) {
  return {
    id: log.id,
    timestamp: log.timestamp,
    event_code: log.message.activity_id ?? log.message.status_id,
    host: log.message.device.uid,
    user: log.message.actor.user.name ?? log.message.subject.user.name ?? log.message.target.user.name,
    process: log.message.process.name,
    parent_process: log.message.process.parent.name,
    command_line: log.message.process.command_line,
    resource: log.message.resource.name,
    resource_type: log.message.resource.type,
    source_ip: log.message.src_endpoint.ip,
    destination_ip: log.message.dst_endpoint.ip,
    activity: log.message.activity_name,
    raw: typeof log.message.raw_data === "string" ? log.message.raw_data : null
  };
}

function stripCodeFence(value: string) {
  const match = value.match(/```(?:\w+)?\s*([\s\S]*?)```/);
  return match ? match[1].trim() : value.trim();
}

function parseAiValidationResult(content: string): AiLogValidationResult | null {
  try {
    const parsed = JSON.parse(stripCodeFence(content)) as Partial<AiLogValidationResult>;
    const relevantIds = Array.isArray(parsed.relevant_ids)
      ? parsed.relevant_ids.filter((value): value is string => typeof value === "string")
      : [];
    const reasoning = typeof parsed.reasoning === "string" ? parsed.reasoning.trim() : "";

    return {
      reasoning,
      relevant_ids: relevantIds
    };
  } catch {
    return null;
  }
}

function buildAiValidationPrompt(
  context: TechniqueQueryContext,
  policy: TechniqueTelemetryPolicy,
  logs: LogRecord[]
) {
  return `
You are a detection engineer working with Elastic telemetry.

Technique: ${context.techniqueId}
Attack: ${context.techniqueName}
Category: ${policy.category}
Description: ${context.description || "No description available."}

Task:
1. Identify logs relevant to this attack behavior
2. Remove unrelated noise
3. Return only relevant log ids
4. Briefly explain why the selected logs are relevant

Return JSON only in this shape:
{
  "relevant_ids": ["log-id-1", "log-id-2"],
  "reasoning": "short explanation"
}

Logs:
${JSON.stringify(logs.map(buildAiLogSummary), null, 2)}
`.trim();
}

async function validateLogsWithAi(
  client: OpenAI,
  context: TechniqueQueryContext,
  policy: TechniqueTelemetryPolicy,
  logs: LogRecord[]
) {
  const response = await client.chat.completions.create({
    model: LOG_VALIDATION_MODEL,
    messages: [{ role: "user", content: buildAiValidationPrompt(context, policy, logs) }],
    response_format: { type: "json_object" }
  });

  return parseAiValidationResult(response.choices[0]?.message?.content ?? "");
}

function flattenObject(
  value: unknown,
  prefix = "",
  output: Record<string, string[]> = {}
) {
  if (value == null) {
    return output;
  }

  if (Array.isArray(value)) {
    if (prefix) {
      output[prefix] = output[prefix] ?? [];
      output[prefix].push(JSON.stringify(value));
    }
    return output;
  }

  if (typeof value === "object") {
    for (const [key, nestedValue] of Object.entries(value as Record<string, unknown>)) {
      const nextPrefix = prefix ? `${prefix}.${key}` : key;
      flattenObject(nestedValue, nextPrefix, output);
    }
    return output;
  }

  if (prefix) {
    output[prefix] = output[prefix] ?? [];
    output[prefix].push(String(value));
  }

  return output;
}

function deriveAvailableFields(logs: LogRecord[]) {
  const fields = new Set<string>();

  for (const log of logs) {
    for (const field of Object.keys(flattenObject(log.message))) {
      fields.add(field);
    }
  }

  return Array.from(fields).sort((left, right) => left.localeCompare(right));
}

function deriveFieldDistribution(logs: LogRecord[]): LogFieldDistribution {
  const distribution: LogFieldDistribution = {};

  for (const log of logs) {
    const flattened = flattenObject(log.message);

    for (const [field, values] of Object.entries(flattened)) {
      distribution[field] = distribution[field] ?? {};
      for (const value of values) {
        distribution[field][value] = (distribution[field][value] ?? 0) + 1;
      }
    }
  }

  return distribution;
}

function buildEmptyResponse(error?: string) {
  return {
    total_logs: 0,
    marker_logs: [],
    related_logs: [],
    query_language: "kql",
    ...(error ? { error } : {})
  } satisfies LogsApiResponse;
}

export async function GET(request: NextRequest) {
  const config = getElasticConfig();
  if (!config) {
    return NextResponse.json(
      buildEmptyResponse(
        "Elasticsearch is not configured. Set ELASTICSEARCH_URL plus ELASTICSEARCH_API_KEY or ELASTICSEARCH_USERNAME and ELASTICSEARCH_PASSWORD."
      ),
      { status: 400 }
    );
  }

  const startTime = request.nextUrl.searchParams.get("start_time")?.trim();
  const marker = request.nextUrl.searchParams.get("marker")?.trim();
  const techniqueContext = resolveTechniqueContext(request);
  const telemetryPolicy = buildTechniqueTelemetryPolicy(techniqueContext);

  if (!startTime || Number.isNaN(Date.parse(startTime))) {
    return NextResponse.json(buildEmptyResponse("Missing or invalid query param: start_time"), {
      status: 400
    });
  }

  if (!marker) {
    return NextResponse.json(buildEmptyResponse("Missing required query param: marker"), {
      status: 400
    });
  }

  try {
    const markerResponse = await queryElasticsearch(config, buildMarkerQuery(marker));

    if (markerResponse.statusCode < 200 || markerResponse.statusCode >= 300) {
      return NextResponse.json(
        buildEmptyResponse(
          `Elasticsearch request failed with status ${markerResponse.statusCode}`
        ),
        { status: 502 }
      );
    }

    const markerParsed = JSON.parse(markerResponse.body) as ElasticsearchResponse;
    const markerHits = markerParsed.hits?.hits ?? [];
    const { startIso, endIso } = buildAttackTimeWindow(startTime, START_OFFSET_MS, END_OFFSET_MS);
    const timeWindowResponse = await queryElasticsearch(
      config,
      buildTimeWindowQuery(startIso, endIso)
    );

    if (timeWindowResponse.statusCode < 200 || timeWindowResponse.statusCode >= 300) {
      return NextResponse.json(
        buildEmptyResponse(
          `Elasticsearch request failed with status ${timeWindowResponse.statusCode}`
        ),
        { status: 502 }
      );
    }

    const timeWindowParsed = JSON.parse(timeWindowResponse.body) as ElasticsearchResponse;
    const timeWindowHits = timeWindowParsed.hits?.hits ?? [];
    const filteredWindowHits = filterNoiseHits(timeWindowHits);
    const candidateHits = buildCandidatePool(filteredWindowHits, telemetryPolicy);
    const fallbackCandidateHits =
      candidateHits.length > 0 ? candidateHits : filteredWindowHits.filter(hasMeaningfulTelemetry);
    const meaningfulHits = sortHitsAscending(fallbackCandidateHits);
    const limitedHits = meaningfulHits.slice(0, RELATED_LOG_RESULT_LIMIT);
    const relatedLogs = limitedHits.map(normalizeLogRecord);
    let filteredLogs = relatedLogs;
    let reasoning = "";

    if (relatedLogs.length > 0 && process.env.OPENAI_API_KEY) {
      try {
        const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
        const aiValidation = await validateLogsWithAi(
          client,
          techniqueContext,
          telemetryPolicy,
          relatedLogs
        );

        if (aiValidation && aiValidation.relevant_ids.length > 0) {
          const relevantIdSet = new Set(aiValidation.relevant_ids);
          const aiFilteredLogs = relatedLogs.filter((log) => relevantIdSet.has(log.id));

          if (aiFilteredLogs.length > 0) {
            filteredLogs = aiFilteredLogs;
            reasoning = aiValidation.reasoning;
          }
        } else if (aiValidation?.reasoning) {
          reasoning = aiValidation.reasoning;
        }
      } catch {
        filteredLogs = relatedLogs;
      }
    }

    const markerLogs = sortHitsAscending(filterNoiseHits(markerHits)).map(normalizeLogRecord);
    const availableFields = deriveAvailableFields(filteredLogs);
    const fieldDistribution = deriveFieldDistribution(filteredLogs);

    return NextResponse.json(
      {
        total_logs: meaningfulHits.length,
        marker_hits: markerHits.length,
        filtered_logs: filteredLogs,
        marker_logs: markerLogs,
        related_logs: relatedLogs,
        available_fields: availableFields,
        field_distribution: fieldDistribution,
        reasoning,
        query_language: "kql",
        source: markerHits.length > 0 ? "marker" : "fallback"
      } satisfies LogsApiResponse,
      { status: 200 }
    );
  } catch (error) {
    return NextResponse.json(
      buildEmptyResponse(
        error instanceof Error ? error.message : "Failed to query Elasticsearch"
      ),
      { status: 500 }
    );
  }
}
