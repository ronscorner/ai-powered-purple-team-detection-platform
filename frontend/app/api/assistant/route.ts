import OpenAI from "openai";
import { NextRequest, NextResponse } from "next/server";

import { mitreTechniqueLookup } from "@/lib/mitre-matrix";

type AssistantRequest = {
  kqlQuery?: string;
  prompt?: string;
  selectedTestName?: string;
  techniqueId?: string;
  logs?: Array<{
    timestamp: string;
    source: string;
    eventId: string;
    severity: string;
    message: unknown;
  }>;
};

function getNestedValue(record: Record<string, unknown>, path: string) {
  let current: unknown = record;

  for (const segment of path.split(".")) {
    if (!current || typeof current !== "object" || !(segment in current)) {
      return undefined;
    }

    current = (current as Record<string, unknown>)[segment];
  }

  return current;
}

function getMessageField(message: unknown, path: string) {
  if (!message || typeof message !== "object") {
    return null;
  }

  const value = getNestedValue(message as Record<string, unknown>, path);
  if (typeof value === "string" || typeof value === "number") {
    return String(value);
  }

  return null;
}

function stringifyMessage(message: unknown) {
  if (typeof message === "string") {
    return message;
  }

  try {
    return JSON.stringify(message);
  } catch {
    return String(message);
  }
}

function summarizeLogs(logs: NonNullable<AssistantRequest["logs"]>) {
  const perEventIdCount = new Map<string, number>();
  const diversifiedLogs: typeof logs = [];

  for (const log of logs) {
    const eventId = log.eventId || "-";
    const currentCount = perEventIdCount.get(eventId) ?? 0;
    if (currentCount < 4 && diversifiedLogs.length < 20) {
      diversifiedLogs.push(log);
      perEventIdCount.set(eventId, currentCount + 1);
    }
  }

  return diversifiedLogs.map((log) => ({
    "@timestamp": log.timestamp,
    "destination.ip":
      getMessageField(log.message, "dst_endpoint.ip") ??
      getMessageField(log.message, "destination.ip"),
    "event.code": log.eventId,
    "event.severity": log.severity,
    "host.name":
      getMessageField(log.message, "device.uid") ??
      getMessageField(log.message, "host.name"),
    "message": stringifyMessage(log.message).slice(0, 320),
    "process.command_line": getMessageField(log.message, "process.command_line"),
    "process.name": getMessageField(log.message, "process.name"),
    "source.ip":
      getMessageField(log.message, "src_endpoint.ip") ??
      getMessageField(log.message, "source.ip") ??
      getMessageField(log.message, "client.ip"),
    "user.name":
      getMessageField(log.message, "actor.user.name") ??
      getMessageField(log.message, "subject.user.name") ??
      getMessageField(log.message, "target.user.name")
  }));
}

function summarizeEventIdCounts(logs: NonNullable<AssistantRequest["logs"]>) {
  const counts = new Map<string, number>();

  for (const log of logs) {
    const eventId = log.eventId?.trim() || "-";
    counts.set(eventId, (counts.get(eventId) ?? 0) + 1);
  }

  return Object.fromEntries(
    Array.from(counts.entries()).sort((left, right) => right[1] - left[1])
  );
}

function buildAssistantPrompt(body: AssistantRequest) {
  const techniqueId = body.techniqueId?.trim() || "Unknown technique";
  const lookup = mitreTechniqueLookup.get(techniqueId);
  const techniqueName = lookup?.technique.name ?? techniqueId;
  const tactic = lookup?.tactic.name ?? "Unknown tactic";
  const techniqueDescription =
    lookup?.technique.description?.trim() ?? "No MITRE description available.";
  const logsPreview = summarizeLogs(body.logs ?? []);
  const eventIdCounts = summarizeEventIdCounts(body.logs ?? []);
  const currentQuery =
    body.kqlQuery?.trim() || "No current detection query available.";
  const analystPrompt = body.prompt?.trim() || "Explain the current attack.";

  return [
    "You are a senior Elastic detection engineer and analyst copilot.",
    "Help the analyst with the current MITRE attack context only.",
    "You can:",
    "- explain the MITRE technique and likely behavior",
    "- explain what the retrieved Elastic telemetry shows",
    "- highlight suspicious or important ECS signals",
    "- explain the current detection query",
    "- improve the current detection query based on analyst requirements",
    "",
    "Rules:",
    "- be specific to the provided attack context",
    "- if logs are sparse, say that clearly instead of guessing",
    "- if asked to improve the query, include an updated KQL query in a fenced code block",
    "- generate Kibana-friendly KQL using ECS-style fields such as process.name, process.command_line, host.name, source.ip, destination.ip, user.name, file.path, registry.path, and event.code",
    "- do not use SQL, lookup syntax, rex, calc, aggr, or pipeline operators from legacy SIEM query languages",
    "- if command_line is null or missing, explain that this is usually a telemetry-source or logging-configuration limitation",
    "- do not claim all logs are a single event code unless the counts below confirm that",
    "- use the event code counts to explain dominant telemetry patterns",
    "- never return one long paragraph",
    "- use short sections with markdown headings and bullet points",
    "- keep the answer concise but useful",
    "",
    "Preferred response format:",
    "## Summary",
    "- short answer",
    "## What The Telemetry Shows",
    "- 2 to 5 bullets",
    "## What Stands Out",
    "- 2 to 5 bullets",
    "## Detection Guidance",
    "- short guidance",
    "- include ```kql``` only if you are proposing or revising a query",
    "",
    `Technique ID: ${techniqueId}`,
    `Technique Name: ${techniqueName}`,
    `Tactic: ${tactic}`,
    `Selected Test: ${body.selectedTestName ?? "Unknown test"}`,
    `MITRE Description: ${techniqueDescription}`,
    "",
    "Current Detection Query:",
    currentQuery,
    "",
    `Total Retrieved Logs: ${(body.logs ?? []).length}`,
    "Event Code Counts:",
    JSON.stringify(eventIdCounts, null, 2),
    "",
    "Retrieved Logs:",
    JSON.stringify(logsPreview, null, 2),
    "",
    "Analyst Request:",
    analystPrompt
  ].join("\n");
}

export async function POST(request: NextRequest) {
  const body = (await request.json().catch(() => ({}))) as AssistantRequest;
  const apiKey = process.env.OPENAI_API_KEY;

  if (!apiKey) {
    return NextResponse.json(
      {
        error:
          "OPENAI_API_KEY is not set. Add it to your environment to enable the AI Assistant."
      },
      { status: 400 }
    );
  }

  const model = process.env.OPENAI_MODEL ?? "gpt-4o-mini";
  const prompt = body.prompt?.trim();

  if (!prompt) {
    return NextResponse.json({ error: "Prompt is required." }, { status: 400 });
  }

  try {
    const client = new OpenAI({ apiKey });
    const completion = await client.chat.completions.create({
      model,
      messages: [
        {
          role: "system",
          content:
            "You are an experienced Elastic detection engineering assistant. Help analysts interpret telemetry, explain detections, improve KQL logic, and answer natural-language questions. Prefer Kibana-friendly KQL and ECS field mappings. Never return SQL, calc, aggr, rex, lookup syntax, or legacy pipeline syntax. Always format answers in readable markdown with short sections and bullets."
        },
        {
          role: "user",
          content: buildAssistantPrompt(body)
        }
      ]
    });

    const message = completion.choices[0]?.message?.content?.trim();

    return NextResponse.json({
      message:
        message || "I could not generate a useful answer for this attack context."
    });
  } catch (error) {
    return NextResponse.json(
      {
        error: `OpenAI API request failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      },
      { status: 500 }
    );
  }
}
