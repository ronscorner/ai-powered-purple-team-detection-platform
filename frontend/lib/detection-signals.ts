import { AttackProfile, LogRecord } from "@/lib/types";

function uniqueSorted(values: Array<null | string | undefined>) {
  return Array.from(
    new Set(
      values
        .map((value) => value?.trim())
        .filter((value): value is string => Boolean(value))
    )
  ).sort((left, right) => left.localeCompare(right));
}

function getStringRecordValues(value: unknown): string[] {
  if (typeof value === "string") {
    return [value];
  }

  if (!value || typeof value !== "object") {
    return [];
  }

  const values: string[] = [];
  const stack: unknown[] = [value];

  while (stack.length > 0) {
    const current = stack.pop();

    if (typeof current === "string") {
      values.push(current);
      continue;
    }

    if (!current || typeof current !== "object") {
      continue;
    }

    if (Array.isArray(current)) {
      stack.push(...current);
      continue;
    }

    stack.push(...Object.values(current));
  }

  return values;
}

function extractMatches(value: string, pattern: RegExp) {
  return value.match(pattern) ?? [];
}

function extractRegistryPaths(values: string[]) {
  return uniqueSorted(
    values.flatMap((value) => extractMatches(value, /\b(?:HKLM|HKCU|HKCR|HKU|HKCC)\\[^\s"']+/gi))
  );
}

function extractFilePaths(values: string[]) {
  return uniqueSorted(
    values.flatMap((value) => [
      ...extractMatches(value, /\b[A-Za-z]:\\[^\s"']+/g),
      ...extractMatches(value, /\b\\\\[A-Za-z0-9._$ -]+\\[^\s"']+/g)
    ])
  );
}

function extractNetworkIps(values: string[]) {
  return uniqueSorted(
    values.flatMap((value) => extractMatches(value, /\b(?:\d{1,3}\.){3}\d{1,3}\b/g))
  );
}

function extractEventCodes(logs: LogRecord[]) {
  return uniqueSorted(
    logs.flatMap((log) => {
      const rawValues = getStringRecordValues(log.message.raw_data);
      const rawEventCodes = rawValues.flatMap((value) =>
        extractMatches(value, /\b(?:eventid|event_id|event code)\D{0,6}(\d{1,4})\b/gi).map((match) =>
          match.replace(/\D+/g, "")
        )
      );

      return [
        log.message.activity_id == null ? undefined : String(log.message.activity_id),
        log.message.status_id == null ? undefined : String(log.message.status_id),
        ...rawEventCodes
      ];
    })
  );
}

export function buildAttackProfileFromLogs(logs: LogRecord[]): AttackProfile {
  const rawStrings = logs.flatMap((log) => getStringRecordValues(log.message.raw_data));
  const observableValues = logs.flatMap((log) =>
    log.message.observables.map((observable) =>
      observable.value == null ? undefined : String(observable.value)
    )
  );
  const commandLines = uniqueSorted(logs.map((log) => log.message.process.command_line ?? undefined));
  const processes = uniqueSorted(
    logs.flatMap((log) => [
      log.message.process.name ?? undefined,
      log.message.process.parent.name ?? undefined
    ])
  );
  const observables = uniqueSorted(observableValues);
  const signalStrings = [...rawStrings, ...commandLines, ...observables];

  return {
    command_lines: commandLines,
    event_ids: extractEventCodes(logs),
    file_paths: extractFilePaths(signalStrings),
    network_ips: uniqueSorted([
      ...logs.map((log) => log.message.src_endpoint.ip ?? undefined),
      ...logs.map((log) => log.message.dst_endpoint.ip ?? undefined),
      ...logs.map((log) => log.message.client.ip ?? undefined),
      ...extractNetworkIps(signalStrings)
    ]),
    observables,
    processes,
    registry_paths: extractRegistryPaths(signalStrings)
  };
}

export function normalizeSignalTerm(value: string) {
  return value
    .replace(/\//g, "\\")
    .split("\\")
    .pop()
    ?.replace(/\.[^.]+$/, "")
    .trim()
    .toLowerCase() ?? "";
}

export function hasEmailSignals(logs: LogRecord[]) {
  return logs.some((log) => {
    const rawStrings = getStringRecordValues(log.message.raw_data).join(" ").toLowerCase();
    const observableStrings = log.message.observables
      .map((observable) => `${observable.name ?? ""} ${observable.value ?? ""}`)
      .join(" ")
      .toLowerCase();

    return /\b(email|smtp|mail|attachment|sender|recipient|subject)\b/.test(
      `${rawStrings} ${observableStrings}`
    );
  });
}
