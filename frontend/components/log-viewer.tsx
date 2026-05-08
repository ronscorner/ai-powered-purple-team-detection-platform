"use client";

import { Fragment, useEffect, useMemo, useState } from "react";
import clsx from "clsx";

import { PanelShell } from "@/components/panel-shell";
import { LogFieldDistribution, LogRecord, NormalizedLogMessage } from "@/lib/types";

type LogViewerProps = {
  availableFields?: string[];
  eyebrow?: string;
  embedded?: boolean;
  fieldDistribution?: LogFieldDistribution;
  logs: LogRecord[];
  title?: string;
};

type PreparedLogRow = {
  fieldValues: Map<string, string>;
  id: string;
  normalizedJson: string;
  rawJson: string;
  timestamp: string;
};

type DistributionEntry = {
  field: string;
  totalCount: number;
  values: Array<{
    count: number;
    value: string;
  }>;
};

const PRIORITY_FIELDS = [
  "message.process.name",
  "message.actor.user.name",
  "message.src_endpoint.ip",
  "message.dst_endpoint.ip",
  "message.process.command_line",
  "message.activity_id",
  "message.status_id",
  "message.resource.name",
  "message.device.uid",
  "message.application.name",
  "message.process.parent.name",
  "message.service.name"
];
const MAX_DEFAULT_COLUMNS = 6;
const PRIORITY_FIELD_SET = new Set(PRIORITY_FIELDS);

const HIGHLIGHT_PATTERN =
  /(\b[A-Za-z0-9+/]{24,}={0,2}\b|powershell(?:\.exe)?|encodedcommand|frombase64string|invoke-expression|downloadstring|iex|mimikatz|procdump|lsass|rundll32|wmic|schtasks|reg(?:\.exe)?)/gi;

function collectFieldPaths(value: unknown, basePath: string): string[] {
  if (Array.isArray(value)) {
    if (basePath === "message.observables") {
      return [
        "message.observables[].name",
        "message.observables[].value",
        "message.observables[].type"
      ];
    }
    return [basePath];
  }

  if (!value || typeof value !== "object" || basePath === "message.raw_data") {
    return [basePath];
  }

  return Object.entries(value as Record<string, unknown>).flatMap(([key, child]) =>
    collectFieldPaths(child, `${basePath}.${key}`)
  );
}

function deriveAvailableFields(logs: LogRecord[]) {
  return Array.from(
    new Set(
      logs.flatMap((log) => collectFieldPaths(log.message, "message"))
    )
  ).sort();
}

function getPathValue(message: NormalizedLogMessage, fieldPath: string): unknown {
  if (fieldPath === "timestamp") {
    return null;
  }

  if (fieldPath === "message.raw_data") {
    return message.raw_data;
  }

  if (fieldPath.startsWith("message.observables[]")) {
    const observableField = fieldPath.replace("message.observables[].", "");
    return message.observables
      .map((observable) => {
        const value = observable[observableField as keyof typeof observable];
        return value == null ? "" : String(value);
      })
      .filter(Boolean)
      .join(", ");
  }

  const segments = fieldPath.replace(/^message\./, "").split(".");
  let current: unknown = message;

  for (const segment of segments) {
    if (!current || typeof current !== "object" || !(segment in current)) {
      return null;
    }
    current = (current as Record<string, unknown>)[segment];
  }

  return current;
}

function toDisplayValue(value: unknown): string {
  if (value == null) {
    return "";
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (Array.isArray(value)) {
    return value
      .map((item) => (typeof item === "string" || typeof item === "number" ? String(item) : JSON.stringify(item)))
      .join(", ");
  }
  if (typeof value === "object") {
    return JSON.stringify(value);
  }

  return String(value);
}

function renderHighlightedText(value: string) {
  if (!value) {
    return <span className="text-slate-400">-</span>;
  }

  const parts = value.split(HIGHLIGHT_PATTERN);
  return parts.map((part, index) => {
    if (!part) {
      return <Fragment key={`${part}-${index}`} />;
    }

    const normalized = part.toLowerCase();
    const isBase64 = /^[A-Za-z0-9+/]{24,}={0,2}$/.test(part);
    const isPowerShell = normalized.includes("powershell");
    const isEncoded = ["encodedcommand", "frombase64string", "invoke-expression", "downloadstring", "iex"].some((token) =>
      normalized.includes(token)
    );
    const isSuspicious = ["mimikatz", "procdump", "lsass", "rundll32", "wmic", "schtasks", "reg"].some((token) =>
      normalized.includes(token)
    );

    if (!isBase64 && !isPowerShell && !isEncoded && !isSuspicious) {
      return <Fragment key={`${part}-${index}`}>{part}</Fragment>;
    }

    return (
      <mark
        key={`${part}-${index}`}
        className={clsx(
          "rounded px-1 py-0.5",
          isBase64 && "bg-fuchsia-100 text-fuchsia-800",
          isPowerShell && "bg-sky-100 text-sky-800",
          isEncoded && "bg-amber-100 text-amber-900",
          isSuspicious && "bg-rose-100 text-rose-800"
        )}
      >
        {part}
      </mark>
    );
  });
}

function formatColumnLabel(field: string) {
  if (field === "timestamp") {
    return "timestamp";
  }
  return field.replace(/^message\./, "");
}

function orderFieldsByPriority(fields: string[]) {
  return [...fields].sort((left, right) => {
    const leftIndex = PRIORITY_FIELDS.indexOf(left);
    const rightIndex = PRIORITY_FIELDS.indexOf(right);
    const leftPriority = leftIndex === -1 ? Number.MAX_SAFE_INTEGER : leftIndex;
    const rightPriority = rightIndex === -1 ? Number.MAX_SAFE_INTEGER : rightIndex;

    if (leftPriority !== rightPriority) {
      return leftPriority - rightPriority;
    }

    return left.localeCompare(right);
  });
}

function hasMeaningfulValue(value: string) {
  return value.trim() !== "";
}

function deriveFieldDistribution(logs: LogRecord[], availableFields?: string[]) {
  const fields = (availableFields && availableFields.length > 0 ? availableFields : deriveAvailableFields(logs)).filter(
    (field) => field !== "message.raw_data"
  );
  const distribution: LogFieldDistribution = {};

  for (const field of fields) {
    const counts = new Map<string, number>();

    for (const log of logs) {
      const value = toDisplayValue(getPathValue(log.message, field)).trim();
      if (!value) {
        continue;
      }

      counts.set(value, (counts.get(value) ?? 0) + 1);
    }

    if (counts.size === 0) {
      continue;
    }

    distribution[field] = Object.fromEntries(
      Array.from(counts.entries())
        .sort((left, right) => {
          if (right[1] !== left[1]) {
            return right[1] - left[1];
          }
          return left[0].localeCompare(right[0]);
        })
        .slice(0, 10)
    );
  }

  return distribution;
}

function derivePopulatedFields(logs: LogRecord[], availableFields: string[]) {
  return availableFields.filter((field) =>
    logs.some((log) => hasMeaningfulValue(toDisplayValue(getPathValue(log.message, field))))
  );
}

function buildDefaultColumns(populatedFields: string[]) {
  const orderedFields = orderFieldsByPriority(populatedFields);
  return ["timestamp", ...orderedFields.slice(0, MAX_DEFAULT_COLUMNS - 1)];
}

function LogViewerContent({
  availableFields,
  fieldDistribution,
  logs
}: {
  availableFields?: string[];
  fieldDistribution?: LogFieldDistribution;
  logs: LogRecord[];
}) {
  const [view, setView] = useState<"table" | "json">("table");
  const [fieldSearch, setFieldSearch] = useState("");
  const [expandedLogId, setExpandedLogId] = useState<string | null>(null);
  const [expandedFields, setExpandedFields] = useState<string[]>([]);
  const [activeFilter, setActiveFilter] = useState<null | { field: string; value: string }>(null);
  const [showPriorityFieldsOnly, setShowPriorityFieldsOnly] = useState(true);
  const effectiveAvailableFields = useMemo(
    () => (availableFields && availableFields.length > 0 ? availableFields : deriveAvailableFields(logs)),
    [availableFields, logs]
  );
  const populatedFields = useMemo(
    () => derivePopulatedFields(logs, effectiveAvailableFields).filter((field) => field !== "message.raw_data"),
    [effectiveAvailableFields, logs]
  );
  const effectiveFieldDistribution = useMemo(
    () =>
      fieldDistribution && Object.keys(fieldDistribution).length > 0
        ? fieldDistribution
        : deriveFieldDistribution(logs, effectiveAvailableFields),
    [effectiveAvailableFields, fieldDistribution, logs]
  );
  const [selectedFields, setSelectedFields] = useState<string[]>(() =>
    buildDefaultColumns(populatedFields)
  );

  useEffect(() => {
    setSelectedFields((current) => {
      const preserved = current.filter((field) => field === "timestamp" || populatedFields.includes(field));
      const hasPinnedField = preserved.some((field) => field !== "timestamp");

      if (hasPinnedField) {
        return preserved;
      }

      return buildDefaultColumns(populatedFields);
    });
  }, [populatedFields]);

  useEffect(() => {
    setExpandedFields((current) => current.filter((field) => populatedFields.includes(field)));
  }, [populatedFields]);

  const distributionEntries = useMemo<DistributionEntry[]>(() => {
    const normalizedSearch = fieldSearch.trim().toLowerCase();
    const entries = Object.entries(effectiveFieldDistribution)
      .map(([field, values]) => ({
        field,
        totalCount: Object.values(values).reduce((sum, count) => sum + count, 0),
        values: Object.entries(values)
          .map(([value, count]) => ({ value, count }))
          .sort((left, right) => {
            if (right.count !== left.count) {
              return right.count - left.count;
            }
            return left.value.localeCompare(right.value);
          })
      }))
      .filter((entry) => entry.values.length > 0)
      .filter((entry) => populatedFields.includes(entry.field))
      .filter((entry) => !showPriorityFieldsOnly || PRIORITY_FIELD_SET.has(entry.field))
      .filter((entry) => entry.field.toLowerCase().includes(normalizedSearch))
      .sort((left, right) => {
        const leftIndex = PRIORITY_FIELDS.indexOf(left.field);
        const rightIndex = PRIORITY_FIELDS.indexOf(right.field);
        const leftPriority = leftIndex === -1 ? Number.MAX_SAFE_INTEGER : leftIndex;
        const rightPriority = rightIndex === -1 ? Number.MAX_SAFE_INTEGER : rightIndex;

        if (leftPriority !== rightPriority) {
          return leftPriority - rightPriority;
        }

        if (right.totalCount !== left.totalCount) {
          return right.totalCount - left.totalCount;
        }
        return left.field.localeCompare(right.field);
      });

    if (entries.length === 0 && showPriorityFieldsOnly) {
      return Object.entries(effectiveFieldDistribution)
        .map(([field, values]) => ({
          field,
          totalCount: Object.values(values).reduce((sum, count) => sum + count, 0),
          values: Object.entries(values)
            .map(([value, count]) => ({ value, count }))
            .sort((left, right) => {
              if (right.count !== left.count) {
                return right.count - left.count;
              }
              return left.value.localeCompare(right.value);
            })
        }))
        .filter((entry) => entry.values.length > 0)
        .filter((entry) => populatedFields.includes(entry.field))
        .filter((entry) => entry.field.toLowerCase().includes(normalizedSearch))
        .sort((left, right) => {
          if (right.totalCount !== left.totalCount) {
            return right.totalCount - left.totalCount;
          }
          return left.field.localeCompare(right.field);
        });
    }

    return entries;
  }, [effectiveFieldDistribution, fieldSearch, populatedFields, showPriorityFieldsOnly]);

  const preparedRows = useMemo<PreparedLogRow[]>(
    () =>
      logs.map((log) => {
        const fieldValues = new Map<string, string>();
        fieldValues.set("timestamp", log.timestamp);

        for (const field of effectiveAvailableFields) {
          fieldValues.set(field, toDisplayValue(getPathValue(log.message, field)));
        }

        return {
          id: log.id,
          timestamp: log.timestamp,
          fieldValues,
          normalizedJson: JSON.stringify(log.message, null, 2),
          rawJson: JSON.stringify(log.message.raw_data, null, 2)
        };
      }),
    [effectiveAvailableFields, logs]
  );

  const displayedRows = useMemo(
    () =>
      activeFilter
        ? preparedRows.filter((row) => row.fieldValues.get(activeFilter.field) === activeFilter.value)
        : preparedRows,
    [activeFilter, preparedRows]
  );

  const rawJson = useMemo(() => JSON.stringify(logs, null, 2), [logs]);

  function pinField(field: string) {
    setSelectedFields((current) => {
      if (field === "timestamp") {
        return current;
      }

      if (current.includes(field)) {
        return current.filter((item) => item !== field);
      }

      const withoutTimestamp = current.filter((item) => item !== "timestamp");
      return ["timestamp", ...orderFieldsByPriority([...withoutTimestamp, field])];
    });
  }

  function toggleExpandedField(field: string) {
    setExpandedFields((current) =>
      current.includes(field) ? current.filter((item) => item !== field) : [...current, field]
    );
  }

  return (
    <div className="h-full min-h-[420px] p-4">
      <div className="mb-4 flex justify-end">
        <div className="rounded-full border border-slate-200 bg-slate-50 p-1 text-xs">
          <button
            type="button"
            onClick={() => setView("table")}
            className={clsx(
              "rounded-full px-3 py-1.5 transition",
              view === "table" ? "bg-sky-100 text-sky-700" : "text-slate-500"
            )}
          >
            Table View
          </button>
          <button
            type="button"
            onClick={() => setView("json")}
            className={clsx(
              "rounded-full px-3 py-1.5 transition",
              view === "json" ? "bg-sky-100 text-sky-700" : "text-slate-500"
            )}
          >
            Raw JSON
          </button>
        </div>
      </div>

      {view === "table" ? (
        <div className="grid h-[calc(100%-3.5rem)] min-h-0 gap-4 lg:grid-cols-[280px_minmax(0,1fr)]">
          <aside className="flex min-h-0 flex-col rounded-3xl border border-slate-200 bg-slate-50 p-4">
            <div className="mb-3">
              <p className="text-[11px] uppercase tracking-[0.22em] text-slate-500">Field Explorer</p>
              <p className="mt-2 text-sm text-slate-600">
                Explore populated fields, pin useful columns, and click values to filter matching logs.
              </p>
            </div>
            <div className="mb-3 flex items-center justify-between rounded-2xl border border-slate-200 bg-white px-3 py-2">
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-500">Explorer Mode</p>
                <p className="mt-1 text-xs text-slate-500">
                  {showPriorityFieldsOnly ? "Top analyst-priority fields" : "All populated fields"}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowPriorityFieldsOnly((current) => !current)}
                className={clsx(
                  "rounded-full border px-3 py-1.5 text-[10px] font-semibold uppercase tracking-[0.18em] transition",
                  showPriorityFieldsOnly
                    ? "border-sky-300 bg-sky-50 text-sky-700"
                    : "border-slate-200 bg-slate-50 text-slate-600"
                )}
              >
                {showPriorityFieldsOnly ? "Priority On" : "Show All"}
              </button>
            </div>
            <div className="mb-3 rounded-2xl border border-slate-200 bg-white px-3 py-2">
              <input
                type="search"
                value={fieldSearch}
                onChange={(event) => setFieldSearch(event.target.value)}
                placeholder="Search message.* fields"
                className="w-full border-0 bg-transparent text-sm text-slate-900 outline-none placeholder:text-slate-400"
              />
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto rounded-2xl border border-slate-200 bg-white">
              {distributionEntries.length > 0 ? (
                <div className="divide-y divide-slate-200">
                  {distributionEntries.map((entry) => {
                    const isSelected = selectedFields.includes(entry.field);
                    const isExpanded = expandedFields.includes(entry.field);
                    return (
                      <div key={entry.field}>
                        <div className="flex items-center gap-2 px-3 py-3">
                          <button
                            type="button"
                            onClick={() => toggleExpandedField(entry.field)}
                            className="min-w-0 flex-1 text-left"
                          >
                            <div className="font-mono text-[11px] text-slate-700">{entry.field}</div>
                            <div className="mt-1 text-xs text-slate-500">{entry.totalCount} values observed</div>
                          </button>
                          <button
                            type="button"
                            onClick={() => pinField(entry.field)}
                            className={clsx(
                              "rounded-full border px-2 py-1 text-[10px] uppercase tracking-[0.18em]",
                              isSelected
                                ? "border-sky-200 bg-sky-50 text-sky-700"
                                : "border-slate-200 bg-white text-slate-500"
                            )}
                          >
                            {isSelected ? "Remove" : "Add"}
                          </button>
                        </div>
                        {isExpanded ? (
                          <div className="border-t border-slate-100 bg-slate-50/80 px-3 py-2">
                            <div className="space-y-1">
                              {entry.values.map((valueEntry, index) => {
                                const isActive =
                                  activeFilter?.field === entry.field && activeFilter?.value === valueEntry.value;
                                return (
                                  <button
                                    key={`${entry.field}-${valueEntry.value}`}
                                    type="button"
                                    onClick={() =>
                                      setActiveFilter((current) =>
                                        current?.field === entry.field && current?.value === valueEntry.value
                                          ? null
                                          : { field: entry.field, value: valueEntry.value }
                                      )
                                    }
                                    className={clsx(
                                      "flex w-full items-center justify-between rounded-xl px-2 py-1.5 text-left text-sm transition",
                                      isActive
                                        ? "bg-sky-100 text-sky-800"
                                        : "hover:bg-white"
                                    )}
                                  >
                                    <span
                                      className={clsx(
                                        "min-w-0 flex-1 truncate",
                                        index === 0 && "font-semibold text-slate-900",
                                        valueEntry.count >= 5 && "text-slate-900"
                                      )}
                                      title={valueEntry.value}
                                    >
                                      {renderHighlightedText(valueEntry.value)}
                                    </span>
                                    <span className="ml-3 shrink-0 text-xs font-medium text-slate-500">
                                      {valueEntry.count}
                                    </span>
                                  </button>
                                );
                              })}
                            </div>
                          </div>
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="px-4 py-10 text-center text-sm text-slate-400">No matching fields.</div>
              )}
            </div>
          </aside>

          <div className="min-h-0 overflow-hidden rounded-3xl border border-slate-200 bg-white">
            <div className="border-b border-slate-200 px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                {selectedFields.map((field) => (
                  <span
                    key={field}
                    className="rounded-full border border-sky-200 bg-sky-50 px-2.5 py-1 text-[10px] font-medium uppercase tracking-[0.18em] text-sky-700"
                  >
                    {formatColumnLabel(field)}
                  </span>
                ))}
                {activeFilter ? (
                  <button
                    type="button"
                    onClick={() => setActiveFilter(null)}
                    className="rounded-full border border-amber-200 bg-amber-50 px-2.5 py-1 text-[10px] font-medium uppercase tracking-[0.18em] text-amber-800"
                  >
                    {formatColumnLabel(activeFilter.field)} = {activeFilter.value} x
                  </button>
                ) : null}
              </div>
            </div>
            <div className="h-[calc(100%-4rem)] overflow-auto">
              <table className="min-w-full text-left text-sm">
                <thead className="sticky top-0 z-10 bg-slate-50 text-[11px] uppercase tracking-[0.22em] text-slate-500">
                  <tr>
                    {selectedFields.map((field) => (
                      <th key={field} className="min-w-[180px] px-4 py-3 font-semibold">
                        {formatColumnLabel(field)}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {displayedRows.length > 0 ? (
                    displayedRows.map((row) => {
                      const isExpanded = expandedLogId === row.id;
                      return (
                        <Fragment key={row.id}>
                          <tr
                            onClick={() => setExpandedLogId(isExpanded ? null : row.id)}
                            className="cursor-pointer hover:bg-slate-50"
                          >
                            {selectedFields.map((field) => {
                              const cellValue = field === "timestamp" ? row.timestamp : row.fieldValues.get(field) ?? "";
                              return (
                                <td
                                  key={`${row.id}-${field}`}
                                  className="max-w-[360px] truncate px-4 py-3 align-top text-slate-700"
                                  title={cellValue}
                                >
                                  <div className="overflow-hidden text-ellipsis whitespace-nowrap">
                                    {renderHighlightedText(cellValue)}
                                  </div>
                                </td>
                              );
                            })}
                          </tr>
                          {isExpanded ? (
                            <tr className="bg-slate-50/70">
                              <td colSpan={selectedFields.length} className="px-4 py-4">
                                <div className="grid gap-4 xl:grid-cols-2">
                                  <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white">
                                    <div className="border-b border-slate-200 px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.22em] text-slate-500">
                                      Normalized Message
                                    </div>
                                    <div className="max-h-[420px] overflow-auto p-4">
                                      <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-6 text-slate-700">
                                        {row.normalizedJson}
                                      </pre>
                                    </div>
                                  </div>
                                  <div className="overflow-hidden rounded-2xl border border-slate-200 bg-slate-950">
                                    <div className="border-b border-white/10 px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.22em] text-slate-300">
                                      message.raw_data
                                    </div>
                                    <div className="max-h-[420px] overflow-auto p-4">
                                      <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-6 text-cyan-100">
                                        {row.rawJson}
                                      </pre>
                                    </div>
                                  </div>
                                </div>
                              </td>
                            </tr>
                          ) : null}
                        </Fragment>
                      );
                    })
                  ) : (
                    <tr>
                      <td colSpan={Math.max(selectedFields.length, 1)} className="px-4 py-10 text-center text-sm text-slate-400">
                        {activeFilter ? "No logs match the selected field value." : "No logs found for this time range."}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : (
        <div className="h-[calc(100%-3.5rem)] overflow-auto rounded-3xl border border-slate-200 bg-slate-950 p-4">
          <pre className="font-mono text-xs leading-6 text-cyan-100">{rawJson}</pre>
        </div>
      )}
    </div>
  );
}

export function LogViewer({
  logs,
  availableFields,
  fieldDistribution,
  title = "Log Viewer",
  eyebrow = "Telemetry",
  embedded = false
}: LogViewerProps) {
  if (embedded) {
    return <LogViewerContent logs={logs} availableFields={availableFields} fieldDistribution={fieldDistribution} />;
  }

  return (
    <PanelShell title={title} eyebrow={eyebrow}>
      <LogViewerContent logs={logs} availableFields={availableFields} fieldDistribution={fieldDistribution} />
    </PanelShell>
  );
}
