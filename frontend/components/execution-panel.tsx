"use client";

import { useEffect, useRef, useState } from "react";
import clsx from "clsx";

import { LogViewer } from "@/components/log-viewer";
import { PanelShell } from "@/components/panel-shell";
import { AtomicApiTest, DetectionQuery, DetectionResult, LogFieldDistribution, LogRecord, LogsApiResponse } from "@/lib/types";

type ExecutionPanelProps = {
  selectedTechnique: null | string;
  selectedTest: AtomicApiTest | null;
  detectionQuery: DetectionQuery;
  detectionError: null | string;
  isDetectionLoading: boolean;
  executionOutput: string[];
  logs: LogRecord[];
  onLogsLoaded: (payload: {
    logs: LogRecord[];
    techniqueId: string;
    testName: string;
  }) => void;
  onTechniqueExecuted: (payload: {
    techniqueId: string;
    testName: string;
    timestamp: string;
  }) => void;
  detectionResults: DetectionResult[];
};

type LiveLine = { ts: string; text: string };
type AttackStatus = "idle" | "running" | "completed" | "completed_with_errors" | "failed";
type LastExecutionContext = {
  executionId: number;
  techniqueId: string;
  attackStartTime: string;
  testName: string;
  runMarker: string;
  logsReadyAtMs: number;
};
type LogQuerySource = "marker" | "fallback" | null;

const statusClassNames: Record<DetectionResult["status"], string> = {
  Detected: "border-emerald-200 bg-emerald-50 text-emerald-700",
  Investigating: "border-amber-200 bg-amber-50 text-amber-700",
  Missed: "border-rose-200 bg-rose-50 text-rose-700"
};

const attackStatusLightClass: Record<AttackStatus, string> = {
  idle: "",
  running: "border-amber-200 bg-amber-50 text-amber-700",
  completed: "border-emerald-200 bg-emerald-50 text-emerald-700",
  completed_with_errors: "border-yellow-200 bg-yellow-50 text-yellow-700",
  failed: "border-rose-200 bg-rose-50 text-rose-700",
};

const attackStatusDarkClass: Record<AttackStatus, string> = {
  idle: "",
  running: "border-amber-600 bg-amber-900/40 text-amber-300",
  completed: "border-emerald-600 bg-emerald-900/40 text-emerald-300",
  completed_with_errors: "border-yellow-500 bg-yellow-900/30 text-yellow-200",
  failed: "border-rose-600 bg-rose-900/40 text-rose-300",
};

const dependencyErrorMarkers = [
  "not recognized",
  "file not found",
  "module not found",
  "cannot find the file specified"
];

const permissionErrorMarkers = [
  "access is denied",
  "exception calling start",
  "win32exception"
];

type ExecutionWarningType = "dependency" | "permissions";
const LOG_INGESTION_DELAY_MS = 25_000;
const FETCH_LOGS_DEBOUNCE_MS = 400;

function detectExecutionWarning(lines: string[]): ExecutionWarningType | null {
  for (const line of lines) {
    const normalized = line.toLowerCase();

    if (permissionErrorMarkers.some((marker) => normalized.includes(marker))) {
      return "permissions";
    }

    if (dependencyErrorMarkers.some((marker) => normalized.includes(marker))) {
      return "dependency";
    }
  }

  return null;
}

function getAttackStatusLabel(status: AttackStatus) {
  switch (status) {
    case "completed_with_errors":
      return "Completed (with warnings)";
    default:
      return status;
  }
}

export function ExecutionPanel({
  selectedTechnique,
  selectedTest,
  detectionQuery,
  detectionError,
  isDetectionLoading,
  executionOutput,
  logs,
  onLogsLoaded,
  onTechniqueExecuted,
  detectionResults
}: ExecutionPanelProps) {
  const [activeTab, setActiveTab] = useState<"attack" | "coverage" | "console">("attack");
  const [isRunning, setIsRunning] = useState(false);
  const [liveLines, setLiveLines] = useState<LiveLine[]>([]);
  const [attackStatus, setAttackStatus] = useState<AttackStatus>("idle");
  const [executionWarning, setExecutionWarning] = useState<ExecutionWarningType | null>(null);
  const [executedCommand, setExecutedCommand] = useState("");
  const [isLoadingLogs, setIsLoadingLogs] = useState(false);
  const [logsStatusMessage, setLogsStatusMessage] = useState("");
  const [lastExecutionContext, setLastExecutionContext] = useState<LastExecutionContext | null>(null);
  const [lastLogQuerySource, setLastLogQuerySource] = useState<LogQuerySource>(null);
  const [logAvailableFields, setLogAvailableFields] = useState<string[]>([]);
  const [logFieldDistribution, setLogFieldDistribution] = useState<LogFieldDistribution>({});
  const outputRef = useRef<HTMLDivElement>(null);
  const latestExecutionRef = useRef(0);
  const latestLogSearchRef = useRef(0);
  const pendingFetchLogsTimeoutRef = useRef<number | null>(null);

  const tabs = [
    { id: "attack" as const, label: "Attack Execution Page" },
    { id: "coverage" as const, label: "Detection Coverage" },
    { id: "console" as const, label: "Execution Console" }
  ];

  useEffect(() => {
    if (outputRef.current) {
      outputRef.current.scrollTop = outputRef.current.scrollHeight;
    }
  }, [liveLines]);

  useEffect(() => {
    return () => {
      if (pendingFetchLogsTimeoutRef.current != null) {
        window.clearTimeout(pendingFetchLogsTimeoutRef.current);
      }
    };
  }, []);

  async function loadLogsForExecution(args: {
    executionId: number;
    techniqueId: string;
    attackStartTime: string;
    testName: string;
    runMarker: string;
    addLine: (text: string) => void;
    delayMs?: number;
    searchAttemptId?: number;
  }) {
    const {
      executionId,
      techniqueId,
      attackStartTime,
      testName,
      runMarker,
      addLine,
      delayMs = LOG_INGESTION_DELAY_MS,
      searchAttemptId = Date.now()
    } = args;

    setIsLoadingLogs(true);
    setLastLogQuerySource(null);
    if (delayMs > 0) {
      setLogsStatusMessage("Waiting for log ingestion, then loading related telemetry...");
      addLine("[info] Waiting 25 seconds for log ingestion...");
      await new Promise((resolve) => window.setTimeout(resolve, delayMs));
    } else {
      setLogsStatusMessage("Retrying marker search for fresh telemetry...");
      addLine(`[info] Starting fresh marker search ${searchAttemptId} for ${runMarker}...`);
    }

    if (latestExecutionRef.current !== executionId || latestLogSearchRef.current !== searchAttemptId) {
      setIsLoadingLogs(false);
      return;
    }

    addLine(`[info] Querying Elasticsearch for related telemetry (search ${searchAttemptId})...`);

    try {
      const params = new URLSearchParams({
        start_time: attackStartTime,
        marker: runMarker,
        technique_id: techniqueId,
        test_name: testName,
        _ts: String(searchAttemptId),
        search_attempt: String(searchAttemptId)
      });
      console.log("FETCH LOGS REQUEST", {
        requestId: searchAttemptId,
        runId: executionId,
        start_time: attackStartTime,
        marker: runMarker
      });
      const response = await fetch(`/api/logs?${params.toString()}`, {
        method: "GET",
        cache: "no-store",
        headers: {
          "Cache-Control": "no-cache, no-store, must-revalidate",
          Pragma: "no-cache",
          Expires: "0"
        }
      });
      const data = (await response.json()) as LogsApiResponse;
      console.log("FETCH LOGS RESPONSE", {
        requestId: searchAttemptId,
        runId: executionId,
        data
      });
      const matchedLogs = data.filtered_logs ?? data.related_logs ?? data.logs ?? [];
      const availableFields = data.available_fields ?? [];
      const fieldDistribution = data.field_distribution ?? {};
      const totalLogs = data.total_logs ?? matchedLogs.length;
      const querySource = data.source ?? "marker";
      const markerHits = data.marker_hits ?? data.marker_logs?.length ?? 0;
      const aiReasoning = data.reasoning?.trim();

      if (!response.ok) {
        throw new Error(data.error ?? `Log request failed with status ${response.status}`);
      }

      if (latestExecutionRef.current !== executionId || latestLogSearchRef.current !== searchAttemptId) {
        setIsLoadingLogs(false);
        return;
      }

      setLastLogQuerySource(querySource);
      onLogsLoaded({
        logs: matchedLogs,
        techniqueId,
        testName
      });
      setLogAvailableFields(availableFields);
      setLogFieldDistribution(fieldDistribution);
      setLogsStatusMessage(
        matchedLogs.length > 0
          ? aiReasoning
            ? `Loaded ${matchedLogs.length} AI-validated attack logs on search ${searchAttemptId} from ${totalLogs} relevant events.`
            : `Loaded ${matchedLogs.length} attack-related log entries on search ${searchAttemptId} from ${totalLogs} relevant events.`
          : `No attack-related logs were found after analyzing ${markerHits} marker hits on search ${searchAttemptId}.`
      );
      addLine(
        matchedLogs.length > 0
          ? aiReasoning
            ? `[info] Loaded ${matchedLogs.length} AI-validated attack logs on search ${searchAttemptId} from ${totalLogs} relevant events.`
            : `[info] Loaded ${matchedLogs.length} attack-related log entries on search ${searchAttemptId} from ${totalLogs} relevant events.`
          : `[info] No attack-related logs were found after analyzing ${markerHits} marker hits on search ${searchAttemptId}.`
      );
      if (aiReasoning) {
        addLine(`[info] AI validation: ${aiReasoning}`);
      }
    } catch (error) {
      if (latestExecutionRef.current !== executionId || latestLogSearchRef.current !== searchAttemptId) {
        setIsLoadingLogs(false);
        return;
      }

      setLogsStatusMessage(
        `Log retrieval failed: ${error instanceof Error ? error.message : "Unknown error"}`
      );
      addLine(`[warn] Log retrieval failed: ${error instanceof Error ? error.message : "Unknown error"}`);
    } finally {
      if (latestExecutionRef.current === executionId) {
        setIsLoadingLogs(false);
      }
    }
  }

  async function fetchLogsNow() {
    if (!lastExecutionContext || isLoadingLogs) {
      return;
    }

    const nowTs = () =>
      new Date().toLocaleTimeString("en-US", {
        hour12: false,
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });

    const addLine = (text: string) =>
      setLiveLines((prev) => [...prev, { ts: nowTs(), text }]);

    if (pendingFetchLogsTimeoutRef.current != null) {
      window.clearTimeout(pendingFetchLogsTimeoutRef.current);
    }

    pendingFetchLogsTimeoutRef.current = window.setTimeout(() => {
      const remainingDelayMs = Math.max(0, lastExecutionContext.logsReadyAtMs - Date.now());
      const searchAttemptId = Date.now();

      latestLogSearchRef.current = searchAttemptId;
      setLastLogQuerySource(null);
      setLogsStatusMessage(
        remainingDelayMs > 0
          ? "Preparing a fresh log search after ingestion delay..."
          : `Starting fresh log search ${searchAttemptId}...`
      );
      addLine(`[info] Requested fresh log search ${searchAttemptId}.`);

      void loadLogsForExecution({
        ...lastExecutionContext,
        addLine,
        delayMs: remainingDelayMs,
        searchAttemptId
      });
    }, FETCH_LOGS_DEBOUNCE_MS);
  }

  async function runAttack() {
    if (!selectedTechnique || !selectedTest || isRunning) return;

    const nowTs = () =>
      new Date().toLocaleTimeString("en-US", {
        hour12: false,
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });

    const addLine = (text: string) =>
      setLiveLines((prev) => [...prev, { ts: nowTs(), text }]);
    const executionId = Date.now();
    const attackStartTime = new Date().toISOString();
    const techniqueId = selectedTechnique;
    const testNumber = selectedTest.test_number;
    const testName = selectedTest.name;

    latestExecutionRef.current = executionId;

    setIsRunning(true);
    setAttackStatus("running");
    setExecutionWarning(null);
    setLiveLines([]);
    setExecutedCommand(`Invoke-AtomicTest ${techniqueId} -TestNumbers ${testNumber}`);
    setLogsStatusMessage("Log retrieval will start automatically after the run completes.");
    setLastExecutionContext(null);
    setLastLogQuerySource(null);
    setLogAvailableFields([]);
    setLogFieldDistribution({});
    latestLogSearchRef.current = 0;
    onTechniqueExecuted({
      techniqueId,
      testName,
      timestamp: attackStartTime
    });
    onLogsLoaded({
      logs: [],
      techniqueId,
      testName
    });
    setActiveTab("console");

    try {
      const response = await fetch("/api/run-attack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          technique: techniqueId,
          test_number: testNumber,
        }),
      });

      if (!response.ok || !response.body) {
        addLine(`[error] Request failed with status ${response.status}`);
        setAttackStatus("failed");
        return;
      }

      const runMarker = response.headers.get("x-atomic-run-marker") ?? `ATOMIC_RUN_${executionId}`;
      setLogsStatusMessage(`Attack completed. Click Fetch Logs after telemetry ingests for ${runMarker}.`);

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      const streamedLines: string[] = [];

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop() ?? "";
        for (const line of lines) {
          if (line.trim()) {
            streamedLines.push(line);
            addLine(line);
          }
        }
      }

      if (buf.trim()) {
        streamedLines.push(buf);
        addLine(buf);
      }

      const warningType = detectExecutionWarning(streamedLines);
      setExecutionWarning(warningType);
      setAttackStatus(warningType ? "completed_with_errors" : "completed");
      setLastExecutionContext({
        executionId,
        techniqueId,
        attackStartTime,
        testName,
        runMarker,
        logsReadyAtMs: Date.now() + LOG_INGESTION_DELAY_MS
      });
      const searchAttemptId = Date.now();
      latestLogSearchRef.current = searchAttemptId;
      addLine("[info] Attack finished. Waiting for telemetry ingestion before generating detection...");
      void loadLogsForExecution({
        executionId,
        techniqueId,
        attackStartTime,
        testName,
        runMarker,
        addLine,
        searchAttemptId
      });
      setIsRunning(false);
    } catch (err) {
      addLine(`[error] ${err instanceof Error ? err.message : "Unknown error"}`);
      setExecutionWarning(null);
      setAttackStatus("failed");
    } finally {
      setIsRunning(false);
    }
  }

  return (
    <PanelShell
      title="Attack Execution"
      eyebrow="Operator Workspace"
      className="overflow-hidden"
    >
      <div className="flex h-full min-h-0 flex-col p-4">
        <div className="sticky top-0 z-10 mb-4 grid gap-2 rounded-3xl border border-slate-200 bg-white/95 p-2 shadow-sm backdrop-blur sm:grid-cols-3">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={clsx(
                "whitespace-nowrap rounded-full border px-3 py-2 text-[10px] font-semibold uppercase tracking-[0.12em] transition md:text-xs",
                activeTab === tab.id
                  ? "border-sky-300 bg-sky-50 text-sky-700 shadow-sm"
                  : "border-slate-200 bg-white text-slate-600 hover:border-slate-300 hover:bg-slate-50"
              )}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {activeTab === "attack" ? (
          <div className="space-y-4 overflow-y-auto">
            <div className="rounded-3xl border border-slate-200 bg-white p-5">
              <div className="mb-4 border-b border-slate-200 pb-4">
                <p className="text-[11px] uppercase tracking-[0.28em] text-sky-700/80">
                  Selected Atomic
                </p>
                <h3 className="mt-1 text-sm font-semibold uppercase tracking-[0.22em] text-slate-900">
                  Attack Brief
                </h3>
              </div>

              <div className="flex flex-wrap gap-2">
                <span className="rounded-full bg-sky-50 px-3 py-1 text-xs text-sky-700">
                  {selectedTechnique ?? "No technique selected"}
                </span>
                <span className="rounded-full bg-slate-100 px-3 py-1 text-xs text-slate-700">
                  Test {selectedTest?.test_number ?? "-"}
                </span>
              </div>

              <h3 className="mt-4 text-2xl font-semibold text-slate-900">
                {selectedTest?.name ?? "Select a test from the sidebar"}
              </h3>
              <div className="mt-4 grid gap-3 md:grid-cols-3">
                <div className="rounded-2xl border border-slate-200 bg-slate-50 p-4">
                  <p className="text-[11px] uppercase tracking-[0.24em] text-slate-500">Technique</p>
                  <p className="mt-2 text-sm font-medium text-slate-900">
                    {selectedTechnique ?? "-"}
                  </p>
                </div>
                <div className="rounded-2xl border border-slate-200 bg-slate-50 p-4">
                  <p className="text-[11px] uppercase tracking-[0.24em] text-slate-500">Test Number</p>
                  <p className="mt-2 text-sm font-medium text-slate-900">
                    {selectedTest?.test_number ?? "-"}
                  </p>
                </div>
                <div className="rounded-2xl border border-slate-200 bg-slate-50 p-4">
                  <p className="text-[11px] uppercase tracking-[0.24em] text-slate-500">Test Name</p>
                  <p className="mt-2 text-sm font-medium text-slate-900">
                    {selectedTest?.name ?? "-"}
                  </p>
                </div>
              </div>

              {selectedTechnique && selectedTest ? (
                <div className="mt-5 flex items-center gap-3 border-t border-slate-200 pt-5">
                  <button
                    type="button"
                    onClick={runAttack}
                    disabled={isRunning}
                    className={clsx(
                      "rounded-full border px-6 py-2.5 text-xs font-semibold uppercase tracking-[0.2em] transition",
                      isRunning
                        ? "cursor-not-allowed border-slate-200 bg-slate-100 text-slate-400"
                        : "border-rose-300 bg-rose-50 text-rose-700 hover:bg-rose-100 active:bg-rose-200"
                    )}
                  >
                    {isRunning ? "Running..." : "Run Attack"}
                  </button>
                  {attackStatus !== "idle" ? (
                    <span
                      className={clsx(
                        "rounded-full border px-3 py-1 text-[11px] font-semibold uppercase tracking-[0.18em]",
                        attackStatusLightClass[attackStatus]
                      )}
                    >
                      {getAttackStatusLabel(attackStatus)}
                    </span>
                  ) : null}
                </div>
              ) : null}
            </div>

            <div className="rounded-3xl border border-slate-200 bg-white">
              <div className="border-b border-slate-200 px-5 py-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <p className="text-[11px] uppercase tracking-[0.28em] text-sky-700/80">
                      Attack Telemetry
                    </p>
                    <h3 className="mt-1 text-sm font-semibold uppercase tracking-[0.22em] text-slate-900">
                      Log Viewer
                    </h3>
                    {logsStatusMessage ? (
                      <p className="mt-2 text-sm text-slate-500">{logsStatusMessage}</p>
                    ) : null}
                  </div>

                  <button
                    type="button"
                    onClick={fetchLogsNow}
                    disabled={!lastExecutionContext || isLoadingLogs}
                    className={clsx(
                      "rounded-full border px-4 py-2 text-[11px] font-semibold uppercase tracking-[0.18em] transition",
                      !lastExecutionContext || isLoadingLogs
                        ? "cursor-not-allowed border-slate-200 bg-slate-100 text-slate-400"
                        : "border-sky-300 bg-sky-50 text-sky-700 hover:bg-sky-100 active:bg-sky-200"
                    )}
                  >
                    {isLoadingLogs
                      ? "Loading Logs..."
                      : lastLogQuerySource === "fallback"
                        ? "Retry Fetch Logs"
                        : "Fetch Logs"}
                  </button>
                </div>
              </div>
              <LogViewer
                logs={logs}
                availableFields={logAvailableFields}
                fieldDistribution={logFieldDistribution}
                title="Associated Logs"
                eyebrow="Attack Telemetry"
                embedded
              />
            </div>

            <div className="rounded-3xl border border-slate-200 bg-white p-5">
              <div className="mb-3 flex items-center justify-between gap-3">
                <div>
                  <h3 className="text-sm font-semibold uppercase tracking-[0.22em] text-slate-900">
                    Detection Query
                  </h3>
                  <p className="mt-2 text-sm font-medium uppercase tracking-[0.18em] text-slate-700">
                    {detectionQuery.title}
                  </p>
                  <p className="mt-2 text-sm leading-7 text-slate-600">{detectionQuery.summary}</p>
                </div>
                <div className="flex flex-wrap items-center justify-end gap-2">
                  <span className="rounded-full border border-sky-200 bg-sky-50 px-3 py-1 text-[11px] uppercase tracking-[0.22em] text-sky-700">
                    Hybrid AI + KQL Rules
                  </span>
                  {isDetectionLoading ? (
                    <span className="rounded-full border border-amber-200 bg-amber-50 px-3 py-1 text-[11px] uppercase tracking-[0.22em] text-amber-700">
                      Generating
                    </span>
                  ) : null}
                </div>
              </div>

              <div className="mb-4 flex flex-wrap gap-2">
                <span className="rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-[11px] uppercase tracking-[0.18em] text-slate-600">
                  Technique {detectionQuery.techniqueId}
                </span>
                <span className="rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-[11px] uppercase tracking-[0.18em] text-slate-600">
                  {detectionQuery.testName}
                </span>
                {detectionQuery.generatedAt ? (
                  <span className="rounded-full border border-slate-200 bg-white px-3 py-1 text-[11px] uppercase tracking-[0.18em] text-slate-500">
                    Generated
                  </span>
                ) : null}
              </div>

              {detectionError ? (
                <div className="mb-4 rounded-2xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">
                  {detectionError}
                </div>
              ) : null}

              <div className="rounded-2xl border border-slate-200 bg-slate-950 p-4 font-mono text-xs leading-6 text-cyan-100">
                <pre className="whitespace-pre-wrap break-words">{detectionQuery.query}</pre>
              </div>

              <div className="mt-4 grid gap-3 xl:grid-cols-3">
                <div className="rounded-2xl border border-slate-200 bg-slate-50 p-3">
                  <p className="text-[11px] uppercase tracking-[0.24em] text-slate-500">Processes</p>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {detectionQuery.attackProfile.processes.length > 0 ? (
                      detectionQuery.attackProfile.processes.map((processName) => (
                        <span
                          key={processName}
                          className="rounded-full border border-sky-200 bg-sky-50 px-2.5 py-1 text-xs text-sky-700"
                        >
                          {processName}
                        </span>
                      ))
                    ) : (
                      <span className="rounded-full border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-400">
                        none observed
                      </span>
                    )}
                  </div>
                </div>

                <div className="rounded-2xl border border-slate-200 bg-slate-50 p-3">
                  <p className="text-[11px] uppercase tracking-[0.24em] text-slate-500">Event IDs</p>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {detectionQuery.attackProfile.event_ids.length > 0 ? (
                      detectionQuery.attackProfile.event_ids.map((eventId) => (
                        <span
                          key={eventId}
                          className="rounded-full border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-700"
                        >
                          {eventId}
                        </span>
                      ))
                    ) : (
                      <span className="rounded-full border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-400">
                        none inferred
                      </span>
                    )}
                  </div>
                </div>

                <div className="rounded-2xl border border-slate-200 bg-slate-50 p-3">
                  <p className="text-[11px] uppercase tracking-[0.24em] text-slate-500">Observables</p>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {detectionQuery.attackProfile.observables.length > 0 ? (
                      detectionQuery.attackProfile.observables.map((observable) => (
                        <span
                          key={observable}
                          className="rounded-full border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-700"
                        >
                          {observable}
                        </span>
                      ))
                    ) : (
                      <span className="rounded-full border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-400">
                        none observed
                      </span>
                    )}
                  </div>
                </div>
              </div>

              <div className="mt-3 grid gap-3 xl:grid-cols-2">
                <div className="rounded-2xl border border-slate-200 bg-slate-50 p-3">
                  <p className="text-[11px] uppercase tracking-[0.24em] text-slate-500">Command Lines</p>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {detectionQuery.attackProfile.command_lines.length > 0 ? (
                      detectionQuery.attackProfile.command_lines.map((commandLine) => (
                        <span
                          key={commandLine}
                          className="rounded-2xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-700"
                        >
                          {commandLine}
                        </span>
                      ))
                    ) : (
                      <span className="rounded-full border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-400">
                        none observed
                      </span>
                    )}
                  </div>
                </div>

                <div className="rounded-2xl border border-slate-200 bg-slate-50 p-3">
                  <p className="text-[11px] uppercase tracking-[0.24em] text-slate-500">Generation Context</p>
                  <div className="mt-2 space-y-2">
                    {detectionQuery.references.length > 0 ? (
                      detectionQuery.references.map((reference, index) => (
                        <div key={`${reference.technique_id}-${index}`} className="rounded-2xl border border-slate-200 bg-white p-3">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="rounded-full border border-sky-200 bg-sky-50 px-2.5 py-1 text-[10px] uppercase tracking-[0.18em] text-sky-700">
                              {reference.technique_id}
                            </span>
                            <span className="rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 text-[10px] uppercase tracking-[0.18em] text-slate-500">
                              Score {reference.score}
                            </span>
                          </div>
                          <p className="mt-2 text-xs leading-6 text-slate-600">{reference.query}</p>
                        </div>
                      ))
                    ) : (
                      <span className="rounded-full border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-400">
                        structured signals only
                      </span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>
        ) : null}

        {activeTab === "coverage" ? (
          <div className="space-y-4 overflow-y-auto">
            <div className="rounded-3xl border border-slate-200 bg-white p-5">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="text-sm font-semibold uppercase tracking-[0.22em] text-slate-900">
                    Detection Coverage
                  </h3>
                  <p className="mt-2 text-sm leading-7 text-slate-600">
                    Coverage returned by the sample run. In a live build, this is where SIEM alerts,
                    rule matches, or alert API responses for the selected attack would appear.
                  </p>
                </div>
                <span className="rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-[11px] uppercase tracking-[0.22em] text-slate-500">
                  {detectionResults.length} analytics
                </span>
              </div>

              <div className="space-y-3">
                {detectionResults.map((result) => (
                  <div key={result.rule} className="rounded-2xl border border-slate-200 bg-slate-50 p-4">
                    <div className="flex items-center justify-between gap-3">
                      <div className="text-sm font-medium text-slate-900">{result.rule}</div>
                      <span
                        className={clsx(
                          "rounded-full border px-3 py-1 text-[11px] font-semibold uppercase tracking-[0.18em]",
                          statusClassNames[result.status]
                        )}
                      >
                        {result.status}
                      </span>
                    </div>
                    <p className="mt-2 text-sm leading-6 text-slate-600">{result.summary}</p>
                    <div className="mt-3 text-xs uppercase tracking-[0.2em] text-slate-500">
                      Confidence {result.confidence}%
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ) : null}

        {activeTab === "console" ? (
          <div className="flex min-h-0 flex-1 flex-col rounded-3xl border border-slate-200 bg-slate-950 p-4">
            <div className="mb-3 flex items-center gap-2">
              <span className="h-3 w-3 rounded-full bg-rose-400" />
              <span className="h-3 w-3 rounded-full bg-amber-400" />
              <span className="h-3 w-3 rounded-full bg-emerald-400" />
              <span className="ml-3 text-xs uppercase tracking-[0.3em] text-slate-400">
                Execution Output
              </span>
              {attackStatus !== "idle" ? (
                <span
                  className={clsx(
                    "ml-auto rounded-full border px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-[0.18em]",
                    attackStatusDarkClass[attackStatus]
                  )}
                >
                  {getAttackStatusLabel(attackStatus)}
                </span>
              ) : null}
            </div>

            {executedCommand ? (
              <div className="mb-3 break-all rounded-xl border border-white/10 bg-white/5 px-4 py-2 font-mono text-[11px] text-slate-300">
                <span className="mr-2 text-slate-500">cmd</span>
                {executedCommand}
              </div>
            ) : null}

            <div
              ref={outputRef}
              className="min-h-0 flex-1 overflow-y-auto rounded-2xl border border-white/10 bg-black/20 p-4 font-mono text-sm leading-7 text-emerald-200"
            >
              {liveLines.length > 0
                ? liveLines.map((line, index) => (
                    <div key={index} className="whitespace-pre-wrap break-words">
                      <span className="mr-3 text-[10px] text-slate-500">{line.ts}</span>
                      {line.text}
                    </div>
                  ))
                : executionOutput.map((line, index) => (
                    <div key={`${line}-${index}`} className="whitespace-pre-wrap break-words">
                      <span className="mr-3 text-slate-500">{String(index + 1).padStart(2, "0")}</span>
                      {line}
                    </div>
                  ))}
            </div>

            {attackStatus === "completed_with_errors" && executionWarning === "dependency" ? (
              <div className="mt-3 rounded-2xl border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-100">
                This test executed but requires external payloads or dependencies.
              </div>
            ) : null}

            {attackStatus === "completed_with_errors" && executionWarning === "permissions" ? (
              <div className="mt-3 rounded-2xl border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-100">
                Test executed but was blocked by system permissions or security controls
              </div>
            ) : null}
          </div>
        ) : null}
      </div>
    </PanelShell>
  );
}
