"use client";

import clsx from "clsx";
import { useEffect, useMemo, useRef, useState } from "react";

import { AssistantPanel } from "@/components/assistant-panel";
import { AttackSidebar } from "@/components/attack-sidebar";
import { DashboardOverview } from "@/components/dashboard-overview";
import { ExecutionPanel } from "@/components/execution-panel";
import { buildAttackProfileFromLogs } from "@/lib/detection-signals";
import {
  mapAtomicToMitre,
  mitreCategories,
  mitreMatrix,
  mitreTechniqueLookup,
  mitreOrderedTechniqueIds
} from "@/lib/mitre-matrix";
import {
  AttackProfile,
  AtomicApiTest,
  AtomicTestsResponse,
  DetectionQuery,
  DetectionApiResponse,
  DetectionResult,
  LogRecord,
  TechniqueActivity
} from "@/lib/types";

type ViewMode = "mapped" | "all";
const ATOMIC_TESTS_STORAGE_KEY = "atomic-tests-cache-v1";
const LIVE_ATOMIC_TESTS_MAX_ATTEMPTS = 2;
const LIVE_ATOMIC_TESTS_RETRY_DELAY_MS = 1_500;
const CACHE_FIRST_STATUS_MESSAGE = "Showing cached atomic tests (live refresh in background)";

function compactAtomicTestsErrorMessage(message: string): string {
  if (message.includes("No route to host")) {
    return "WinRM target unreachable.";
  }

  if (message.includes("Connection timed out")) {
    return "Connection timed out while reaching the configured execution environment.";
  }

  if (message.includes("Permission denied")) {
    return "SSH authentication failed for the configured bridge host.";
  }

  if (message.includes("Command failed:")) {
    return "Remote atomic test command failed.";
  }

  return message;
}

function summarizeAtomicTestsError(errorData: AtomicTestsResponse, status: number): string {
  const primary = errorData.error?.trim();
  if (primary) {
    return compactAtomicTestsErrorMessage(primary);
  }

  const stderr = errorData.stderr?.trim();
  if (stderr) {
    return compactAtomicTestsErrorMessage(stderr);
  }

  const attemptErrors = Array.isArray(errorData.debug?.attemptErrors)
    ? errorData.debug.attemptErrors
    : [];
  const lastAttemptError =
    attemptErrors.length > 0 ? attemptErrors[attemptErrors.length - 1] : undefined;
  const attemptMessage = lastAttemptError?.message?.trim();
  if (attemptMessage) {
    return compactAtomicTestsErrorMessage(attemptMessage);
  }

  return `Atomic tests request failed with status ${status}`;
}

function extractTestsFromRaw(raw?: string): Record<string, AtomicApiTest[]> {
  if (!raw) {
    return {};
  }

  const parsed: Record<string, AtomicApiTest[]> = {};
  const validLines = raw
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => /^T\d{4}(?:\.\d{3})?\|\d+\|.+/.test(line));

  for (const line of validLines) {
    const match = line.match(/^(T\d{4}(?:\.\d{3})?)\|(\d+)\|(.+)$/);
    if (!match) {
      continue;
    }

    const [, techniqueId, testNumber, testName] = match;
    (parsed[techniqueId] ??= []).push({
      test_number: Number(testNumber),
      name: testName.trim()
    });
  }

  return parsed;
}

function getFirstAvailableSelection(tests: Record<string, AtomicApiTest[]>) {
  const firstTechnique =
    mitreOrderedTechniqueIds.find((techniqueId) => (tests[techniqueId]?.length ?? 0) > 0) ??
    Object.keys(tests).sort()[0] ??
    null;
  const firstTest = firstTechnique ? tests[firstTechnique]?.[0] ?? null : null;

  return { firstTechnique, firstTest };
}

function sleep(ms: number) {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function formatAtomicTestsStatus(source: string | undefined, techniqueCount: number, currentViewMode: ViewMode) {
  const sourceLabel = source ?? "/api/atomic-tests";
  const base =
    sourceLabel === "cache" || sourceLabel === "disk-cache"
      ? `Loaded cached live atomic tests (${techniqueCount} techniques) from ${sourceLabel}.`
      : `Loaded live atomic tests (${techniqueCount} techniques) from ${sourceLabel}.`;

  return currentViewMode === "mapped"
    ? `${base} Mapped View only shows techniques in the local ATT&CK map.`
    : base;
}

function getAtomicTotals(tests: Record<string, AtomicApiTest[]>) {
  return Object.values(tests).reduce((count, techniqueTests) => count + techniqueTests.length, 0);
}

function addTechniqueToList(current: string[], techniqueId: string) {
  return current.includes(techniqueId) ? current : [...current, techniqueId];
}

function createEmptyTechniqueActivity(): TechniqueActivity {
  return {
    coveredTests: [],
    executedTests: [],
    history: [],
    lastExecutedAt: null
  };
}

function updateTechniqueActivity(
  current: Record<string, TechniqueActivity>,
  techniqueId: string,
  updater: (activity: TechniqueActivity) => TechniqueActivity
) {
  const base = current[techniqueId] ?? createEmptyTechniqueActivity();

  return {
    ...current,
    [techniqueId]: updater(base)
  };
}

function createEmptyAttackProfile() {
  return {
    processes: [],
    command_lines: [],
    event_ids: [],
    file_paths: [],
    network_ips: [],
    observables: [],
    registry_paths: []
  };
}

function getTechniqueContext(techniqueId: null | string) {
  const lookup = techniqueId ? mitreTechniqueLookup.get(techniqueId) : undefined;

  return {
    tactic: lookup?.tactic.name ?? "Unknown tactic",
    techniqueName: lookup?.technique.name ?? techniqueId ?? "Unselected"
  };
}

function createIdleDetection(techniqueId: null | string, testName: string): DetectionQuery {
  return {
    attackProfile: createEmptyAttackProfile(),
    generatedAt: null,
    references: [],
    summary: "Run an attack to collect telemetry, then the app will generate a hybrid KQL query from structured behavior signals.",
    techniqueId: techniqueId ?? "Unselected",
    testName,
    title: "Awaiting Attack Telemetry",
    query: "-- Detection query will appear after attack telemetry is collected."
  };
}

function createGeneratingDetection(
  techniqueId: string,
  testName: string,
  attackProfile: AttackProfile
): DetectionQuery {
  return {
    attackProfile,
    generatedAt: null,
    references: [],
    summary: "Extracting structured attack signals and enforcing deterministic KQL guardrails before final AI assembly.",
    techniqueId,
    testName,
    title: "Generating Detection Query",
    query: "-- Generating hybrid detection query from structured signals..."
  };
}

function createDetectionFromApi(
  data: DetectionApiResponse,
  techniqueId: string,
  testName: string,
  attackProfile: AttackProfile
): DetectionQuery {
  const techniqueContext = getTechniqueContext(techniqueId);

  return {
    attackProfile,
    generatedAt: new Date().toISOString(),
    references: [],
    summary: `Generated with hybrid AI from ${techniqueContext.techniqueName} telemetry and deterministic KQL enforcement.`,
    techniqueId,
    testName,
    title: `${techniqueId} ${techniqueContext.techniqueName} Detection Query`,
    query: data.detection_query?.trim() || "-- OpenAI returned an empty query."
  };
}

function createDetectionResultsFromQuery(query: DetectionQuery): DetectionResult[] {
  const behaviorSignalCount =
    query.attackProfile.processes.length +
    query.attackProfile.command_lines.length +
    query.attackProfile.observables.length +
    (query.attackProfile.registry_paths?.length ?? 0) +
    (query.attackProfile.file_paths?.length ?? 0) +
    (query.attackProfile.network_ips?.length ?? 0);
  const confidence = Math.min(95, 60 + Math.min(25, behaviorSignalCount * 2));

  return [
    {
      rule: query.title,
      status: query.generatedAt ? "Detected" : "Investigating",
      confidence,
      summary: query.generatedAt
        ? "Generated from observed telemetry with hybrid AI and deterministic KQL enforcement."
        : query.summary
    }
  ];
}

type HomePageClientProps = {
  initialTestsByTechnique: Record<string, AtomicApiTest[]>;
};

export function HomePageClient({ initialTestsByTechnique }: HomePageClientProps) {
  const initialSelection = getFirstAvailableSelection(initialTestsByTechnique);
  const [testsByTechnique, setTestsByTechnique] = useState<Record<string, AtomicApiTest[]>>(initialTestsByTechnique);
  const [selectedTechnique, setSelectedTechnique] = useState<null | string>(initialSelection.firstTechnique);
  const [selectedTest, setSelectedTest] = useState<AtomicApiTest | null>(initialSelection.firstTest);
  const [viewMode, setViewMode] = useState<ViewMode>("mapped");
  const [searchQuery, setSearchQuery] = useState("");
  const [activeCategoryId, setActiveCategoryId] = useState<null | string>(null);
  const [atomicTestsStatus, setAtomicTestsStatus] = useState<string>(
    Object.keys(initialTestsByTechnique).length > 0 ? CACHE_FIRST_STATUS_MESSAGE : "Loading live atomic tests..."
  );
  const [activeWorkspaceTab, setActiveWorkspaceTab] = useState<"workspace" | "assistant">("workspace");
  const [executionOutput] = useState<string[]>([
    "[info] Execution logic intentionally not connected in this view.",
    "[info] Sidebar selections are now driven by /api/atomic-tests."
  ]);
  const [detectionResults, setDetectionResults] = useState<DetectionResult[]>(() =>
    createDetectionResultsFromQuery(
      createIdleDetection(initialSelection.firstTechnique, initialSelection.firstTest?.name ?? "No attack executed")
    )
  );
  const [logs, setLogs] = useState<LogRecord[]>([]);
  const [detectionQuery, setDetectionQuery] = useState<DetectionQuery>(() =>
    createIdleDetection(initialSelection.firstTechnique, initialSelection.firstTest?.name ?? "No attack executed")
  );
  const [detectionError, setDetectionError] = useState<null | string>(null);
  const [isDetectionLoading, setIsDetectionLoading] = useState(false);
  const [testedTechniqueIds, setTestedTechniqueIds] = useState<string[]>([]);
  const [coveredTechniqueIds, setCoveredTechniqueIds] = useState<string[]>([]);
  const [techniqueActivityById, setTechniqueActivityById] = useState<Record<string, TechniqueActivity>>({});
  const latestDetectionRequestRef = useRef(0);
  const workspaceTabs = [
    { id: "workspace" as const, label: "Workspace" },
    { id: "assistant" as const, label: "AI Assistant" }
  ];
  const normalizedSearchQuery = searchQuery.trim().toLowerCase();
  const mappedCategories = useMemo(
    () => mapAtomicToMitre(mitreCategories, testsByTechnique),
    [testsByTechnique]
  );
  const visibleCategories = mappedCategories
    .map((category) => ({
      ...category,
      techniques: category.techniques.filter((technique) => {
        if (activeCategoryId && category.id !== activeCategoryId) {
          return false;
        }

        if (!normalizedSearchQuery) {
          return true;
        }

        const baseMatch =
          category.name.toLowerCase().includes(normalizedSearchQuery) ||
          technique.id.toLowerCase().includes(normalizedSearchQuery) ||
          technique.name.toLowerCase().includes(normalizedSearchQuery) ||
          technique.description?.toLowerCase().includes(normalizedSearchQuery);
        const testMatch = technique.atomicApiTests.some((test) =>
          test.name.toLowerCase().includes(normalizedSearchQuery)
        );

        return Boolean(baseMatch || testMatch);
      })
    }))
    .map((category) => ({
      ...category,
      availableTechniqueCount: category.techniques.filter((technique) => technique.hasAtomicTests).length,
      totalAtomicTestCount: category.techniques.reduce(
        (count, technique) => count + technique.atomicTestCount,
        0
      ),
      totalTechniqueCount: category.techniques.length
    }))
    .filter((category) => category.techniques.length > 0);
  const totalAtomics = getAtomicTotals(testsByTechnique);
  const totalTechniques = mitreMatrix.top_level_technique_count;
  const availableTechniqueIds = mappedCategories
    .flatMap((category) => category.techniques)
    .filter((technique) => technique.hasAtomicTests)
    .map((technique) => technique.id);
  const testedTechniqueSet = new Set(
    testedTechniqueIds.filter((techniqueId) => availableTechniqueIds.includes(techniqueId))
  );
  const coveredTechniqueSet = new Set(
    coveredTechniqueIds.filter((techniqueId) => availableTechniqueIds.includes(techniqueId))
  );

  useEffect(() => {
    if (logs.length === 0) {
      const idleDetection = createIdleDetection(selectedTechnique, selectedTest?.name ?? "No attack executed");
      setDetectionQuery(idleDetection);
      setDetectionResults(createDetectionResultsFromQuery(idleDetection));
      setDetectionError(null);
      setIsDetectionLoading(false);
    }
  }, [logs.length, selectedTechnique, selectedTest]);

  async function handleLogsLoaded(payload: {
    logs: LogRecord[];
    techniqueId: string;
    testName: string;
  }) {
    const { logs: loadedLogs, techniqueId, testName } = payload;
    const extractedSignals = buildAttackProfileFromLogs(loadedLogs);
    const techniqueContext = getTechniqueContext(techniqueId);
    setLogs(loadedLogs);

    if (loadedLogs.length === 0) {
      latestDetectionRequestRef.current += 1;
      const idleDetection = createIdleDetection(techniqueId, testName);
      setDetectionQuery(idleDetection);
      setDetectionResults(createDetectionResultsFromQuery(idleDetection));
      setDetectionError(null);
      setIsDetectionLoading(false);
      return;
    }

    const requestId = Date.now();
    latestDetectionRequestRef.current = requestId;
    setDetectionError(null);
    setIsDetectionLoading(true);
    const generatingDetection = createGeneratingDetection(techniqueId, testName, extractedSignals);
    setDetectionQuery(generatingDetection);
    setDetectionResults(createDetectionResultsFromQuery(generatingDetection));

    try {
      const response = await fetch("/api/detection", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          extracted_signals: extractedSignals,
          filtered_logs: loadedLogs,
          tactic: techniqueContext.tactic,
          technique_id: techniqueId,
          technique_name: techniqueContext.techniqueName,
          test_name: testName,
          logs: loadedLogs
        })
      });
      const data = (await response.json()) as DetectionApiResponse;

      if (latestDetectionRequestRef.current !== requestId) {
        return;
      }

      if (!response.ok) {
        throw new Error(data.error ?? `Detection generation failed with status ${response.status}`);
      }

      const generatedDetection = createDetectionFromApi(data, techniqueId, testName, extractedSignals);
      setDetectionQuery(generatedDetection);
      setDetectionResults(createDetectionResultsFromQuery(generatedDetection));
      if (generatedDetection.generatedAt && generatedDetection.query.trim() !== "") {
        setCoveredTechniqueIds((current) => addTechniqueToList(current, techniqueId));
        setTechniqueActivityById((current) =>
          updateTechniqueActivity(current, techniqueId, (activity) => ({
            ...activity,
            coveredTests: activity.coveredTests.includes(testName)
              ? activity.coveredTests
              : [...activity.coveredTests, testName],
            history: [
                          {
                            status: "covered" as const,
                            testName,
                            timestamp: new Date().toISOString()
                          },
              ...activity.history
            ].slice(0, 8)
          }))
        );
      }
    } catch (error) {
      if (latestDetectionRequestRef.current !== requestId) {
        return;
      }

      const message = error instanceof Error ? error.message : "Detection generation failed.";
      setDetectionError(message);
      const failedDetection = {
        attackProfile: extractedSignals,
        generatedAt: null,
        references: [],
        summary: "The detection API could not generate a valid hybrid KQL query for this attack.",
        title: "Detection Generation Failed",
        techniqueId,
        testName,
        query: `-- ${message}`
      };
      setDetectionQuery(failedDetection);
      setDetectionResults([
        {
          rule: failedDetection.title,
          status: "Missed",
          confidence: 15,
          summary: message
        }
      ]);
    } finally {
      if (latestDetectionRequestRef.current === requestId) {
        setIsDetectionLoading(false);
      }
    }
  }

  useEffect(() => {
    let cancelled = false;
    let cachedTests: Record<string, AtomicApiTest[]> = initialTestsByTechnique;

    try {
      const cached = window.localStorage.getItem(ATOMIC_TESTS_STORAGE_KEY);
      if (cached) {
        const parsed = JSON.parse(cached) as { tests?: Record<string, AtomicApiTest[]> };
        const localTests = parsed.tests ?? {};
        if (Object.keys(localTests).length > 0) {
          cachedTests = localTests;
          setTestsByTechnique(localTests);
          setAtomicTestsStatus(CACHE_FIRST_STATUS_MESSAGE);
          const { firstTechnique, firstTest } = getFirstAvailableSelection(localTests);
          setSelectedTechnique(firstTechnique);
          setSelectedTest(firstTest);
        }
      } else if (Object.keys(cachedTests).length > 0) {
        setAtomicTestsStatus(CACHE_FIRST_STATUS_MESSAGE);
      }
    } catch {
      if (Object.keys(cachedTests).length > 0) {
        setAtomicTestsStatus(CACHE_FIRST_STATUS_MESSAGE);
      }
    }

    try {
      window.localStorage.removeItem("mitre-tested-techniques-v1");
      window.localStorage.removeItem("mitre-covered-techniques-v1");
      window.localStorage.removeItem("mitre-technique-activity-v1");
    } catch {
      // Ignore storage failures and continue with fresh in-memory runtime state.
    }

    async function loadAtomicTests() {
      let lastErrorMessage =
        "Live atomic test loading failed. Check the configured SSH bridge and WinRM target settings.";

      for (let attempt = 1; attempt <= LIVE_ATOMIC_TESTS_MAX_ATTEMPTS; attempt += 1) {
        try {
          setAtomicTestsStatus(
            Object.keys(cachedTests).length > 0
              ? CACHE_FIRST_STATUS_MESSAGE
              : `Loading live atomic tests (attempt ${attempt}/${LIVE_ATOMIC_TESTS_MAX_ATTEMPTS})...`
          );

          const response = await fetch("/api/atomic-tests", {
            cache: "no-store"
          });
          if (!response.ok) {
            let errorMessage = `Atomic tests request failed with status ${response.status}`;

            try {
              const errorData = (await response.json()) as AtomicTestsResponse;
              errorMessage = summarizeAtomicTestsError(errorData, response.status);
            } catch {
              // Ignore JSON parsing issues and preserve the HTTP status message.
            }

            throw new Error(errorMessage);
          }

          const data = (await response.json()) as AtomicTestsResponse;
          if (cancelled) {
            return;
          }

          const parsedTests =
            Object.keys(data.tests ?? {}).length > 0 ? data.tests : extractTestsFromRaw(data.raw);
          const hasAnyTests = Object.values(parsedTests).some((tests) => tests.length > 0);

          if (!hasAnyTests) {
            if (Object.keys(cachedTests).length > 0) {
              return;
            }

            lastErrorMessage = "Live atomic test route returned no populated tests.";
            if (attempt < LIVE_ATOMIC_TESTS_MAX_ATTEMPTS) {
              await sleep(LIVE_ATOMIC_TESTS_RETRY_DELAY_MS);
              continue;
            }

            break;
          }

          cachedTests = parsedTests;
          setTestsByTechnique(parsedTests);
          try {
            window.localStorage.setItem(
              ATOMIC_TESTS_STORAGE_KEY,
              JSON.stringify({ cachedAt: Date.now(), tests: parsedTests })
            );
          } catch {
            // Ignore storage failures and continue with in-memory state.
          }
          setAtomicTestsStatus(
            formatAtomicTestsStatus(data.source, Object.keys(parsedTests).length, viewMode)
          );

          const { firstTechnique, firstTest } = getFirstAvailableSelection(parsedTests);
          if (firstTechnique) {
            setSelectedTechnique(firstTechnique);
          }

          if (firstTechnique && firstTest) {
            setSelectedTest(firstTest);
          } else {
            setSelectedTest(null);
          }

          return;
        } catch (error: unknown) {
          lastErrorMessage =
            error instanceof Error
              ? compactAtomicTestsErrorMessage(error.message)
              : "Live atomic test loading failed. Check the configured SSH bridge and WinRM target settings.";
          if (attempt < LIVE_ATOMIC_TESTS_MAX_ATTEMPTS) {
            await sleep(LIVE_ATOMIC_TESTS_RETRY_DELAY_MS);
            continue;
          }
        }
      }

      if (!cancelled) {
        const hasCachedTests = Object.keys(cachedTests).length > 0;

        if (!hasCachedTests) {
          setTestsByTechnique({});
          setSelectedTechnique(null);
          setSelectedTest(null);
        }

        setAtomicTestsStatus(
          hasCachedTests
            ? CACHE_FIRST_STATUS_MESSAGE
            : `Live atomic test loading failed after ${LIVE_ATOMIC_TESTS_MAX_ATTEMPTS} attempts: ${lastErrorMessage}`
        );
      }
    }

    void loadAtomicTests();

    return () => {
      cancelled = true;
    };
  }, [initialTestsByTechnique]);

  useEffect(() => {
    setTestedTechniqueIds([]);
    setCoveredTechniqueIds([]);
    setTechniqueActivityById({});
  }, []);

  return (
    <main className="min-h-screen px-4 py-6 text-slate-900 lg:px-6 lg:py-7">
      <div className="mx-auto flex min-h-[calc(100vh-3rem)] max-w-[1680px] flex-col gap-6">
        <DashboardOverview
          activeCategoryId={activeCategoryId}
          categories={mappedCategories}
          coveredTechniqueIds={coveredTechniqueSet}
          coveredTechniqueCount={coveredTechniqueSet.size}
          testedTechniqueIds={testedTechniqueSet}
          testedTechniqueCount={testedTechniqueSet.size}
          totalAtomics={totalAtomics}
          totalTechniques={totalTechniques}
          onCategorySelect={setActiveCategoryId}
        />

        <section className="flex min-h-0 flex-1 flex-col gap-6">
          <div className="min-h-0">
            <AttackSidebar
              categories={visibleCategories}
              coveredTechniqueIds={coveredTechniqueSet}
              techniqueActivityById={techniqueActivityById}
              testedTechniqueIds={testedTechniqueSet}
              statusMessage={atomicTestsStatus}
              viewMode={viewMode}
              searchQuery={searchQuery}
              selectedTechnique={selectedTechnique}
              selectedTest={selectedTest}
              onSearchQueryChange={setSearchQuery}
              onSelectTechnique={(techniqueId, tests) => {
                setSelectedTechnique(techniqueId);
                setSelectedTest(tests[0] ?? null);
                setActiveWorkspaceTab("workspace");
              }}
              onViewModeChange={setViewMode}
              onSelectTest={(techniqueId, test) => {
                setSelectedTechnique(techniqueId);
                setSelectedTest(test);
                setActiveWorkspaceTab("workspace");
              }}
            />
          </div>

          <div className="flex min-h-0 flex-1 flex-col gap-6">
            <div className="panel flex flex-wrap gap-2 p-2.5">
              {workspaceTabs.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveWorkspaceTab(tab.id)}
                  className={clsx(
                    "rounded-full border px-4 py-2.5 text-xs font-semibold uppercase tracking-[0.18em] transition",
                    activeWorkspaceTab === tab.id
                      ? "border-slate-900 bg-slate-900 text-white shadow-sm"
                      : "border-slate-200/80 bg-white/90 text-slate-600 hover:border-slate-300 hover:bg-slate-50"
                  )}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="min-h-0 flex-1">
              {activeWorkspaceTab === "workspace" ? (
                <ExecutionPanel
                  key={`${selectedTechnique ?? "none"}:${selectedTest?.test_number ?? "none"}`}
                  selectedTechnique={selectedTechnique}
                  selectedTest={selectedTest}
                  detectionQuery={detectionQuery}
                  detectionError={detectionError}
                  isDetectionLoading={isDetectionLoading}
                  executionOutput={executionOutput}
                  logs={logs}
                  onLogsLoaded={handleLogsLoaded}
                  onTechniqueExecuted={({ techniqueId, testName, timestamp }) => {
                    setTestedTechniqueIds((current) => addTechniqueToList(current, techniqueId));
                    setTechniqueActivityById((current) =>
                      updateTechniqueActivity(current, techniqueId, (activity) => ({
                        coveredTests: activity.coveredTests,
                        executedTests: activity.executedTests.includes(testName)
                          ? activity.executedTests
                          : [...activity.executedTests, testName],
                        history: [
                          {
                            status: "needs_validation" as const,
                            testName,
                            timestamp
                          },
                          ...activity.history
                        ].slice(0, 8),
                        lastExecutedAt: timestamp
                      }))
                    );
                  }}
                  detectionResults={detectionResults}
                />
              ) : null}

              {activeWorkspaceTab === "assistant" ? (
                <AssistantPanel
                  selectedTestName={selectedTest?.name ?? "No test selected"}
                  techniqueId={selectedTechnique ?? "Unselected"}
                  kqlQuery={detectionQuery.query}
                  logs={logs}
                />
              ) : null}
            </div>
          </div>
        </section>
      </div>
    </main>
  );
}
