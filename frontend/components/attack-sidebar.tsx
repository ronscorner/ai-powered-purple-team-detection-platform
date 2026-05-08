"use client";

import { useEffect, useMemo, useState } from "react";
import clsx from "clsx";

import { PanelShell } from "@/components/panel-shell";
import { AtomicApiTest, MappedAttackCategory, TechniqueActivity } from "@/lib/types";

type ViewMode = "mapped" | "all";
type TechniqueVisualStatus = "available" | "covered" | "tested";

type AttackSidebarProps = {
  categories: MappedAttackCategory[];
  coveredTechniqueIds: ReadonlySet<string>;
  techniqueActivityById: Record<string, TechniqueActivity>;
  testedTechniqueIds: ReadonlySet<string>;
  statusMessage?: string;
  viewMode: ViewMode;
  searchQuery: string;
  selectedTechnique: null | string;
  selectedTest: AtomicApiTest | null;
  onSearchQueryChange: (value: string) => void;
  onSelectTechnique: (techniqueId: string, tests: AtomicApiTest[]) => void;
  onViewModeChange: (value: ViewMode) => void;
  onSelectTest: (techniqueId: string, test: AtomicApiTest) => void;
};

function getTechniqueVisualStatus(
  coveredTechniqueIds: ReadonlySet<string>,
  testedTechniqueIds: ReadonlySet<string>,
  techniqueId: string
): TechniqueVisualStatus {
  if (coveredTechniqueIds.has(techniqueId)) {
    return "covered";
  }

  if (testedTechniqueIds.has(techniqueId)) {
    return "tested";
  }

  return "available";
}

function getTechniqueIndicatorClass(status: TechniqueVisualStatus) {
  if (status === "covered") {
    return "bg-emerald-400";
  }

  if (status === "tested") {
    return "bg-amber-300";
  }

  return "bg-slate-500";
}

function getTechniqueRowClasses(status: TechniqueVisualStatus, isSelected: boolean, isExpanded: boolean) {
  const baseClassName =
    "relative w-full overflow-hidden rounded-2xl border px-5 py-4 text-left transition duration-150 ease-out";

  if (status === "covered") {
    return clsx(
      baseClassName,
      isSelected || isExpanded
        ? "border-emerald-300 bg-emerald-50 shadow-[0_12px_26px_rgba(16,185,129,0.08)]"
        : "border-slate-200 bg-white hover:border-emerald-200 hover:bg-emerald-50/60"
    );
  }

  if (status === "tested") {
    return clsx(
      baseClassName,
      isSelected || isExpanded
        ? "border-amber-300 bg-amber-50 shadow-[0_12px_26px_rgba(245,158,11,0.08)]"
        : "border-slate-200 bg-white hover:border-amber-200 hover:bg-amber-50/60"
    );
  }

  return clsx(
    baseClassName,
    isSelected || isExpanded
      ? "border-slate-300 bg-slate-50 shadow-[0_12px_26px_rgba(148,163,184,0.08)]"
      : "border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50/80"
  );
}

function formatTechniqueStatusLabel(status: TechniqueVisualStatus) {
  if (status === "covered") {
    return "Covered";
  }

  if (status === "tested") {
    return "Tested";
  }

  return "Not tested";
}

function getTestStatusLabel(activity: TechniqueActivity | undefined, testName: string) {
  const coveredTests = activity?.coveredTests ?? [];
  const executedTests = activity?.executedTests ?? [];
  const isCovered = coveredTests.includes(testName);
  if (isCovered) {
    return {
      dotClassName: "bg-emerald-400",
      label: "covered",
      textClassName: "text-emerald-700"
    };
  }

  const isExecuted = executedTests.includes(testName);
  if (isExecuted) {
    return {
      dotClassName: "bg-amber-300",
      label: "tested",
      textClassName: "text-amber-700"
    };
  }

  return {
    dotClassName: "bg-slate-500",
    label: "idle",
    textClassName: "text-slate-400"
  };
}

function formatExecutionTimestamp(timestamp: string) {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) {
    return timestamp;
  }

  return date.toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  });
}

function getTechniqueProgress(activity: TechniqueActivity | undefined, tests: AtomicApiTest[]) {
  const executedCount = activity?.executedTests?.length ?? 0;
  const total = Math.max(tests.length, 1);
  return Math.round((executedCount / total) * 100);
}

export function AttackSidebar({
  categories,
  coveredTechniqueIds,
  techniqueActivityById,
  testedTechniqueIds,
  statusMessage,
  viewMode,
  searchQuery,
  selectedTechnique,
  selectedTest,
  onSearchQueryChange,
  onSelectTechnique,
  onViewModeChange,
  onSelectTest
}: AttackSidebarProps) {
  const [activeAtomicFilterTacticId, setActiveAtomicFilterTacticId] = useState<null | string>(null);
  const [expandedTechniqueId, setExpandedTechniqueId] = useState<null | string>(null);
  const [showAllTechniques, setShowAllTechniques] = useState(false);

  const allTechniqueIds = useMemo(
    () =>
      [...new Set(categories.flatMap((category) => category.techniques.map((technique) => technique.id)))].sort(
        (left, right) => left.localeCompare(right, undefined, { numeric: true })
      ),
    [categories]
  );
  const availableTechniqueIdsWithTests = useMemo(
    () =>
      [...new Set(
        categories.flatMap((category) =>
          category.techniques
            .filter((technique) => technique.hasAtomicTests)
            .map((technique) => technique.id)
        )
      )],
    [categories]
  );

  const techniqueNameLookup = useMemo(
    () =>
      Object.fromEntries(
        categories.flatMap((category) =>
          category.techniques.map((technique) => [technique.id, technique.name] as const)
        )
      ),
    [categories]
  );

  function shouldShowTechnique(hasAtomicTests: boolean) {
    if (showAllTechniques) {
      return true;
    }

    return hasAtomicTests;
  }

  const techniqueLookup = useMemo(
    () =>
      Object.fromEntries(
        categories.flatMap((category) =>
          category.techniques.map((technique) => [technique.id, technique] as const)
        )
      ),
    [categories]
  );

  const displayedTechniqueIds =
    viewMode === "mapped"
      ? categories.flatMap((category) =>
          category.techniques
            .filter((technique) => shouldShowTechnique(technique.hasAtomicTests))
            .filter((technique) =>
              activeAtomicFilterTacticId === category.id ? technique.hasAtomicTests : true
            )
            .map((technique) => technique.id)
        )
      : allTechniqueIds.filter((techniqueId) => {
          const technique = techniqueLookup[techniqueId];
          return shouldShowTechnique(technique?.hasAtomicTests ?? false);
        });

  useEffect(() => {
    setExpandedTechniqueId((current) => {
      if (current && displayedTechniqueIds.includes(current)) {
        return current;
      }

      return null;
    });
  }, [displayedTechniqueIds]);

  useEffect(() => {
    if (!activeAtomicFilterTacticId) {
      return;
    }

    const filteredCategory = categories.find((category) => category.id === activeAtomicFilterTacticId);
    const firstTechniqueWithTests = filteredCategory?.techniques.find((technique) =>
      technique.hasAtomicTests && shouldShowTechnique(technique.hasAtomicTests)
    );

    if (firstTechniqueWithTests) {
      return;
    }

    setActiveAtomicFilterTacticId(null);
  }, [activeAtomicFilterTacticId, categories, showAllTechniques]);

  function toggleTechnique(techniqueId: string) {
    setExpandedTechniqueId((current) => (current === techniqueId ? null : techniqueId));
  }

  function toggleAtomicFilterForTactic(categoryId: string) {
    setActiveAtomicFilterTacticId((current) => (current === categoryId ? null : categoryId));
  }

  function renderExpandedTechniqueDetails(techniqueId: string, tests: AtomicApiTest[]) {
    const activity = techniqueActivityById[techniqueId];
    const progress = getTechniqueProgress(activity, tests);
    const technique = techniqueLookup[techniqueId];

    return (
      <div className="mt-3 rounded-2xl border border-slate-200 bg-slate-50 px-4 py-4">
        {technique?.description ? (
          <div className="mb-4 rounded-2xl border border-slate-200 bg-white px-4 py-3">
            <div className="text-sm font-semibold uppercase tracking-[0.2em] text-slate-500">
              MITRE Description
            </div>
            <div className="mt-2 text-sm leading-6 text-slate-700">{technique.description}</div>
          </div>
        ) : null}

        <div className="flex items-center justify-between gap-4 border-b border-slate-200 pb-3">
          <div>
            <div className="text-sm font-semibold uppercase tracking-[0.2em] text-slate-500">
              Atomic coverage
            </div>
            <div className="mt-2 text-base text-slate-700">
              {activity?.executedTests?.length ?? 0} of {tests.length} mapped tests executed
            </div>
          </div>
          <div className="text-right">
            <div className="text-2xl font-semibold text-slate-900">{progress}%</div>
            <div className="text-sm uppercase tracking-[0.14em] text-slate-500">progress</div>
          </div>
        </div>

        <div className="mt-4">
          <div className="text-sm font-semibold uppercase tracking-[0.2em] text-slate-500">
            Tests
          </div>
          <div className="mt-3 space-y-2">
            {tests.length > 0 ? (
              tests.map((test) => {
                const testStatus = getTestStatusLabel(activity, test.name);
                const isSelected =
                  selectedTechnique === techniqueId && selectedTest?.test_number === test.test_number;

                return (
                  <button
                    key={`${techniqueId}-${test.test_number}`}
                    type="button"
                    onClick={() => onSelectTest(techniqueId, test)}
                    className={clsx(
                      "flex w-full items-center justify-between gap-3 rounded-xl border px-3 py-2.5 text-left transition duration-150",
                      isSelected
                        ? "border-sky-300 bg-sky-50"
                        : "border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50"
                    )}
                  >
                    <div className="min-w-0">
                      <div className="text-sm font-semibold uppercase tracking-[0.14em] text-slate-500">
                        Test {test.test_number}
                      </div>
                      <div className="mt-1 truncate text-base text-slate-900">{test.name}</div>
                    </div>
                    <div className="flex items-center gap-2 text-sm font-semibold uppercase tracking-[0.12em]">
                      <span className={clsx("h-2 w-2 rounded-full", testStatus.dotClassName)} />
                      <span className={testStatus.textClassName}>{testStatus.label}</span>
                    </div>
                  </button>
                );
              })
            ) : (
              <div className="rounded-xl border border-dashed border-slate-200 px-3 py-3 text-sm text-slate-500">
                No atomic tests are mapped to this technique yet.
              </div>
            )}
          </div>
        </div>

        <div className="mt-4 border-t border-slate-200 pt-4">
          <div className="text-sm font-semibold uppercase tracking-[0.2em] text-slate-500">
            Recent activity
          </div>
          <div className="mt-3 space-y-2">
            {(activity?.history?.length ?? 0) > 0 ? (
              (activity?.history ?? []).slice(0, 3).map((entry, index) => (
                <div
                  key={`${entry.timestamp}-${entry.testName}-${index}`}
                  className="flex items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white px-3 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="truncate text-base text-slate-900">{entry.testName}</div>
                    <div className="mt-1 text-sm text-slate-500">
                      {formatExecutionTimestamp(entry.timestamp)}
                    </div>
                  </div>
                  <div
                    className={clsx(
                      "text-sm font-semibold uppercase tracking-[0.12em]",
                      entry.status === "covered" ? "text-emerald-700" : "text-amber-700"
                    )}
                  >
                    {entry.status}
                  </div>
                </div>
              ))
            ) : (
              <div className="rounded-xl border border-dashed border-slate-200 px-3 py-3 text-sm text-slate-500">
                No execution history yet.
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  function renderTechniqueRow(args: {
    tacticLabel: string;
    techniqueId: string;
    techniqueName: string;
    tests: AtomicApiTest[];
  }) {
    const { tacticLabel, techniqueId, techniqueName, tests } = args;
    const activity = techniqueActivityById[techniqueId];
    const isExpanded = expandedTechniqueId === techniqueId;
    const isSelectedTechnique = selectedTechnique === techniqueId;
    const progress = getTechniqueProgress(activity, tests);
    const status = getTechniqueVisualStatus(coveredTechniqueIds, testedTechniqueIds, techniqueId);
    const statusLabel = formatTechniqueStatusLabel(status);

    return (
      <div key={techniqueId} className="relative overflow-visible">
        <button
          type="button"
          onClick={() => {
            onSelectTechnique(techniqueId, tests);
            toggleTechnique(techniqueId);
          }}
          className={clsx(
            getTechniqueRowClasses(status, isSelectedTechnique, isExpanded),
            "h-[138px] hover:-translate-y-0.5"
          )}
        >
          <span
            className={clsx(
              "absolute bottom-3 left-0 top-3 w-[3px] rounded-full",
              getTechniqueIndicatorClass(status)
            )}
          />

          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="text-sm font-semibold uppercase tracking-[0.14em] text-slate-500">
                {techniqueId}
              </div>
              <div className="mt-1 line-clamp-2 text-base font-semibold leading-6 text-slate-950">
                {techniqueName}
              </div>
            </div>

            <div className="shrink-0 text-right">
              <div className="text-base font-semibold text-slate-700">{tests.length}</div>
              <div className="mt-1 text-sm uppercase tracking-[0.12em] text-slate-500">tests</div>
            </div>
          </div>

          <div className="mt-3 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-sm uppercase tracking-[0.12em] text-slate-500">
              <span className={clsx("h-2 w-2 rounded-full", getTechniqueIndicatorClass(status))} />
              <span>{statusLabel}</span>
            </div>
            <div className="text-sm uppercase tracking-[0.12em] text-slate-500">
              {progress}% executed
            </div>
          </div>
        </button>

        {isExpanded ? renderExpandedTechniqueDetails(techniqueId, tests) : null}
      </div>
    );
  }

  return (
    <PanelShell
      title="MITRE ATT&CK Matrix"
      eyebrow="Attack Map"
      className="overflow-hidden"
      trailing={
        <span className="rounded-full border border-sky-200 bg-sky-50 px-3 py-1 text-sm font-medium uppercase tracking-[0.18em] text-sky-700">
          Atomic Tests
        </span>
      }
    >
      <div className="grid-overlay h-[80vh] overflow-x-auto overflow-y-auto bg-slate-50 px-5 py-5 lg:h-[85vh]">
        <div className="flex h-full min-h-0 min-w-max flex-col gap-5">
          <div className="flex flex-wrap items-center gap-6 text-sm font-semibold uppercase tracking-[0.16em] text-slate-500">
            <span className="text-slate-700">Available {availableTechniqueIdsWithTests.length}</span>
            <span className="text-amber-700">Tested {testedTechniqueIds.size}</span>
            <span className="text-emerald-700">Covered {coveredTechniqueIds.size}</span>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="flex rounded-full border border-slate-200 bg-white p-1">
              <button
                type="button"
                onClick={() => onViewModeChange("mapped")}
                className={clsx(
                  "rounded-full px-4 py-2 text-sm font-semibold uppercase tracking-[0.14em] transition",
                  viewMode === "mapped"
                    ? "border border-sky-300 bg-sky-50 text-sky-700"
                    : "text-slate-600 hover:bg-slate-50"
                )}
              >
                Mapped View
              </button>
              <button
                type="button"
                onClick={() => onViewModeChange("all")}
                className={clsx(
                  "rounded-full px-4 py-2 text-sm font-semibold uppercase tracking-[0.14em] transition",
                  viewMode === "all"
                    ? "border border-sky-300 bg-sky-50 text-sky-700"
                    : "text-slate-600 hover:bg-slate-50"
                )}
              >
                All Atomic Tests
              </button>
            </div>

            <input
              type="search"
              value={searchQuery}
              onChange={(event) => onSearchQueryChange(event.target.value)}
              placeholder="Search technique ID or test name"
              className="min-w-[280px] flex-1 rounded-full border border-slate-200 bg-white px-4 py-2.5 text-base text-slate-700 outline-none transition placeholder:text-slate-400 focus:border-sky-300 focus:ring-2 focus:ring-sky-100"
            />
            <button
              type="button"
              onClick={() => setShowAllTechniques((current) => !current)}
              className={clsx(
                "rounded-full border px-4 py-2 text-sm font-semibold uppercase tracking-[0.14em] transition",
                showAllTechniques
                  ? "border-slate-300 bg-slate-100 text-slate-700 hover:bg-slate-200"
                  : "border-sky-300 bg-sky-50 text-sky-700 hover:bg-sky-100"
              )}
            >
              {showAllTechniques ? "Available Only" : "Show All"}
            </button>
          </div>

          {statusMessage ? (
            <div className="w-fit rounded-2xl border border-amber-200 bg-amber-50 px-3 py-3 text-sm text-amber-900">
              {statusMessage}
            </div>
          ) : null}

          {viewMode === "mapped" ? (
            <div className="flex min-h-0 min-w-max gap-6 pb-3 pr-4">
              {categories.map((category) => {
                const testedCount = category.techniques.filter((technique) =>
                  testedTechniqueIds.has(technique.id)
                ).length;
                const coveredCount = category.techniques.filter((technique) =>
                  coveredTechniqueIds.has(technique.id)
                ).length;
                const visibleTechniques = category.techniques.filter((technique) => {
                  if (!shouldShowTechnique(technique.hasAtomicTests)) {
                    return false;
                  }

                  if (activeAtomicFilterTacticId === category.id) {
                    return technique.hasAtomicTests;
                  }

                  return true;
                });
                const isAtomicFilterActive = activeAtomicFilterTacticId === category.id;

                return (
                  <section
                    key={category.id}
                    className="flex h-[72vh] min-h-0 w-[360px] shrink-0 flex-col rounded-[28px] border border-slate-200 bg-white/95 px-2 shadow-sm"
                  >
                    <div className="sticky top-0 z-20 rounded-t-[28px] bg-white/95 px-5 pb-4 pt-5 backdrop-blur-sm">
                      <div className="flex items-start justify-between gap-4">
                        <div>
                          <h3 className="text-lg font-semibold text-sky-700">
                            {category.name}
                          </h3>
                          <p className="mt-2 text-sm text-slate-500">
                            {category.techniques.length} mapped techniques
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => toggleAtomicFilterForTactic(category.id)}
                          className={clsx(
                            "rounded-full px-3 py-1.5 text-sm font-semibold uppercase tracking-[0.14em] transition",
                            isAtomicFilterActive
                              ? "bg-sky-100 text-sky-700 ring-1 ring-sky-200"
                              : "bg-slate-100 text-slate-600 hover:bg-slate-200"
                          )}
                          title="Show only techniques in this tactic that have atomic tests"
                        >
                          {category.availableTechniqueCount} available
                        </button>
                      </div>

                      <div className="mt-4 flex items-center gap-4 text-sm uppercase tracking-[0.12em]">
                        <span className="text-slate-500">{category.availableTechniqueCount} available</span>
                        <span className="text-amber-700">{testedCount} tested</span>
                        <span className="text-emerald-700">{coveredCount} covered</span>
                        {isAtomicFilterActive ? (
                          <button
                            type="button"
                            onClick={() => setActiveAtomicFilterTacticId(null)}
                            className="text-slate-500 transition hover:text-slate-900"
                          >
                            show all
                          </button>
                        ) : null}
                      </div>
                    </div>

                    <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-4 pb-5 pt-2">
                      {visibleTechniques.length > 0 ? (
                        visibleTechniques.map((technique) =>
                          renderTechniqueRow({
                            tacticLabel: category.name,
                            techniqueId: technique.id,
                            techniqueName: technique.name,
                            tests: technique.atomicApiTests
                          })
                        )
                      ) : (
                        <div className="rounded-2xl border border-dashed border-slate-200 px-4 py-6 text-sm text-slate-500">
                          No atomic tests are mapped to this tactic yet.
                        </div>
                      )}
                    </div>
                  </section>
                );
              })}
            </div>
          ) : (
            <div className="flex min-h-0 min-w-full flex-col rounded-[28px] border border-slate-200 bg-white/95 px-5 pb-3 shadow-sm">
              <div className="sticky top-0 z-20 bg-white/95 pb-4 pt-5 backdrop-blur-sm">
                <div className="flex items-center justify-between gap-4 border-b border-slate-200 pb-3">
                  <h3 className="text-lg font-semibold text-sky-700">
                    All Atomic Tests
                  </h3>
                  <p className="text-sm uppercase tracking-[0.14em] text-slate-500">
                    {displayedTechniqueIds.length} techniques
                  </p>
                </div>
              </div>

              <div className="min-h-0 flex-1 space-y-4 overflow-y-auto py-2 pr-1">
                {displayedTechniqueIds.length === 0 ? (
                  <div className="rounded-2xl border border-dashed border-slate-200 px-4 py-6 text-sm text-slate-500">
                    No atomic techniques match the current search.
                  </div>
                ) : null}

                {displayedTechniqueIds.map((techniqueId) =>
                  renderTechniqueRow({
                    tacticLabel: "All Atomic Tests",
                    techniqueId,
                    techniqueName: techniqueNameLookup[techniqueId] ?? "Atomic technique",
                    tests: techniqueLookup[techniqueId]?.atomicApiTests ?? []
                  })
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </PanelShell>
  );
}
