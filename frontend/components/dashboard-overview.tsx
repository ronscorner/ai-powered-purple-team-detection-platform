"use client";

import { useMemo, useState } from "react";

import { MappedAttackCategory } from "@/lib/types";

type DashboardOverviewProps = {
  activeCategoryId: null | string;
  categories: MappedAttackCategory[];
  coveredTechniqueIds: ReadonlySet<string>;
  coveredTechniqueCount: number;
  testedTechniqueIds: ReadonlySet<string>;
  testedTechniqueCount: number;
  totalAtomics: number;
  totalTechniques: number;
  onCategorySelect: (categoryId: null | string) => void;
};

type LayerTone = "slate" | "amber" | "emerald" | "cyan";

type CoverageSlice = {
  color: string;
  count: number;
  id: string;
  label: string;
};

function formatPercent(value: number, total: number) {
  if (total <= 0) {
    return 0;
  }

  return Math.round((value / total) * 100);
}

function polarToCartesian(cx: number, cy: number, radius: number, angle: number) {
  const radians = ((angle - 90) * Math.PI) / 180;

  return {
    x: cx + radius * Math.cos(radians),
    y: cy + radius * Math.sin(radians)
  };
}

function describeArc(cx: number, cy: number, radius: number, startAngle: number, endAngle: number) {
  const start = polarToCartesian(cx, cy, radius, endAngle);
  const end = polarToCartesian(cx, cy, radius, startAngle);
  const largeArcFlag = endAngle - startAngle <= 180 ? "0" : "1";

  return `M ${start.x} ${start.y} A ${radius} ${radius} 0 ${largeArcFlag} 0 ${end.x} ${end.y}`;
}

function getToneClasses(tone: LayerTone) {
  switch (tone) {
    case "amber":
      return {
        badge: "bg-amber-50 text-amber-700 ring-amber-100",
        dot: "bg-amber-500",
        bar: "bg-amber-400"
      };
    case "emerald":
      return {
        badge: "bg-emerald-50 text-emerald-700 ring-emerald-100",
        dot: "bg-emerald-500",
        bar: "bg-emerald-500"
      };
    case "cyan":
      return {
        badge: "bg-cyan-50 text-cyan-700 ring-cyan-100",
        dot: "bg-cyan-500",
        bar: "bg-cyan-500"
      };
    default:
      return {
        badge: "bg-slate-100 text-slate-600 ring-slate-200",
        dot: "bg-slate-400",
        bar: "bg-slate-400"
      };
  }
}

function MetricCard({
  helper,
  label,
  tone,
  value
}: {
  helper: string;
  label: string;
  tone: LayerTone;
  value: number;
}) {
  const toneClasses = getToneClasses(tone);

  return (
    <div className="rounded-[24px] border border-slate-200/80 bg-white p-5 shadow-sm transition hover:-translate-y-0.5 hover:shadow-[0_12px_28px_rgba(15,23,42,0.07)]">
      <div className="flex items-center justify-between gap-4">
        <span
          className={`inline-flex rounded-full px-3 py-1 text-[11px] font-semibold uppercase tracking-[0.18em] ring-1 ${toneClasses.badge}`}
        >
          {label}
        </span>
        <span className={`h-2.5 w-2.5 rounded-full ${toneClasses.dot}`} />
      </div>
      <div className="mt-6 text-4xl font-bold tracking-tight text-slate-950">{value}</div>
      <div className="mt-2 text-sm text-slate-500">{helper}</div>
    </div>
  );
}

function LayerRow({
  count,
  label,
  percent,
  tone
}: {
  count: number;
  label: string;
  percent: number;
  tone: LayerTone;
}) {
  const toneClasses = getToneClasses(tone);

  return (
    <div className="rounded-[22px] border border-slate-200/80 bg-white p-4">
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <span className={`h-2.5 w-2.5 rounded-full ${toneClasses.dot}`} />
          <div>
            <div className="text-sm font-semibold text-slate-900">{label}</div>
            <div className="text-xs text-slate-500">{count} techniques</div>
          </div>
        </div>
        <div className="text-right">
          <div className="text-lg font-bold text-slate-950">{percent}%</div>
          <div className="text-xs text-slate-500">of total map</div>
        </div>
      </div>
      <div className="mt-4 h-2.5 rounded-full bg-slate-100">
        <div
          className={`h-2.5 rounded-full ${toneClasses.bar}`}
          style={{ width: `${Math.max(percent, count > 0 ? 8 : 0)}%` }}
        />
      </div>
    </div>
  );
}

function CoverageDonut({
  coveragePercent,
  slices
}: {
  coveragePercent: number;
  slices: CoverageSlice[];
}) {
  const total = Math.max(
    slices.reduce((sum, slice) => sum + slice.count, 0),
    1
  );
  let currentAngle = 0;

  return (
    <div className="relative flex h-56 w-56 items-center justify-center">
      <svg viewBox="0 0 220 220" className="h-56 w-56 -rotate-90">
        <circle cx="110" cy="110" r="72" fill="none" stroke="#e9eef5" strokeWidth="22" />
        {slices.map((slice) => {
          const sweep = (slice.count / total) * 360;
          const path = describeArc(110, 110, 72, currentAngle, currentAngle + sweep);
          currentAngle += sweep;

          return (
            <path
              key={slice.id}
              d={path}
              fill="none"
              stroke={slice.color}
              strokeLinecap="round"
              strokeWidth="22"
            />
          );
        })}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="text-4xl font-bold tracking-tight text-slate-950">{coveragePercent}%</div>
        <div className="mt-1 text-[11px] font-semibold uppercase tracking-[0.22em] text-slate-400">
          Covered
        </div>
      </div>
    </div>
  );
}

export function DashboardOverview({
  activeCategoryId,
  categories,
  coveredTechniqueIds,
  coveredTechniqueCount,
  testedTechniqueIds,
  testedTechniqueCount,
  totalAtomics,
  totalTechniques,
  onCategorySelect
}: DashboardOverviewProps) {
  const [hoveredCategoryId, setHoveredCategoryId] = useState<null | string>(null);
  const coveragePercent = formatPercent(coveredTechniqueCount, totalTechniques);
  const testedOnlyTechniqueCount = Math.max(testedTechniqueCount - coveredTechniqueCount, 0);
  const testedPercent = formatPercent(testedTechniqueCount, totalTechniques);
  const untestedTechniqueCount = Math.max(totalTechniques - testedTechniqueCount, 0);
  const availableTechniqueCount = totalTechniques;

  const categoryLayers = useMemo(
    () =>
      categories
        .map((category) => {
          const techniqueIds = category.techniques.map((technique) => technique.id);
          const tested = techniqueIds.filter((techniqueId) => testedTechniqueIds.has(techniqueId)).length;
          const covered = techniqueIds.filter((techniqueId) => coveredTechniqueIds.has(techniqueId)).length;

          return {
            atomics: category.totalAtomicTestCount,
            available: category.availableTechniqueCount,
            covered,
            id: category.id,
            label: category.name,
            tested,
            totalTechniques: category.totalTechniqueCount
          };
        })
        .filter((category) => category.totalTechniques > 0),
    [categories, coveredTechniqueIds, testedTechniqueIds]
  );

  const hoveredCategory =
    categoryLayers.find((category) => category.id === hoveredCategoryId) ??
    categoryLayers.find((category) => category.id === activeCategoryId) ??
    null;

  const coverageSlices: CoverageSlice[] = [
    {
      color: "#10b981",
      count: coveredTechniqueCount,
      id: "covered",
      label: "Covered"
    },
    {
      color: "#f59e0b",
      count: testedOnlyTechniqueCount,
      id: "tested",
      label: "Tested"
    },
    {
      color: "#94a3b8",
      count: untestedTechniqueCount,
      id: "untested",
      label: "Not tested"
    }
  ];

  return (
    <section className="space-y-6">
      <div className="grid gap-6 xl:grid-cols-[1.28fr_0.92fr]">
        <div className="panel overflow-hidden p-8 lg:p-10">
          <div className="max-w-3xl">
            <span className="inline-flex rounded-full bg-sky-50 px-3 py-1 text-[11px] font-semibold uppercase tracking-[0.26em] text-sky-700 ring-1 ring-sky-100">
              MITRE Mapping Coverage
            </span>
            <h1 className="mt-5 max-w-2xl text-3xl font-semibold leading-tight text-slate-950 lg:text-4xl">
              AI-Assisted Detection Engineering Platform
            </h1>
            <p className="mt-2 max-w-2xl text-sm text-slate-500">
              Simulate adversary behavior, analyze telemetry, and generate detection logic aligned
              to MITRE ATT&CK.
            </p>

            <div className="mt-8 flex flex-wrap gap-3 text-sm">
              <span className="rounded-full bg-slate-100 px-3 py-1.5 text-slate-700">
                Total Techniques {availableTechniqueCount}
              </span>
              <span className="rounded-full bg-amber-50 px-3 py-1.5 text-amber-700">
                Tested {testedTechniqueCount}
              </span>
              <span className="rounded-full bg-emerald-50 px-3 py-1.5 text-emerald-700">
                Covered {coveredTechniqueCount}
              </span>
              <span className="rounded-full bg-cyan-50 px-3 py-1.5 text-cyan-700">
                Coverage {coveragePercent}%
              </span>
            </div>
          </div>
        </div>

        <div className="panel p-6 lg:p-7">
          <div className="flex items-end justify-between gap-4">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-[0.26em] text-slate-400">
                Top Stats
              </p>
              <h2 className="mt-2 text-xl font-semibold text-slate-950">Current layer counts</h2>
            </div>
            <div className="rounded-full bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-600">
              Auto-updating
            </div>
          </div>

          <div className="mt-5 grid gap-4 sm:grid-cols-2">
            <MetricCard
              label="Available"
              value={availableTechniqueCount}
              helper={`${totalAtomics} atomic tests overlaid on the matrix`}
              tone="slate"
            />
            <MetricCard
              label="Tested"
              value={testedTechniqueCount}
              helper="Techniques executed by the user"
              tone="amber"
            />
            <MetricCard
              label="Covered"
              value={coveredTechniqueCount}
              helper="Techniques with generated queries"
              tone="emerald"
            />
            <MetricCard
              label="Coverage %"
              value={coveragePercent}
              helper="Covered techniques over total mapped"
              tone="cyan"
            />
          </div>
        </div>
      </div>

      <div className="grid gap-6 xl:grid-cols-[0.92fr_1.08fr]">
        <div className="panel p-6 lg:p-7">
          <div className="flex items-end justify-between gap-4">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-[0.26em] text-slate-400">
                MITRE Layers
              </p>
              <h2 className="mt-2 text-xl font-semibold text-slate-950">
                Available, tested, and covered
              </h2>
            </div>
            <div className="rounded-full bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-600">
              Layered view
            </div>
          </div>

          <div className="mt-6 space-y-4">
            <LayerRow
              label="Available Techniques"
              count={availableTechniqueCount}
              percent={100}
              tone="slate"
            />
            <LayerRow
              label="Tested Techniques"
              count={testedTechniqueCount}
              percent={testedPercent}
              tone="amber"
            />
            <LayerRow
              label="Covered Techniques"
              count={coveredTechniqueCount}
              percent={coveragePercent}
              tone="emerald"
            />
          </div>

          <div className="mt-5 rounded-[24px] border border-slate-200/80 bg-slate-50 p-5">
            <div className="text-sm font-semibold text-slate-900">Remaining Untested Techniques</div>
            <div className="mt-2 text-3xl font-bold tracking-tight text-slate-950">
              {untestedTechniqueCount}
            </div>
            <div className="mt-1 text-sm text-slate-500">
              Techniques still available in the atomic dataset but not executed yet.
            </div>
          </div>
        </div>

        <div className="panel p-6 lg:p-7">
          <div className="flex items-end justify-between gap-4">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-[0.26em] text-slate-400">
                Category Coverage
              </p>
              <h2 className="mt-2 text-xl font-semibold text-slate-950">
                Compact coverage visualization
              </h2>
            </div>
            <div className="rounded-full bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-600">
              {categoryLayers.length} categories
            </div>
          </div>

          <div className="mt-6 grid gap-6 lg:grid-cols-[260px_1fr]">
            <div className="flex flex-col items-center justify-center">
              <CoverageDonut coveragePercent={coveragePercent} slices={coverageSlices} />

              <div className="mt-5 grid w-full gap-2">
                {coverageSlices.map((slice) => (
                  <div
                    key={slice.id}
                    className="flex items-center justify-between rounded-full bg-slate-50 px-3 py-2 text-sm"
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: slice.color }}
                      />
                      <span className="text-slate-700">{slice.label}</span>
                    </div>
                    <span className="font-semibold text-slate-950">{slice.count}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="space-y-4">
              <div className="rounded-[24px] border border-slate-200/80 bg-slate-50/90 p-4">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="text-sm font-semibold text-slate-900">
                      {hoveredCategory ? hoveredCategory.label : "Hover or click a category"}
                    </div>
                    <div className="mt-1 text-xs text-slate-500">
                      {hoveredCategory
                        ? `${hoveredCategory.available} techniques with atomic tests in this tactic`
                        : "Category details appear here"}
                    </div>
                  </div>
                  {hoveredCategory ? (
                    <div className="rounded-full bg-white px-3 py-1.5 text-xs font-medium text-slate-600 ring-1 ring-slate-200">
                      {formatPercent(hoveredCategory.available, totalTechniques)}% of matrix
                    </div>
                  ) : null}
                </div>

                {hoveredCategory ? (
                  <div className="mt-4 grid gap-3 sm:grid-cols-4">
                    <div className="rounded-[18px] bg-white px-3 py-3 ring-1 ring-slate-200">
                      <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-slate-400">
                        Available
                      </div>
                      <div className="mt-2 text-xl font-bold text-slate-950">{hoveredCategory.available}</div>
                    </div>
                    <div className="rounded-[18px] bg-white px-3 py-3 ring-1 ring-slate-200">
                      <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-amber-700">
                        Atomic Tests
                      </div>
                      <div className="mt-2 text-xl font-bold text-slate-950">{hoveredCategory.atomics}</div>
                    </div>
                    <div className="rounded-[18px] bg-white px-3 py-3 ring-1 ring-slate-200">
                      <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-slate-400">
                        Total in tactic
                      </div>
                      <div className="mt-2 text-xl font-bold text-slate-950">
                        {hoveredCategory.totalTechniques}
                      </div>
                    </div>
                    <div className="rounded-[18px] bg-white px-3 py-3 ring-1 ring-slate-200">
                      <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-cyan-700">
                        Filter
                      </div>
                      <div className="mt-2 text-sm font-medium text-slate-700">
                        {activeCategoryId === hoveredCategory.id ? "Active" : "Click below"}
                      </div>
                    </div>
                  </div>
                ) : null}
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onCategorySelect(null)}
                  className={`rounded-full px-3 py-2 text-xs font-semibold uppercase tracking-[0.16em] transition ${
                    activeCategoryId === null
                      ? "bg-slate-900 text-white"
                      : "bg-slate-100 text-slate-600 hover:bg-slate-200"
                  }`}
                >
                  Show all
                </button>
                {categoryLayers.map((category) => (
                  <button
                    key={category.id}
                    type="button"
                    onClick={() =>
                      onCategorySelect(activeCategoryId === category.id ? null : category.id)
                    }
                    onMouseEnter={() => setHoveredCategoryId(category.id)}
                    onMouseLeave={() => setHoveredCategoryId(null)}
                    className={`rounded-full px-3 py-2 text-xs font-semibold uppercase tracking-[0.16em] transition ${
                      activeCategoryId === category.id
                        ? "bg-cyan-100 text-cyan-700 ring-1 ring-cyan-200"
                        : "bg-white text-slate-600 ring-1 ring-slate-200 hover:bg-slate-50"
                    }`}
                    title={`${category.label} - ${category.available} techniques with tests`}
                  >
                    {category.label} - {category.available}
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
