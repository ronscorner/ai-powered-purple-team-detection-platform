"use client";

import clsx from "clsx";

import { PanelShell } from "@/components/panel-shell";
import { DetectionResult } from "@/lib/types";

type DetectionResultsPanelProps = {
  detectionResults: DetectionResult[];
};

const statusClassNames: Record<DetectionResult["status"], string> = {
  Detected: "border-emerald-200 bg-emerald-50 text-emerald-700",
  Investigating: "border-amber-200 bg-amber-50 text-amber-700",
  Missed: "border-rose-200 bg-rose-50 text-rose-700"
};

export function DetectionResultsPanel({ detectionResults }: DetectionResultsPanelProps) {
  return (
    <PanelShell
      title="Detection Results"
      eyebrow="Coverage Review"
      className="overflow-hidden"
      trailing={<span className="text-xs text-slate-500">{detectionResults.length} analytics</span>}
    >
      <div className="space-y-3 p-4">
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
    </PanelShell>
  );
}
