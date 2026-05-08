import { PropsWithChildren } from "react";
import clsx from "clsx";

type PanelShellProps = PropsWithChildren<{
  bodyClassName?: string;
  className?: string;
  eyebrowClassName?: string;
  headerClassName?: string;
  title: string;
  titleClassName?: string;
  eyebrow?: string;
  trailing?: React.ReactNode;
}>;

export function PanelShell({
  bodyClassName,
  className,
  eyebrowClassName,
  headerClassName,
  title,
  titleClassName,
  eyebrow,
  trailing,
  children
}: PanelShellProps) {
  return (
    <section className={clsx("panel flex min-h-0 flex-col", className)}>
      <div
        className={clsx(
          "flex items-start justify-between gap-4 border-b border-slate-200/70 px-6 py-5",
          headerClassName
        )}
      >
        <div>
          {eyebrow ? (
            <p
              className={clsx(
                "text-[11px] font-semibold uppercase tracking-[0.26em] text-slate-400",
                eyebrowClassName
              )}
            >
              {eyebrow}
            </p>
          ) : null}
          <h2
            className={clsx(
              "mt-2 text-xl font-semibold tracking-tight text-slate-950",
              titleClassName
            )}
          >
            {title}
          </h2>
        </div>
        {trailing}
      </div>
      <div className={clsx("min-h-0 flex-1", bodyClassName)}>{children}</div>
    </section>
  );
}
