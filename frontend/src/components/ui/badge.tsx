import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";

type BadgeVariant = "default" | "critical" | "high" | "medium" | "low" | "outline" | "verified";

const VARIANT_STYLES: Record<BadgeVariant, string> = {
  default: "bg-zinc-800 text-zinc-200 border-zinc-700",
  critical: "bg-rose-950/80 text-rose-200 border-rose-700/80",
  high: "bg-amber-950/80 text-amber-200 border-amber-700/80",
  medium: "bg-sky-950/80 text-sky-200 border-sky-700/80",
  low: "bg-zinc-900 text-zinc-300 border-zinc-700",
  outline: "bg-transparent text-zinc-300 border-zinc-700",
  verified: "bg-emerald-950/80 text-emerald-200 border-emerald-700/80",
};

interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
}

export function Badge({ className, variant = "default", ...props }: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium tracking-tight",
        VARIANT_STYLES[variant],
        className,
      )}
      {...props}
    />
  );
}
