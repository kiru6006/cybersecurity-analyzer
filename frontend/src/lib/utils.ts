import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export function formatSlug(slug: string): string {
  return slug.replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
