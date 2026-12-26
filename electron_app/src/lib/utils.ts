import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { IpcError } from "@/types/zkc";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return "Không rõ";
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(2)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

export function formatMb(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return "?";
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatNumber(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return "0";
  return n.toLocaleString("vi-VN");
}

export function formatDateTime(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms) || ms <= 0) return "—";
  try {
    return new Date(ms).toLocaleString("vi-VN", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return String(ms);
  }
}

export function formatShortDate(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms) || ms <= 0) return "—";
  try {
    return new Date(ms).toLocaleDateString("vi-VN", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    });
  } catch {
    return String(ms);
  }
}

export function formatDurationSeconds(sec: number | null | undefined): string {
  if (sec == null || !Number.isFinite(sec) || sec < 0) return "0s";
  const s = Math.floor(sec);
  const m = Math.floor(s / 60);
  const rem = s % 60;
  return m > 0 ? `${m}p ${rem}s` : `${rem}s`;
}

export function formatIpcError(
  err: IpcError | string | null | undefined,
  fallback = "Đã xảy ra lỗi không xác định"
): string {
  if (!err) return fallback;
  if (typeof err === "string") return err;
  const parts = [err.message || fallback];
  if (err.code) parts[0] = `[${err.code}] ${parts[0]}`;
  if (err.detail && err.detail !== err.message) parts.push(err.detail);
  return parts.join(" — ");
}

export function formatPlatform(platform: string | undefined): string {
  if (!platform) return "Không rõ";
  if (platform === "darwin") return "macOS (darwin)";
  if (platform === "win32") return "Windows (win32)";
  if (platform === "linux") return "Linux (linux)";
  return platform;
}

export function isWindowsPlatform(): boolean {
  if (typeof window === "undefined") return false;
  if (window.zkc?.platform) return window.zkc.platform === "win32";
  return /Win/i.test(navigator.platform || navigator.userAgent);
}

export function getOpenFolderLabel(): string {
  if (typeof window !== "undefined") {
    if (window.zkc?.platform === "win32") return "Mở trong Explorer";
    if (window.zkc?.platform === "darwin") return "Mở trong Finder";
  }
  return isWindowsPlatform() ? "Mở trong Explorer" : "Mở thư mục";
}

export function nowTimeLabel(): string {
  return new Date().toTimeString().slice(0, 8);
}

export function readStoredDkeys(): Record<string, string> {
  const out: Record<string, string> = {};
  try {
    for (let i = 0; i < window.localStorage.length; i += 1) {
      const k = window.localStorage.key(i);
      if (k && k.startsWith("zkc:dkey:")) {
        const accountId = k.slice("zkc:dkey:".length);
        const val = window.localStorage.getItem(k);
        if (accountId && val) out[accountId] = val;
      }
    }
  } catch {
    // ignore storage restrictions
  }
  return out;
}

export function writeStoredDkey(accountId: string, dkey: string): void {
  try {
    const key = `zkc:dkey:${accountId}`;
    const trimmed = dkey.trim();
    if (trimmed) {
      window.localStorage.setItem(key, trimmed);
    } else {
      window.localStorage.removeItem(key);
    }
  } catch {
    // ignore storage restrictions
  }
}

export async function copyToClipboard(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const prev = document.activeElement as HTMLElement | null;
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.cssText = "position:fixed;inset-block-start:0;opacity:0;pointer-events:none;";
    document.body.append(area);
    area.select();
    try {
      return document.execCommand("copy");
    } catch {
      return false;
    } finally {
      area.remove();
      prev?.focus?.({ preventScroll: true });
    }
  }
}
