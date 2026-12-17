import { ReactNode, useCallback, useEffect, useState } from "react";
import { ApiError } from "./api";

export function useLoad<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const reload = useCallback(() => {
    setLoading(true);
    fn().then((d) => { setData(d); setError(null); }).catch((e) => setError(errText(e))).finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(reload, [reload]);
  return { data, error, loading, reload };
}

export function errText(e: unknown): string {
  if (e instanceof ApiError) {
    const b = e.body || {};
    const extra = b.missing_fields || b.missing || b.unanswered;
    return `${b.title || "error"}${b.detail ? `: ${b.detail}` : ""}${extra ? ` (${JSON.stringify(extra)})` : ""}`;
  }
  return String(e);
}

export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true); setError(null);
    try { return await fn(); } catch (e) { setError(errText(e)); return undefined; } finally { setBusy(false); }
  };
  return { busy, error, run, setError };
}

export const Err = ({ msg }: { msg: string | null | undefined }) => (msg ? <div className="error" role="alert">{msg}</div> : null);

export function Table<T extends Record<string, any>>({ rows, cols, empty = "Nothing here yet." }:
  { rows: T[] | null | undefined; cols: [string, (r: T) => ReactNode][]; empty?: string }) {
  if (!rows) return <p className="muted">Loading…</p>;
  if (!rows.length) return <p className="muted">{empty}</p>;
  return (
    <table>
      <thead><tr>{cols.map(([h]) => <th key={h}>{h}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i}>{cols.map(([h, f]) => <td key={h}>{f(r)}</td>)}</tr>)}</tbody>
    </table>
  );
}

export const fmt = (d?: string | null) => (d ? new Date(d).toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" }) : "—");
export const fmtDate = (d?: string | null) => (d ? new Date(d).toLocaleDateString("en-IN", { dateStyle: "medium" }) : "—");

export function Badge({ v, label }: { v: string | null | undefined; label?: string }) {
  const good = ["granted", "fulfilled", "completed", "sent", "approved", "active", "verified", "report_filed", "closed", "done", "valid", "passed", "not_required", "ok"];
  const warn = ["pending", "in_progress", "awaiting_processor", "triage", "contained", "draft", "running", "awaiting_notice", "on_hold", "onboarding", "partially_fulfilled", "partially_completed", "intimated", "expiring", "drill", "open", "evidence_ready", "awaiting_requester", "due_soon"];
  const cls = v && good.includes(v) ? "good" : v && warn.includes(v) ? "warn" : v ? "bad" : "";
  return <span className={`badge ${cls}`}>{label ?? v ?? "none"}</span>;
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label><span>{label}</span>{children}</label>;
}

export function download(name: string, content: string | Blob, type = "application/json") {
  const blob = content instanceof Blob ? content : new Blob([content], { type });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
}
