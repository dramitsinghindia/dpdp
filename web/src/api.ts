export class ApiError extends Error {
  constructor(public status: number, public body: any) {
    super(body?.detail || body?.title || `HTTP ${status}`);
  }
}

const KEY = "dpdp.console.token";
export const consoleToken = {
  get: () => sessionStorage.getItem(KEY),
  set: (t: string) => sessionStorage.setItem(KEY, t),
  clear: () => sessionStorage.removeItem(KEY),
};

export async function call<T = any>(method: string, path: string, body?: unknown, token?: string | null): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const t = token === undefined ? consoleToken.get() : token;
  if (t) headers.Authorization = `Bearer ${t}`;
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("json") ? await res.json() : await res.blob();
  if (!res.ok) throw new ApiError(res.status, data);
  return data as T;
}

export const api = {
  get: <T = any>(p: string, token?: string | null) => call<T>("GET", p, undefined, token),
  post: <T = any>(p: string, b?: unknown, token?: string | null) => call<T>("POST", p, b ?? {}, token),
  patch: <T = any>(p: string, b?: unknown) => call<T>("PATCH", p, b ?? {}),
  put: <T = any>(p: string, b?: unknown) => call<T>("PUT", p, b ?? {}),
};

export function qs(o: Record<string, string | number | boolean | undefined | null>) {
  const p = new URLSearchParams();
  Object.entries(o).forEach(([k, v]) => v !== undefined && v !== null && v !== "" && p.set(k, String(v)));
  const s = p.toString();
  return s ? `?${s}` : "";
}
