// Thin API client: attaches the access token, transparently refreshes it once
// on TOKEN_EXPIRED, and turns the API's error envelope into ApiError.

export const API_URL = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080").replace(/\/$/, "") + "/api/v1";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details?: unknown,
  ) {
    super(message);
  }
}

type Tokens = { access: string; refresh: string };
const KEY = "umgmt.tokens";

// Tokens live in sessionStorage (cleared when the tab closes). A production
// deployment would keep the refresh token in an httpOnly cookie via a BFF;
// see docs/DESIGN.md.
export const tokenStore = {
  get(): Tokens | null {
    if (typeof window === "undefined") return null;
    try {
      return JSON.parse(sessionStorage.getItem(KEY) || "null");
    } catch {
      return null;
    }
  },
  set(t: Tokens) {
    sessionStorage.setItem(KEY, JSON.stringify(t));
  },
  clear() {
    sessionStorage.removeItem(KEY);
  },
};

let refreshing: Promise<boolean> | null = null;

async function refresh(): Promise<boolean> {
  const t = tokenStore.get();
  if (!t) return false;
  refreshing ??= (async () => {
    try {
      const r = await fetch(`${API_URL}/auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: t.refresh }),
      });
      if (!r.ok) return false;
      const d = (await r.json()).data;
      tokenStore.set({ access: d.access_token, refresh: d.refresh_token });
      return true;
    } finally {
      setTimeout(() => (refreshing = null), 0);
    }
  })();
  return refreshing;
}

export type RequestOpts = {
  method?: string;
  body?: unknown;
  headers?: Record<string, string>;
  raw?: boolean; // return the Response (e.g. CSV download)
  form?: FormData;
};

export async function api<T = any>(path: string, opts: RequestOpts = {}, retried = false): Promise<T> {
  const t = tokenStore.get();
  const headers: Record<string, string> = { ...(opts.headers || {}) };
  if (t) headers.Authorization = `Bearer ${t.access}`;
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(API_URL + path, {
    method: opts.method || "GET",
    headers,
    body: opts.form ?? (opts.body !== undefined ? JSON.stringify(opts.body) : undefined),
  });
  if (opts.raw && res.ok) return res as unknown as T;
  if (res.status === 204) return undefined as T;
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = json.error || {};
    if (res.status === 401 && e.code === "TOKEN_EXPIRED" && !retried && (await refresh())) {
      return api<T>(path, opts, true);
    }
    if (res.status === 401 && typeof window !== "undefined" && !path.startsWith("/auth/")) {
      tokenStore.clear();
      window.location.href = "/login?expired=1";
    }
    throw new ApiError(res.status, e.code || "ERROR", e.message || res.statusText, e.details);
  }
  if (res.headers.get("ETag")) (json as any).__etag = res.headers.get("ETag");
  return json as T;
}

/** Human-friendly description of an error, including field details. */
export function describe(err: unknown): string {
  if (err instanceof ApiError) {
    const d = err.details as any;
    if (Array.isArray(d) && d.length) return d.map((f: any) => `${f.field} ${f.message}`).join("; ");
    if (d?.password) return `Password ${d.password.join(", ")}.`;
    if (d?.missing_permissions) return `${err.message} (needs ${d.missing_permissions.join(", ")})`;
    return err.message;
  }
  return "Could not reach the server. Check that the API is running.";
}

export async function download(path: string, filename: string) {
  const res: Response = await api(path, { raw: true });
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}
