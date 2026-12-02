"use client";

import { forwardRef, useEffect, useRef, useState } from "react";

// ---------------------------------------------------------------------------
// Buttons & inputs
// ---------------------------------------------------------------------------

type BtnProps = React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "quiet" | "danger"; busy?: boolean };

export function Button({ variant = "quiet", busy, className = "", children, disabled, ...rest }: BtnProps) {
  const base = "inline-flex items-center gap-2 rounded-md px-3.5 h-9 text-sm font-semibold disabled:opacity-50 disabled:cursor-not-allowed";
  const look = {
    primary: "bg-cobalt text-white hover:bg-cobalt-deep",
    quiet: "bg-surface text-ink border border-line hover:border-muted",
    danger: "bg-surface text-danger border border-line hover:border-danger",
  }[variant];
  return (
    <button className={`${base} ${look} ${className}`} disabled={disabled || busy} {...rest}>
      {busy ? "Working…" : children}
    </button>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="block text-sm font-semibold mb-1.5">{label}</span>
      {children}
      {hint && <span className="block text-xs text-muted mt-1">{hint}</span>}
    </label>
  );
}

export const Input = forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(function Input(
  { className = "", ...rest },
  ref,
) {
  return (
    <input
      ref={ref}
      className={`w-full h-10 rounded-md border border-line bg-surface px-3 text-base placeholder:text-muted/70 focus:border-cobalt focus:outline-none ${className}`}
      {...rest}
    />
  );
});

export function Select({ className = "", ...rest }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return <select className={`h-10 rounded-md border border-line bg-surface px-2.5 text-sm ${className}`} {...rest} />;
}

export function Alert({ tone = "danger", children }: { tone?: "danger" | "ok" | "warn"; children: React.ReactNode }) {
  if (!children) return null;
  const look = { danger: "bg-danger-soft text-danger", ok: "bg-ok-soft text-ok", warn: "bg-warn-soft text-warn" }[tone];
  return (
    <p role={tone === "danger" ? "alert" : "status"} className={`rounded-md px-3 py-2 text-sm ${look}`}>
      {children}
    </p>
  );
}

export function Tag({ tone = "neutral", children }: { tone?: "neutral" | "ok" | "danger" | "warn" | "cobalt"; children: React.ReactNode }) {
  const look = {
    neutral: "bg-canvas text-muted",
    ok: "bg-ok-soft text-ok",
    danger: "bg-danger-soft text-danger",
    warn: "bg-warn-soft text-warn",
    cobalt: "bg-cobalt-soft text-cobalt",
  }[tone];
  return <span className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-semibold ${look}`}>{children}</span>;
}

// ---------------------------------------------------------------------------
// Page scaffolding
// ---------------------------------------------------------------------------

export function PageHeader({ title, intro, actions }: { title: string; intro?: string; actions?: React.ReactNode }) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-4 mb-8">
      <div className="max-w-2xl">
        <h1 className="text-xl font-bold tracking-tight">{title}</h1>
        {intro && <p className="text-muted mt-1.5 leading-relaxed">{intro}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </header>
  );
}

export function Table({ head, children, empty }: { head: React.ReactNode[]; children: React.ReactNode; empty?: React.ReactNode }) {
  const rows = Array.isArray(children) ? children.filter(Boolean) : children ? [children] : [];
  return (
    <div className="overflow-x-auto rounded-lg border border-line bg-surface">
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left text-muted border-b border-line">
            {head.map((h, i) => (
              <th key={i} scope="col" className="font-semibold px-4 py-2.5 whitespace-nowrap">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="[&>tr]:border-b [&>tr]:border-line [&>tr:last-child]:border-0 [&_td]:px-4 [&_td]:py-3">
          {rows.length ? children : (
            <tr>
              <td colSpan={head.length} className="text-muted text-center !py-10">
                {empty || "Nothing here yet."}
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

export function Pager({ page, totalPages, total, onPage }: { page: number; totalPages: number; total: number; onPage: (p: number) => void }) {
  if (totalPages <= 1) return <p className="text-xs text-muted mt-3">{total} total</p>;
  return (
    <nav className="flex items-center gap-3 mt-3 text-sm" aria-label="Pagination">
      <Button onClick={() => onPage(page - 1)} disabled={page <= 1}>Previous</Button>
      <span className="text-muted">
        Page {page} of {totalPages}, {total} total
      </span>
      <Button onClick={() => onPage(page + 1)} disabled={page >= totalPages}>Next</Button>
    </nav>
  );
}

// ---------------------------------------------------------------------------
// Modal (native <dialog>: focus trap & Esc handling for free)
// ---------------------------------------------------------------------------

export function Modal({ open, onClose, title, children, wide }: { open: boolean; onClose: () => void; title: string; children: React.ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      onClose={onClose}
      className={`m-auto rounded-xl border border-line bg-surface p-0 text-ink shadow-xl ${wide ? "w-[min(760px,94vw)]" : "w-[min(460px,94vw)]"}`}
    >
      {open && (
        <div className="p-6">
          <div className="flex items-start justify-between gap-4 mb-5">
            <h2 className="text-lg font-bold">{title}</h2>
            <button onClick={onClose} className="text-muted hover:text-ink text-xl leading-none" aria-label="Close">
              ×
            </button>
          </div>
          {children}
        </div>
      )}
    </dialog>
  );
}

// ---------------------------------------------------------------------------
// Toast
// ---------------------------------------------------------------------------

let pushToast: ((msg: string, tone?: "ok" | "danger") => void) | null = null;
export const toast = (msg: string, tone: "ok" | "danger" = "ok") => pushToast?.(msg, tone);

export function Toaster() {
  const [items, setItems] = useState<{ id: number; msg: string; tone: "ok" | "danger" }[]>([]);
  useEffect(() => {
    pushToast = (msg, tone = "ok") => {
      const id = Date.now() + Math.random();
      setItems((x) => [...x, { id, msg, tone }]);
      setTimeout(() => setItems((x) => x.filter((i) => i.id !== id)), 4000);
    };
    return () => {
      pushToast = null;
    };
  }, []);
  return (
    <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2" aria-live="polite">
      {items.map((t) => (
        <div key={t.id} className={`rounded-md px-4 py-2.5 text-sm font-semibold shadow-lg text-white ${t.tone === "ok" ? "bg-ink" : "bg-danger"}`}>
          {t.msg}
        </div>
      ))}
    </div>
  );
}

export function fmtDate(s?: string | null) {
  if (!s) return "—";
  return new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function initials(name: string) {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]!.toUpperCase())
    .join("");
}

/** "Chrome on macOS" from a raw User-Agent string. */
export function device(ua?: string) {
  if (!ua) return "Unknown device";
  const browser = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari"
    : /k6\//.test(ua) ? "k6 load test" : /curl\//.test(ua) ? "curl" : /PostmanRuntime/.test(ua) ? "Postman" : /Go-http-client/.test(ua) ? "Go client" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Mac OS X/.test(ua) ? "macOS" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} on ${os}` : browser;
}
