"use client";

import { Fragment, useCallback, useEffect, useState } from "react";
import { Alert, Button, Input, Table, Tag, fmtDate } from "./ui";
import { api, describe, download } from "@/lib/api";

type Entry = {
  id: string; tenant_id?: string; action: string; created_at: string; ip_address: string; request_id: string;
  actor: { type: string; id?: string; email?: string }; target: { type: string; id: string }; metadata: Record<string, unknown>;
};

const toneFor = (a: string) => (a.includes("failed") || a.includes("locked") || a.includes("reuse") || a.includes("deleted") || a.includes("suspended") ? "danger" : a.includes("succeeded") || a.includes("created") ? "ok" : "neutral");

export function AuditTable({ endpoint, exportable }: { endpoint: string; exportable?: boolean }) {
  const [action, setAction] = useState("");
  const [from, setFrom] = useState("");
  const [items, setItems] = useState<Entry[]>([]);
  const [cursor, setCursor] = useState("");
  const [error, setError] = useState("");
  const [open, setOpen] = useState<string | null>(null);

  const params = useCallback((c = "") => {
    const p = new URLSearchParams({ limit: "50" });
    if (action) p.set("action", action.trim());
    if (from) p.set("from", new Date(from).toISOString());
    if (c) p.set("cursor", c);
    return p;
  }, [action, from]);

  const load = useCallback(async (append = false, c = "") => {
    try {
      const r = await api(`${endpoint}?${params(c)}`);
      setItems((x) => (append ? [...x, ...r.data] : r.data));
      setCursor(r.next_cursor || "");
      setError("");
    } catch (e) {
      setError(describe(e));
    }
  }, [endpoint, params]);

  useEffect(() => {
    const t = setTimeout(() => load(), 250);
    return () => clearTimeout(t);
  }, [load]);

  return (
    <>
      <div className="flex flex-wrap items-end gap-2 mb-4">
        <Input className="max-w-xs" placeholder="Exact action, e.g. user.deleted" value={action} onChange={(e) => setAction(e.target.value)} aria-label="Action" />
        <label className="text-sm text-muted flex items-center gap-2">
          Since <Input type="date" value={from} onChange={(e) => setFrom(e.target.value)} className="w-auto" />
        </label>
        {exportable && <Button onClick={() => download(`${endpoint}/export?${params()}`, "audit-log.csv")}>Export CSV</Button>}
      </div>
      <Alert>{error}</Alert>
      <Table head={["When", "Who", "What", "Target", "From"]} empty="No events match.">
        {items.map((e) => (
          <Fragment key={e.id}>
            <tr className="cursor-pointer hover:bg-canvas/60" onClick={() => setOpen(open === e.id ? null : e.id)} aria-expanded={open === e.id}>
              <td className="whitespace-nowrap text-muted">{fmtDate(e.created_at)}</td>
              <td>{e.actor.email || <span className="text-muted">{e.actor.type}</span>}</td>
              <td><Tag tone={toneFor(e.action)}>{e.action}</Tag></td>
              <td className="text-muted">{e.target.type}{e.target.id && ` ${e.target.id.slice(0, 8)}`}</td>
              <td className="text-muted whitespace-nowrap">{e.ip_address}</td>
            </tr>
            {open === e.id && (
              <tr>
                <td colSpan={5} className="bg-canvas">
                  <pre className="text-xs whitespace-pre-wrap break-all">{JSON.stringify({ ...e.metadata, request_id: e.request_id, target_id: e.target.id, tenant_id: e.tenant_id }, null, 2)}</pre>
                </td>
              </tr>
            )}
          </Fragment>
        ))}
      </Table>
      {cursor && <Button className="mt-3" onClick={() => load(true, cursor)}>Load older events</Button>}
    </>
  );
}
