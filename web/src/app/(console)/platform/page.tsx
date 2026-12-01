"use client";

import { useCallback, useEffect, useState } from "react";
import { Alert, Button, Field, Input, Modal, PageHeader, Pager, Table, Tag, fmtDate, toast } from "@/components/ui";
import { api, describe } from "@/lib/api";

type Tenant = { id: string; name: string; code: string; status: string; created_at: string; settings: { require_mfa: boolean } };

export default function PlatformTenantsPage() {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [data, setData] = useState<{ data: Tenant[]; pagination: any } | null>(null);
  const [error, setError] = useState("");
  const [creating, setCreating] = useState(false);

  const load = useCallback(async () => {
    try {
      setData(await api(`/platform/tenants?${new URLSearchParams({ page: String(page), limit: "20", search })}`));
    } catch (e) {
      setError(describe(e));
    }
  }, [page, search]);
  useEffect(() => { const t = setTimeout(load, 200); return () => clearTimeout(t); }, [load]);

  const setStatus = async (t: Tenant, status: string) => {
    if (status === "suspended" && !confirm(`Suspend ${t.name}? Everyone is signed out and all of its API keys stop working immediately.`)) return;
    try {
      await api(`/platform/tenants/${t.id}/status`, { method: "PUT", body: { status } });
      toast(status === "suspended" ? `${t.name} suspended` : `${t.name} reactivated`);
      load();
    } catch (e) {
      setError(describe(e));
    }
  };

  return (
    <>
      <PageHeader title="Organizations" intro="Every organization on the platform. Each one manages its own people and roles."
        actions={<Button variant="primary" onClick={() => setCreating(true)}>New organization</Button>} />
      <Input className="max-w-xs mb-4" placeholder="Search name or code" value={search} onChange={(e) => { setSearch(e.target.value); setPage(1); }} aria-label="Search" />
      <Alert>{error}</Alert>
      <Table head={["Organization", "Status", "Two-factor", "Created", ""]} empty="No organizations match.">
        {data?.data.map((t) => (
          <tr key={t.id}>
            <td><p className="font-semibold">{t.name}</p><p className="text-muted">Code {t.code}</p></td>
            <td><Tag tone={t.status === "active" ? "ok" : "danger"}><span className="capitalize">{t.status}</span></Tag></td>
            <td className="text-muted">{t.settings.require_mfa ? "Required" : "Optional"}</td>
            <td className="text-muted whitespace-nowrap">{fmtDate(t.created_at)}</td>
            <td className="text-right">
              {t.status === "active"
                ? <Button variant="danger" onClick={() => setStatus(t, "suspended")}>Suspend</Button>
                : <Button onClick={() => setStatus(t, "active")}>Reactivate</Button>}
            </td>
          </tr>
        ))}
      </Table>
      {data && <Pager page={data.pagination.page} totalPages={data.pagination.total_pages} total={data.pagination.total} onPage={setPage} />}
      <CreateTenant open={creating} onClose={() => setCreating(false)} onDone={load} />
    </>
  );
}

function CreateTenant({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const [f, setF] = useState({ name: "", code: "", email: "", full_name: "", password: "" });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await api("/platform/tenants", {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body: { name: f.name, code: f.code, owner: { email: f.email, full_name: f.full_name, password: f.password } },
      });
      const how = { invited: "an invitation was e-mailed to the owner", created: "the owner account was created", existing_account: "the existing account was made owner" }[r.data.owner_setup as string];
      toast(`${f.name} created; ${how}`);
      setF({ name: "", code: "", email: "", full_name: "", password: "" });
      onDone();
      onClose();
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  };
  const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 50);
  return (
    <Modal open={open} onClose={onClose} title="New organization">
      <form onSubmit={submit} className="space-y-4">
        <Alert>{error}</Alert>
        <Field label="Name"><Input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value, code: f.code || slug(e.target.value) })} required /></Field>
        <Field label="Organization code" hint="Lowercase letters, digits and hyphens. Used to sign in; can't be changed.">
          <Input value={f.code} onChange={(e) => setF({ ...f, code: slug(e.target.value) })} required minLength={3} />
        </Field>
        <h3 className="font-semibold pt-2">First owner</h3>
        <Field label="E-mail"><Input type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} required /></Field>
        <Field label="Name"><Input value={f.full_name} onChange={(e) => setF({ ...f, full_name: e.target.value })} /></Field>
        <Field label="Password (optional)" hint="Leave empty to e-mail an invitation instead. Ignored if the person already has an account.">
          <Input type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={busy}>Create organization</Button>
        </div>
      </form>
    </Modal>
  );
}
