"use client";

import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import { Alert, Button, Field, Input, Modal, PageHeader, toast } from "@/components/ui";
import { api, describe } from "@/lib/api";
import { useSession } from "@/lib/session";

type Perm = { code: string; resource: string; action: string; description: string };
type Matrix = { resources: { resource: string; actions: Perm[] }[]; roles: { id: string; name: string; is_owner: boolean; permissions: string[] }[] };

const resourceLabel: Record<string, string> = {
  tenant: "Organization", user: "People", role: "Roles", permission: "Permissions", invitation: "Invitations",
  session: "Sessions", apikey: "API keys", audit: "Audit log",
};

export default function RolesPage() {
  const { can, me, reload: reloadMe } = useSession();
  const [m, setM] = useState<Matrix | null>(null);
  const [draft, setDraft] = useState<Record<string, Set<string>>>({});
  const [error, setError] = useState("");
  const [saving, setSaving] = useState("");
  const [dialog, setDialog] = useState<{ kind: "create" | "clone" | "rename"; roleId?: string; name?: string } | null>(null);

  const editable = can("role:update");
  const mine = useMemo(() => new Set(me?.permissions || []), [me]);

  const load = useCallback(async () => {
    try {
      const r: Matrix = (await api("/roles/matrix")).data;
      const order = ["user", "role", "invitation", "session", "tenant", "permission", "apikey", "audit"];
      r.resources.sort((a, b) => order.indexOf(a.resource) - order.indexOf(b.resource));
      setM(r);
      setDraft(Object.fromEntries(r.roles.map((x) => [x.id, new Set(x.permissions)])));
    } catch (e) {
      setError(describe(e));
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const dirty = (roleId: string) => {
    const orig = m?.roles.find((r) => r.id === roleId)?.permissions || [];
    const d = draft[roleId];
    return !!d && (d.size !== orig.length || orig.some((c) => !d.has(c)));
  };

  const toggle = (roleId: string, code: string) =>
    setDraft((x) => {
      const next = new Set(x[roleId]);
      if (next.has(code)) next.delete(code); else next.add(code);
      return { ...x, [roleId]: next };
    });

  const save = async (roleId: string) => {
    setSaving(roleId);
    setError("");
    try {
      await api(`/roles/${roleId}/permissions`, { method: "PUT", body: { permissions: [...draft[roleId]] } });
      toast("Access updated. It applies to everyone with this role right away.");
      await load();
      await reloadMe();
    } catch (e) {
      setError(describe(e));
    } finally {
      setSaving("");
    }
  };

  const remove = async (roleId: string, name: string) => {
    if (!confirm(`Delete the role "${name}"? Everyone who has it loses its permissions.`)) return;
    try {
      await api(`/roles/${roleId}`, { method: "DELETE" });
      toast(`Role "${name}" deleted`);
      load();
    } catch (e) {
      setError(describe(e));
    }
  };

  const cols = m?.resources.flatMap((g) => g.actions) || [];

  return (
    <>
      <PageHeader
        title="Roles & access"
        intro="Each row is a role, each slot a permission. Fill a slot to grant it. You can only grant or remove permissions you hold yourself."
        actions={can("role:create") && <Button variant="primary" onClick={() => setDialog({ kind: "create" })}>New role</Button>}
      />
      <Alert>{error}</Alert>

      {m && (
        <div className="overflow-x-auto rounded-lg border border-line bg-surface mt-4">
          <table className="text-sm border-separate border-spacing-0">
            <thead>
              <tr>
                <th rowSpan={2} className="sticky left-0 z-10 bg-surface text-left font-semibold px-4 py-2 border-b border-line min-w-52 align-bottom">Role</th>
                {m.resources.map((g) => (
                  <th key={g.resource} colSpan={g.actions.length} className="px-2 pt-3 pb-1 text-left font-semibold border-l border-line whitespace-nowrap">
                    {resourceLabel[g.resource] || g.resource}
                  </th>
                ))}
              </tr>
              <tr>
                {m.resources.map((g) => g.actions.map((a, i) => (
                  <th key={a.code} title={a.description}
                    className={`px-2 pb-2 text-xs font-normal text-muted border-b border-line whitespace-nowrap ${i === 0 ? "border-l" : ""}`}>
                    {a.action}
                  </th>
                )))}
              </tr>
            </thead>
            <tbody>
              {m.roles.map((r) => (
                <tr key={r.id} className="group">
                  <th scope="row" className="sticky left-0 z-10 bg-surface text-left px-4 py-3 border-b border-line font-normal align-top">
                    <p className="font-semibold">{r.name}</p>
                    {r.is_owner && <p className="text-xs text-muted">Always holds every permission</p>}
                    {dirty(r.id) ? (
                      <span className="mt-2 flex gap-1.5">
                        <Button variant="primary" busy={saving === r.id} onClick={() => save(r.id)}>Save</Button>
                        <Button onClick={() => setDraft((x) => ({ ...x, [r.id]: new Set(r.permissions) }))}>Undo</Button>
                      </span>
                    ) : (
                      <span className="mt-1 flex gap-3 text-xs font-semibold text-muted">
                        {can("role:create") && <button className="hover:text-cobalt" onClick={() => setDialog({ kind: "clone", roleId: r.id, name: `${r.name} copy` })}>Copy</button>}
                        {can("role:update") && <button className="hover:text-cobalt" onClick={() => setDialog({ kind: "rename", roleId: r.id, name: r.name })}>Rename</button>}
                        {can("role:delete") && !r.is_owner && <button className="hover:text-danger" onClick={() => remove(r.id, r.name)}>Delete</button>}
                      </span>
                    )}
                  </th>
                  {m.resources.map((g) => (
                    <Fragment key={g.resource}>
                      {g.actions.map((a, i) => {
                        const on = r.is_owner || draft[r.id]?.has(a.code);
                        const locked = r.is_owner || !editable || !mine.has(a.code);
                        const changed = !r.is_owner && on !== r.permissions.includes(a.code);
                        return (
                          <td key={a.code} className={`px-2 py-3 border-b border-line text-center ${i === 0 ? "border-l" : ""}`}>
                            <button
                              type="button"
                              className="slot align-middle disabled:cursor-not-allowed"
                              data-on={on}
                              data-locked={locked}
                              data-dirty={changed}
                              disabled={locked}
                              onClick={() => toggle(r.id, a.code)}
                              aria-pressed={on}
                              aria-label={`${r.name}: ${a.code}`}
                              title={!r.is_owner && editable && !mine.has(a.code) ? `You don't hold ${a.code}, so you can't change it` : a.description}
                            />
                          </td>
                        );
                      })}
                    </Fragment>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {m && <p className="text-xs text-muted mt-3">{cols.length} permissions across {m.resources.length} areas. Hover a column for its description.</p>}

      {dialog && <RoleDialog {...dialog} onClose={() => setDialog(null)} onDone={load} />}
    </>
  );
}

function RoleDialog({ kind, roleId, name: initial = "", onClose, onDone }: { kind: "create" | "clone" | "rename"; roleId?: string; name?: string; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState(initial);
  const [desc, setDesc] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const title = { create: "New role", clone: "Copy role", rename: "Rename role" }[kind];
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      if (kind === "create") await api("/roles", { method: "POST", body: { name, description: desc, permissions: [] } });
      if (kind === "clone") await api(`/roles/${roleId}/clone`, { method: "POST", body: { name } });
      if (kind === "rename") await api(`/roles/${roleId}`, { method: "PATCH", body: { name } });
      toast(kind === "rename" ? "Role renamed" : `Role "${name}" created`);
      onDone();
      onClose();
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open onClose={onClose} title={title}>
      <form onSubmit={submit} className="space-y-4">
        {kind === "create" && <p className="text-sm text-muted">The role starts with no permissions. Fill its slots in the table afterwards.</p>}
        {kind === "clone" && <p className="text-sm text-muted">The copy gets the same permissions, ready to adjust.</p>}
        <Alert>{error}</Alert>
        <Field label="Name"><Input value={name} onChange={(e) => setName(e.target.value)} required minLength={2} autoFocus /></Field>
        {kind === "create" && <Field label="Description (optional)"><Input value={desc} onChange={(e) => setDesc(e.target.value)} /></Field>}
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={busy}>{kind === "rename" ? "Save name" : "Create role"}</Button>
        </div>
      </form>
    </Modal>
  );
}
