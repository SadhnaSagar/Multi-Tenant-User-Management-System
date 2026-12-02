"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Alert, Button, Field, Input, Modal, PageHeader, Pager, Select, Table, Tag, device, fmtDate, toast } from "@/components/ui";
import { api, describe, download } from "@/lib/api";
import { useSession } from "@/lib/session";

type User = {
  id: string; email: string; full_name: string; status: string; mfa_enabled: boolean; locked: boolean;
  last_login_at?: string; joined_at: string; roles: { id: string; name: string; is_owner: boolean }[]; version: string;
};
type Role = { id: string; name: string; is_owner: boolean };
type Page = { data: User[]; pagination: { page: number; total: number; total_pages: number } };

export default function UsersPage() {
  const { can, me } = useSession();
  const [q, setQ] = useState({ search: "", status: "", role_id: "", sort: "", page: 1 });
  const [page, setPage] = useState<Page | null>(null);
  const [roles, setRoles] = useState<Role[]>([]);
  const [error, setError] = useState("");
  const [modal, setModal] = useState<"create" | "invite" | "import" | null>(null);
  const [selected, setSelected] = useState<User | null>(null);

  const load = useCallback(async () => {
    const p = new URLSearchParams({ page: String(q.page), limit: "20" });
    if (q.search) p.set("search", q.search);
    if (q.status) p.set("status", q.status);
    if (q.role_id) p.set("role_id", q.role_id);
    if (q.sort) p.set("sort", q.sort);
    try {
      setPage(await api(`/users?${p}`));
      setError("");
    } catch (e) {
      setError(describe(e));
    }
  }, [q]);

  useEffect(() => {
    const t = setTimeout(load, 200); // debounce typing
    return () => clearTimeout(t);
  }, [load]);

  useEffect(() => {
    if (can("role:read")) api("/roles?limit=100").then((r) => setRoles(r.data)).catch(() => {});
  }, [can]);

  const set = (patch: Partial<typeof q>) => setQ((x) => ({ ...x, ...patch, page: patch.page ?? 1 }));

  return (
    <>
      <PageHeader
        title="People"
        intro="Everyone with access to this organization. Removing someone here only removes them from this organization; their account stays."
        actions={
          <>
            {can("invitation:create") && <Button variant="primary" onClick={() => setModal("invite")}>Invite by e-mail</Button>}
            {can("user:create") && <Button onClick={() => setModal("create")}>Add with password</Button>}
            {can("invitation:create") && <Button onClick={() => setModal("import")}>Import CSV</Button>}
            <Button onClick={() => download(`/users/export?${new URLSearchParams({ search: q.search, status: q.status })}`, "people.csv")}>Export CSV</Button>
          </>
        }
      />

      <div className="flex flex-wrap gap-2 mb-4">
        <Input className="max-w-xs" placeholder="Search name or e-mail" value={q.search} onChange={(e) => set({ search: e.target.value })} aria-label="Search" />
        <Select value={q.status} onChange={(e) => set({ status: e.target.value })} aria-label="Status">
          <option value="">Any status</option>
          <option value="active">Active</option>
          <option value="disabled">Disabled</option>
        </Select>
        {roles.length > 0 && (
          <Select value={q.role_id} onChange={(e) => set({ role_id: e.target.value })} aria-label="Role">
            <option value="">Any role</option>
            {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
          </Select>
        )}
        <Select value={q.sort} onChange={(e) => set({ sort: e.target.value })} aria-label="Sort">
          <option value="">Newest first</option>
          <option value="name">Name A–Z</option>
          <option value="email">E-mail A–Z</option>
          <option value="created_at">Oldest first</option>
        </Select>
      </div>

      <Alert>{error}</Alert>
      <Table head={["Person", "Roles", "Status", "Last sign-in", ""]} empty="No one matches these filters.">
        {page?.data.map((u) => (
          <tr key={u.id} className="hover:bg-canvas/60">
            <td>
              <p className="font-semibold">{u.full_name}{u.id === me?.user.id && <span className="text-muted font-normal"> (you)</span>}</p>
              <p className="text-muted">{u.email}</p>
            </td>
            <td>
              <div className="flex flex-wrap gap-1">
                {u.roles.length ? u.roles.map((r) => <Tag key={r.id} tone={r.is_owner ? "cobalt" : "neutral"}>{r.name}</Tag>) : <span className="text-muted">No role</span>}
              </div>
            </td>
            <td>
              <div className="flex flex-wrap gap-1">
                <Tag tone={u.status === "active" ? "ok" : "danger"}>{u.status === "active" ? "Active" : "Disabled"}</Tag>
                {u.locked && <Tag tone="warn">Locked</Tag>}
                {u.mfa_enabled && <Tag>2FA</Tag>}
              </div>
            </td>
            <td className="text-muted whitespace-nowrap">{fmtDate(u.last_login_at)}</td>
            <td className="text-right">
              <Button onClick={() => setSelected(u)}>Manage</Button>
            </td>
          </tr>
        ))}
      </Table>
      {page && <Pager page={page.pagination.page} totalPages={page.pagination.total_pages} total={page.pagination.total} onPage={(p) => set({ page: p })} />}

      <CreateUserModal open={modal === "create"} roles={roles} onClose={() => setModal(null)} onDone={load} />
      <InviteModal open={modal === "invite"} roles={roles} onClose={() => setModal(null)} />
      <ImportModal open={modal === "import"} onClose={() => setModal(null)} />
      {selected && <ManageUser user={selected} roles={roles} onClose={() => setSelected(null)} onChanged={load} />}
    </>
  );
}

function RolePicker({ roles, value, onChange }: { roles: Role[]; value: string[]; onChange: (v: string[]) => void }) {
  if (!roles.length) return <p className="text-sm text-muted">You can't view roles, so new people start without one.</p>;
  return (
    <fieldset>
      <legend className="text-sm font-semibold mb-2">Roles</legend>
      <div className="flex flex-wrap gap-2">
        {roles.map((r) => {
          const on = value.includes(r.id);
          return (
            <label key={r.id} className={`cursor-pointer rounded-md border px-2.5 py-1.5 text-sm ${on ? "border-cobalt bg-cobalt-soft text-cobalt font-semibold" : "border-line"}`}>
              <input type="checkbox" className="sr-only" checked={on} onChange={() => onChange(on ? value.filter((x) => x !== r.id) : [...value, r.id])} />
              {r.name}
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}

function CreateUserModal({ open, roles, onClose, onDone }: { open: boolean; roles: Role[]; onClose: () => void; onDone: () => void }) {
  const [f, setF] = useState({ email: "", full_name: "", password: "" });
  const [roleIds, setRoleIds] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api("/users", { method: "POST", body: { ...f, role_ids: roleIds }, headers: { "Idempotency-Key": crypto.randomUUID() } });
      toast(`${f.full_name} added`);
      setF({ email: "", full_name: "", password: "" });
      setRoleIds([]);
      onDone();
      onClose();
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title="Add someone with a password">
      <form onSubmit={submit} className="space-y-4">
        <p className="text-sm text-muted">For new people only. If they already have an account in another organization, invite them instead.</p>
        <Alert>{error}</Alert>
        <Field label="Full name"><Input value={f.full_name} onChange={(e) => setF({ ...f, full_name: e.target.value })} required /></Field>
        <Field label="E-mail"><Input type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} required /></Field>
        <Field label="Initial password" hint="Share it securely; they can change it from their account page.">
          <Input type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} required />
        </Field>
        <RolePicker roles={roles} value={roleIds} onChange={setRoleIds} />
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={busy}>Add person</Button>
        </div>
      </form>
    </Modal>
  );
}

function InviteModal({ open, roles, onClose }: { open: boolean; roles: Role[]; onClose: () => void }) {
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [roleIds, setRoleIds] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await api("/invitations", { method: "POST", body: { email, full_name: name, role_ids: roleIds } });
      toast(r.data.email_sent ? `Invitation sent to ${email}` : `Invitation created, but the e-mail could not be sent`, r.data.email_sent ? "ok" : "danger");
      setEmail("");
      setName("");
      setRoleIds([]);
      onClose();
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title="Invite by e-mail">
      <form onSubmit={submit} className="space-y-4">
        <p className="text-sm text-muted">They get a link valid for 7 days. Roles apply when they accept.</p>
        <Alert>{error}</Alert>
        <Field label="E-mail"><Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required /></Field>
        <Field label="Name (optional)"><Input value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <RolePicker roles={roles} value={roleIds} onChange={setRoleIds} />
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={busy}>Send invitation</Button>
        </div>
      </form>
    </Modal>
  );
}

function ImportModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const file = useRef<HTMLInputElement>(null);
  const [report, setReport] = useState<any>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    const f = file.current?.files?.[0];
    if (!f) return;
    const form = new FormData();
    form.append("file", f);
    setBusy(true);
    setError("");
    try {
      setReport((await api("/users/import", { method: "POST", form })).data);
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={() => { setReport(null); onClose(); }} title="Import people from CSV" wide>
      {!report ? (
        <form onSubmit={submit} className="space-y-4">
          <p className="text-sm text-muted">
            Columns: <strong>email</strong>, full_name, roles (role names separated by semicolons). Each row becomes an invitation; up to 1,000 rows.
          </p>
          <pre className="rounded-md bg-canvas p-3 text-xs overflow-x-auto">email,full_name,roles{"\n"}priya@example.com,Priya Shah,Manager{"\n"}lee@example.com,Lee Wong,Admin;Manager</pre>
          <Alert>{error}</Alert>
          <input ref={file} type="file" accept=".csv,text/csv" required className="text-sm" />
          <div className="flex justify-end gap-2">
            <Button type="button" onClick={onClose}>Cancel</Button>
            <Button variant="primary" busy={busy}>Import</Button>
          </div>
        </form>
      ) : (
        <div className="space-y-4">
          <Alert tone={report.failed ? "warn" : "ok"}>
            {report.invited} invited, {report.skipped} skipped, {report.failed} failed out of {report.total} rows.
          </Alert>
          <Table head={["Line", "E-mail", "Result", "Detail"]}>
            {report.rows.map((r: any) => (
              <tr key={r.line}>
                <td>{r.line}</td>
                <td>{r.email}</td>
                <td><Tag tone={r.status === "invited" ? "ok" : r.status === "skipped" ? "neutral" : "danger"}>{r.status}</Tag></td>
                <td className="text-muted">{r.error || ""}</td>
              </tr>
            ))}
          </Table>
          <div className="flex justify-end"><Button onClick={() => { setReport(null); onClose(); }}>Done</Button></div>
        </div>
      )}
    </Modal>
  );
}

function ManageUser({ user, roles, onClose, onChanged }: { user: User; roles: Role[]; onClose: () => void; onChanged: () => void }) {
  const { can, me } = useSession();
  const [name, setName] = useState(user.full_name);
  const [roleIds, setRoleIds] = useState(user.roles.map((r) => r.id));
  const [sessions, setSessions] = useState<any[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const self = user.id === me?.user.id;

  useEffect(() => {
    if (can("session:read")) api(`/users/${user.id}/sessions`).then((r) => setSessions(r.data)).catch(() => setSessions([]));
  }, [user.id, can]);

  const run = async (label: string, fn: () => Promise<unknown>, msg: string, close = false) => {
    setBusy(label);
    setError("");
    try {
      await fn();
      toast(msg);
      onChanged();
      if (close) onClose();
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy("");
    }
  };

  const rolesChanged = [...roleIds].sort().join() !== user.roles.map((r) => r.id).sort().join();

  return (
    <Modal open onClose={onClose} title={user.full_name} wide>
      <div className="space-y-6">
        <p className="text-muted -mt-3">{user.email}, joined {fmtDate(user.joined_at)}</p>
        <Alert>{error}</Alert>

        {can("user:update") && (
          <section className="flex items-end gap-2">
            <div className="flex-1"><Field label="Display name"><Input value={name} onChange={(e) => setName(e.target.value)} /></Field></div>
            <Button
              disabled={name === user.full_name}
              busy={busy === "name"}
              onClick={() => run("name", () => api(`/users/${user.id}`, { method: "PATCH", body: { full_name: name }, headers: { "If-Match": `"${user.version}"` } }), "Name saved")}
            >
              Save name
            </Button>
          </section>
        )}

        {can("role:assign") && roles.length > 0 && (
          <section className="space-y-3">
            <RolePicker roles={roles} value={roleIds} onChange={setRoleIds} />
            <Button variant="primary" disabled={!rolesChanged} busy={busy === "roles"}
              onClick={() => run("roles", () => api(`/users/${user.id}/roles`, { method: "PUT", body: { role_ids: roleIds } }), "Roles updated")}>
              Save roles
            </Button>
          </section>
        )}

        {sessions && (
          <section>
            <h3 className="font-semibold mb-2">Signed-in sessions in this organization</h3>
            {sessions.length === 0 ? <p className="text-sm text-muted">None right now.</p> : (
              <ul className="text-sm divide-y divide-line border-y border-line">
                {sessions.map((s) => (
                  <li key={s.id} className="py-2 flex justify-between gap-4">
                    <span className="truncate">{device(s.user_agent)}</span>
                    <span className="text-muted whitespace-nowrap">{s.ip_address}, last used {fmtDate(s.last_used_at)}</span>
                  </li>
                ))}
              </ul>
            )}
            {can("session:delete") && sessions.length > 0 && (
              <Button className="mt-3" busy={busy === "sessions"}
                onClick={() => run("sessions", async () => { await api(`/users/${user.id}/sessions`, { method: "DELETE" }); setSessions([]); }, "Signed out of all sessions")}>
                Sign out everywhere
              </Button>
            )}
          </section>
        )}

        {!self && (can("user:update") || can("user:delete")) && (
          <section className="flex flex-wrap gap-2 border-t border-line pt-5">
            {can("user:update") && (
              <Button busy={busy === "status"}
                onClick={() => run("status", () => api(`/users/${user.id}`, { method: "PATCH", body: { status: user.status === "active" ? "disabled" : "active" } }),
                  user.status === "active" ? "Access disabled" : "Access restored", true)}>
                {user.status === "active" ? "Disable access" : "Restore access"}
              </Button>
            )}
            {can("user:delete") && (
              <Button variant="danger" busy={busy === "delete"}
                onClick={() => confirm(`Remove ${user.full_name} from this organization? Their account and other organizations are not affected.`) &&
                  run("delete", () => api(`/users/${user.id}`, { method: "DELETE" }), `${user.full_name} removed`, true)}>
                Remove from organization
              </Button>
            )}
          </section>
        )}
      </div>
    </Modal>
  );
}
