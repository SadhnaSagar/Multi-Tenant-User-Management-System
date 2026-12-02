"use client";

import { useCallback, useEffect, useState } from "react";
import { Alert, Button, Field, Input, Modal, PageHeader, Table, Tag, fmtDate, toast } from "@/components/ui";
import { api, describe } from "@/lib/api";
import { useSession } from "@/lib/session";

type Key = { id: string; name: string; prefix: string; permissions: string[]; status: string; expires_at?: string; last_used_at?: string; created_at: string };

export default function ApiKeysPage() {
  const { can, me } = useSession();
  const [keys, setKeys] = useState<Key[]>([]);
  const [error, setError] = useState("");
  const [open, setOpen] = useState(false);
  const [secret, setSecret] = useState<string | null>(null);

  const load = useCallback(() => api("/api-keys?limit=100").then((r) => setKeys(r.data)).catch((e) => setError(describe(e))), []);
  useEffect(() => { load(); }, [load]);

  const revoke = async (k: Key) => {
    if (!confirm(`Revoke "${k.name}"? Anything using it stops working immediately.`)) return;
    try {
      await api(`/api-keys/${k.id}`, { method: "DELETE" });
      toast("API key revoked");
      load();
    } catch (e) {
      setError(describe(e));
    }
  };

  return (
    <>
      <PageHeader
        title="API keys"
        intro="Keys let other systems call this API on behalf of the organization, limited to the permissions you choose. Every call is recorded in the audit log."
        actions={can("apikey:create") && <Button variant="primary" onClick={() => setOpen(true)}>Create key</Button>}
      />
      <Alert>{error}</Alert>
      <Table head={["Key", "Permissions", "Status", "Last used", ""]} empty="No API keys yet.">
        {keys.map((k) => (
          <tr key={k.id}>
            <td><p className="font-semibold">{k.name}</p><p className="text-muted">{k.prefix}…</p></td>
            <td className="max-w-xs">{k.permissions.join(", ")}</td>
            <td><Tag tone={k.status === "active" ? "ok" : "neutral"}><span className="capitalize">{k.status}</span></Tag>{k.expires_at && <p className="text-xs text-muted mt-1">Expires {fmtDate(k.expires_at)}</p>}</td>
            <td className="text-muted whitespace-nowrap">{fmtDate(k.last_used_at)}</td>
            <td className="text-right">{k.status === "active" && can("apikey:delete") && <Button variant="danger" onClick={() => revoke(k)}>Revoke</Button>}</td>
          </tr>
        ))}
      </Table>

      <CreateKey open={open} mine={me?.permissions || []} onClose={() => setOpen(false)} onCreated={(s) => { setSecret(s); load(); }} />
      <Modal open={!!secret} onClose={() => setSecret(null)} title="Copy your new key now">
        <div className="space-y-4">
          <Alert tone="warn">This is the only time the key is shown. Store it in your secret manager.</Alert>
          <code className="block break-all rounded-md bg-canvas p-3 text-sm">{secret}</code>
          <p className="text-sm text-muted">Send it as the header <strong>X-API-Key</strong>.</p>
          <div className="flex justify-end gap-2">
            <Button onClick={() => { navigator.clipboard.writeText(secret || ""); toast("Copied"); }}>Copy</Button>
            <Button variant="primary" onClick={() => setSecret(null)}>Done</Button>
          </div>
        </div>
      </Modal>
    </>
  );
}

function CreateKey({ open, mine, onClose, onCreated }: { open: boolean; mine: string[]; onClose: () => void; onCreated: (secret: string) => void }) {
  const [name, setName] = useState("");
  const [perms, setPerms] = useState<string[]>([]);
  const [days, setDays] = useState("90");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await api("/api-keys", { method: "POST", body: { name, permissions: perms, expires_in_days: days ? Number(days) : 0 } });
      onCreated(r.data.api_key);
      setName("");
      setPerms([]);
      onClose();
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title="Create API key" wide>
      <form onSubmit={submit} className="space-y-4">
        <Alert>{error}</Alert>
        <Field label="Name" hint="Name it after the system that uses it, e.g. CRM sync."><Input value={name} onChange={(e) => setName(e.target.value)} required minLength={2} /></Field>
        <fieldset>
          <legend className="text-sm font-semibold mb-2">Permissions (only ones you hold)</legend>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
            {mine.filter((p) => !p.startsWith("apikey:")).map((p) => (
              <label key={p} className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={perms.includes(p)} onChange={() => setPerms((x) => (x.includes(p) ? x.filter((y) => y !== p) : [...x, p]))} />
                {p}
              </label>
            ))}
          </div>
        </fieldset>
        <Field label="Expires after (days)" hint="Leave empty for no expiry.">
          <Input type="number" min={1} max={730} value={days} onChange={(e) => setDays(e.target.value)} className="max-w-32" />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={busy} disabled={!perms.length}>Create key</Button>
        </div>
      </form>
    </Modal>
  );
}
