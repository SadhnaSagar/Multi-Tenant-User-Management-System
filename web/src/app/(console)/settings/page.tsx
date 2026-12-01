"use client";

import { useEffect, useState } from "react";
import { Alert, Button, Field, Input, PageHeader, toast } from "@/components/ui";
import { api, ApiError, describe } from "@/lib/api";
import { useSession } from "@/lib/session";

type Tenant = {
  name: string; code: string; status: string; version: number;
  settings: { password_min_length: number; password_require_upper: boolean; password_require_lower: boolean; password_require_number: boolean; password_require_symbol: boolean; require_mfa: boolean };
};

export default function SettingsPage() {
  const { can } = useSession();
  const [t, setT] = useState<Tenant | null>(null);
  const [etag, setEtag] = useState("");
  const [form, setForm] = useState<any>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const editable = can("tenant:update");

  const load = async () => {
    const r = await api("/tenant");
    setT(r.data);
    setEtag(r.__etag);
    setForm({ name: r.data.name, ...r.data.settings });
  };
  useEffect(() => { load().catch((e) => setError(describe(e))); }, []);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api("/tenant", { method: "PATCH", body: { ...form, password_min_length: Number(form.password_min_length) }, headers: { "If-Match": etag } });
      toast("Settings saved");
      await load();
    } catch (err) {
      setError(err instanceof ApiError && err.code === "VERSION_MISMATCH"
        ? "Someone else changed these settings while you were editing. Reload to see their changes, then try again."
        : describe(err));
    } finally {
      setBusy(false);
    }
  };

  if (!t || !form) return <Alert>{error}</Alert>;
  const check = (key: string, label: string) => (
    <label className="flex items-start gap-3">
      <input type="checkbox" className="mt-1" disabled={!editable} checked={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.checked })} />
      <span>{label}</span>
    </label>
  );

  return (
    <>
      <PageHeader title="Organization settings" intro={`Organization code ${t.code}. People need this code to sign in.`} />
      <form onSubmit={save} className="max-w-xl space-y-10">
        <Alert>{error}</Alert>
        <section className="space-y-4">
          <h2 className="font-bold">Name</h2>
          <Field label="Organization name"><Input disabled={!editable} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
        </section>

        <section className="space-y-4">
          <div>
            <h2 className="font-bold">Password rules</h2>
            <p className="text-sm text-muted mt-1">Apply to new and changed passwords. People in several organizations follow the strictest rules among them.</p>
          </div>
          <Field label="Minimum length">
            <Input type="number" min={8} max={128} disabled={!editable} className="max-w-28" value={form.password_min_length} onChange={(e) => setForm({ ...form, password_min_length: e.target.value })} />
          </Field>
          <div className="space-y-2">
            {check("password_require_upper", "Require an uppercase letter")}
            {check("password_require_lower", "Require a lowercase letter")}
            {check("password_require_number", "Require a number")}
            {check("password_require_symbol", "Require a symbol")}
          </div>
        </section>

        <section className="space-y-3">
          <h2 className="font-bold">Two-factor authentication</h2>
          {check("require_mfa", "Require everyone to use an authenticator app")}
          <p className="text-sm text-muted">People without it must set it up the next time they sign in before they can do anything else.</p>
        </section>

        {editable && <Button variant="primary" busy={busy}>Save settings</Button>}
      </form>
    </>
  );
}
