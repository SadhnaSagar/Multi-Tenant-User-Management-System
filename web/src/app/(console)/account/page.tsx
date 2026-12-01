"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useState } from "react";
import { Alert, Button, Field, Input, PageHeader, Tag, device, fmtDate, toast } from "@/components/ui";
import { api, describe, tokenStore } from "@/lib/api";
import { useSession } from "@/lib/session";

function Account() {
  const { me, reload, signIn } = useSession();
  const enrol = useSearchParams().get("enrol") === "1" || me?.mfa_setup_required;
  if (!me) return null;
  return (
    <>
      <PageHeader title="Your account" intro={`${me.user.email}. Your password and two-factor settings apply to every organization you belong to.`} />
      {enrol && !me.user.mfa_enabled && (
        <div className="mb-8"><Alert tone="warn">{me.tenant?.name} requires two-factor authentication. Set it up below to continue.</Alert></div>
      )}
      <div className="grid gap-12 lg:grid-cols-2">
        <div className="space-y-12">
          <Profile name={me.user.full_name} onSaved={reload} />
          <Password />
        </div>
        <div className="space-y-12">
          <TwoFactor enabled={me.user.mfa_enabled} onChange={async () => {
            // A refreshed token drops the "must enrol" restriction.
            const t = tokenStore.get();
            if (t) {
              const r = await api("/auth/refresh", { method: "POST", body: { refresh_token: t.refresh } });
              await signIn(r.data.access_token, r.data.refresh_token);
            } else await reload();
          }} />
          <Sessions />
        </div>
      </div>
    </>
  );
}

function Profile({ name, onSaved }: { name: string; onSaved: () => void }) {
  const [v, setV] = useState(name);
  const [error, setError] = useState("");
  return (
    <section className="space-y-4">
      <h2 className="font-bold">Profile</h2>
      <Alert>{error}</Alert>
      <div className="flex items-end gap-2">
        <div className="flex-1"><Field label="Full name"><Input value={v} onChange={(e) => setV(e.target.value)} /></Field></div>
        <Button disabled={v === name} onClick={async () => {
          try { await api("/me", { method: "PATCH", body: { full_name: v } }); toast("Name saved"); onSaved(); } catch (e) { setError(describe(e)); }
        }}>Save</Button>
      </div>
    </section>
  );
}

function Password() {
  const [f, setF] = useState({ current_password: "", new_password: "" });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api("/me/password", { method: "PUT", body: f });
      toast("Password changed. Your other sessions were signed out.");
      setF({ current_password: "", new_password: "" });
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form onSubmit={submit} className="space-y-4">
      <h2 className="font-bold">Password</h2>
      <Alert>{error}</Alert>
      <Field label="Current password"><Input type="password" autoComplete="current-password" value={f.current_password} onChange={(e) => setF({ ...f, current_password: e.target.value })} required /></Field>
      <Field label="New password"><Input type="password" autoComplete="new-password" value={f.new_password} onChange={(e) => setF({ ...f, new_password: e.target.value })} required /></Field>
      <Button variant="primary" busy={busy}>Change password</Button>
    </form>
  );
}

function TwoFactor({ enabled, onChange }: { enabled: boolean; onChange: () => Promise<void> }) {
  const [setup, setSetup] = useState<{ secret: string; qr_code_png: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError("");
    try { await fn(); } catch (e) { setError(describe(e)); } finally { setBusy(false); }
  };

  return (
    <section className="space-y-4">
      <div className="flex items-center gap-2">
        <h2 className="font-bold">Two-factor authentication</h2>
        <Tag tone={enabled ? "ok" : "neutral"}>{enabled ? "On" : "Off"}</Tag>
      </div>
      <Alert>{error}</Alert>

      {codes && (
        <div className="space-y-3">
          <Alert tone="ok">Two-factor authentication is on. Save these backup codes somewhere safe; each works once if you lose your phone.</Alert>
          <ul className="grid grid-cols-2 gap-1 rounded-md bg-canvas p-3 text-sm font-semibold">{codes.map((c) => <li key={c}>{c}</li>)}</ul>
          <Button onClick={() => { navigator.clipboard.writeText(codes.join("\n")); toast("Backup codes copied"); }}>Copy codes</Button>
        </div>
      )}

      {!enabled && !setup && !codes && (
        <>
          <p className="text-sm text-muted">After your password you'll enter a 6-digit code from an app such as Google Authenticator.</p>
          <Button variant="primary" busy={busy} onClick={() => run(async () => setSetup((await api("/me/mfa/setup", { method: "POST" })).data))}>Set up authenticator</Button>
        </>
      )}

      {setup && !codes && (
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); run(async () => {
          const r = await api("/me/mfa/enable", { method: "POST", body: { code } });
          setCodes(r.data.backup_codes);
          setSetup(null);
          await onChange();
        }); }}>
          <p className="text-sm">Scan this code with your authenticator app, then enter the 6 digits it shows.</p>
          <img src={setup.qr_code_png} alt="QR code for your authenticator app" width={180} height={180} className="rounded-md border border-line" />
          <p className="text-xs text-muted break-all">Can't scan? Enter this key manually: {setup.secret}</p>
          <Field label="Code from the app"><Input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required /></Field>
          <Button variant="primary" busy={busy}>Turn on two-factor</Button>
        </form>
      )}

      {enabled && !codes && (
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); run(async () => {
          await api("/me/mfa/disable", { method: "POST", body: { password, code } });
          toast("Two-factor authentication turned off");
          setPassword(""); setCode("");
          await onChange();
        }); }}>
          <p className="text-sm text-muted">To turn it off, confirm your password and a current code.</p>
          <Field label="Password"><Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required /></Field>
          <Field label="Code from the app or a backup code"><Input value={code} onChange={(e) => setCode(e.target.value)} required /></Field>
          <Button variant="danger" busy={busy}>Turn off two-factor</Button>
        </form>
      )}
    </section>
  );
}

function Sessions() {
  const [list, setList] = useState<any[]>([]);
  const [error, setError] = useState("");
  const load = useCallback(() => api("/me/sessions").then((r) => setList(r.data)).catch((e) => setError(describe(e))), []);
  useEffect(() => { load(); }, [load]);
  return (
    <section className="space-y-4">
      <h2 className="font-bold">Where you're signed in</h2>
      <Alert>{error}</Alert>
      <ul className="divide-y divide-line border-y border-line text-sm">
        {list.map((s) => (
          <li key={s.id} className="py-3 flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="font-semibold truncate">{device(s.user_agent)}{s.current && <span className="text-ok"> (this device)</span>}</p>
              <p className="text-muted">{s.tenant ? s.tenant.name : "Platform"}, {s.ip_address}, last active {fmtDate(s.last_used_at)}</p>
            </div>
            {!s.current && (
              <Button onClick={async () => {
                try { await api(`/me/sessions/${s.id}`, { method: "DELETE" }); toast("Signed out that device"); load(); } catch (e) { setError(describe(e)); }
              }}>Sign out</Button>
            )}
          </li>
        ))}
      </ul>
      {list.length > 1 && (
        <Button onClick={async () => {
          try { const r = await api("/me/sessions?keep_current=true", { method: "DELETE" }); toast(`Signed out ${r.data.revoked} other session(s)`); load(); } catch (e) { setError(describe(e)); }
        }}>Sign out all other devices</Button>
      )}
    </section>
  );
}

export default function AccountPage() {
  return <Suspense><Account /></Suspense>;
}
