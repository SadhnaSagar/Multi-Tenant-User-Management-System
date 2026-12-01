"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { Alert, Button, Field, Input } from "@/components/ui";
import { api, ApiError, describe } from "@/lib/api";
import { useSession } from "@/lib/session";

const demo = [
  { email: "owner@neosofttech.test", org: "neosofttech", note: "Owner, full access" },
  { email: "manager@neosofttech.test", org: "neosofttech", note: "Manager, cannot delete" },
  { email: "ravi@example.test", org: "neosofttech", note: "Member of two organizations" },
  { email: "owner@airtel.test", org: "airtel", note: "Owner of another organization" },
  { email: "admin@platform.local", org: "", note: "Platform admin (Admin@12345)" },
];

function LoginForm() {
  const { signIn } = useSession();
  const router = useRouter();
  const params = useSearchParams();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [org, setOrg] = useState(params.get("org") || "");
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState(params.get("expired") ? "Your session ended. Sign in again." : "");
  const [busy, setBusy] = useState(false);

  const finish = async (d: any) => {
    await signIn(d.access_token, d.refresh_token);
    router.replace(d.scope === "platform" ? "/platform" : d.mfa_setup_required ? "/account?enrol=1" : "/");
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      if (mfaToken) {
        const d = (await api("/auth/login/mfa", { method: "POST", body: { mfa_token: mfaToken, code } })).data;
        await finish(d);
      } else {
        const d = (await api("/auth/login", { method: "POST", body: { email, password, tenant_code: org || undefined } })).data;
        if (d.mfa_required) setMfaToken(d.mfa_token);
        else await finish(d);
      }
    } catch (err) {
      if (err instanceof ApiError && err.code === "ACCOUNT_LOCKED") {
        const until = (err.details as any)?.locked_until;
        setError(`Too many failed attempts. Try again after ${until ? new Date(until).toLocaleTimeString() : "15 minutes"}, or reset your password.`);
      } else setError(describe(err));
    } finally {
      setBusy(false);
    }
  };

  if (mfaToken) {
    return (
      <form onSubmit={submit} className="space-y-5">
        <div>
          <h1 className="text-xl font-bold">Enter your authentication code</h1>
          <p className="text-muted mt-1.5">Open your authenticator app, or use one of your backup codes.</p>
        </div>
        <Alert>{error}</Alert>
        <Field label="6-digit code or backup code">
          <Input autoFocus inputMode="text" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required />
        </Field>
        <Button variant="primary" busy={busy} className="w-full justify-center">Verify and sign in</Button>
        <button type="button" className="text-sm text-muted hover:text-ink" onClick={() => setMfaToken(null)}>
          Use a different account
        </button>
      </form>
    );
  }

  return (
    <form onSubmit={submit} className="space-y-5">
      <div>
        <h1 className="text-xl font-bold">Sign in to your organization</h1>
        <p className="text-muted mt-1.5">Use the organization code your administrator gave you.</p>
      </div>
      <Alert>{error}</Alert>
      <Field label="Email">
        <Input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required />
      </Field>
      <Field label="Password">
        <Input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
      </Field>
      <Field label="Organization code" hint="Platform administrators leave this empty.">
        <Input value={org} onChange={(e) => setOrg(e.target.value.toLowerCase())} placeholder="neosofttech" />
      </Field>
      <Button variant="primary" busy={busy} className="w-full justify-center">Sign in</Button>
      <p className="text-sm">
        <Link href="/forgot-password" className="text-cobalt font-semibold hover:underline">Forgot your password?</Link>
      </p>

      <details className="rounded-md border border-line p-3 text-sm">
        <summary className="cursor-pointer font-semibold">Demo accounts</summary>
        <p className="text-muted mt-2">Password for all: Passw0rd! (except the platform admin).</p>
        <ul className="mt-2 space-y-1">
          {demo.map((d) => (
            <li key={d.email}>
              <button
                type="button"
                className="text-left hover:text-cobalt"
                onClick={() => {
                  setEmail(d.email);
                  setOrg(d.org);
                  setPassword(d.email.startsWith("admin@platform") ? "Admin@12345" : "Passw0rd!");
                }}
              >
                <span className="font-semibold">{d.email}</span> <span className="text-muted">{d.note}</span>
              </button>
            </li>
          ))}
        </ul>
      </details>
    </form>
  );
}

export default function LoginPage() {
  return (
    <Suspense>
      <LoginForm />
    </Suspense>
  );
}
