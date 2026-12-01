"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { Alert, Button, Field, Input } from "@/components/ui";
import { api, describe } from "@/lib/api";

type Preview = { email: string; full_name: string; tenant_name: string; tenant_code: string; account_exists: boolean };

function AcceptForm() {
  const token = useSearchParams().get("token") || "";
  const [preview, setPreview] = useState<Preview | null>(null);
  const [name, setName] = useState("");
  const [pw, setPw] = useState("");
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!token) return setError("This link is missing its token.");
    api(`/auth/invitations/${encodeURIComponent(token)}`)
      .then((r) => {
        setPreview(r.data);
        setName(r.data.full_name || "");
      })
      .catch((e) => setError(describe(e)));
  }, [token]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api("/auth/invitations/accept", { method: "POST", body: { token, full_name: name, password: pw } });
      setDone(true);
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  };

  if (done && preview) {
    return (
      <div className="space-y-5">
        <h1 className="text-xl font-bold">You joined {preview.tenant_name}</h1>
        <p className="text-muted">Sign in with organization code {preview.tenant_code}.</p>
        <Link href={`/login?org=${preview.tenant_code}`} className="inline-block text-cobalt font-semibold hover:underline">Go to sign in</Link>
      </div>
    );
  }
  if (!preview) {
    return (
      <div className="space-y-5">
        <h1 className="text-xl font-bold">Accept invitation</h1>
        {error ? <Alert>{error}</Alert> : <p className="text-muted">Checking your invitation…</p>}
      </div>
    );
  }
  return (
    <form onSubmit={submit} className="space-y-5">
      <div>
        <h1 className="text-xl font-bold">Join {preview.tenant_name}</h1>
        <p className="text-muted mt-1.5">
          {preview.account_exists
            ? `You already have an account as ${preview.email}. Accept to add this organization to it.`
            : `Create your account for ${preview.email}.`}
        </p>
      </div>
      <Alert>{error}</Alert>
      {!preview.account_exists && (
        <>
          <Field label="Full name">
            <Input value={name} onChange={(e) => setName(e.target.value)} required />
          </Field>
          <Field label="Password" hint="At least 8 characters with upper- and lowercase letters and a number, or your organization's stricter rules.">
            <Input type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} required />
          </Field>
        </>
      )}
      <Button variant="primary" busy={busy} className="w-full justify-center">Accept invitation</Button>
    </form>
  );
}

export default function AcceptInvitePage() {
  return (
    <Suspense>
      <AcceptForm />
    </Suspense>
  );
}
