"use client";

import Link from "next/link";
import { useState } from "react";
import { Alert, Button, Field, Input } from "@/components/ui";
import { api, describe } from "@/lib/api";

export default function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [sent, setSent] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api("/auth/password/forgot", { method: "POST", body: { email } });
      setSent(true);
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-5">
      <div>
        <h1 className="text-xl font-bold">Reset your password</h1>
        <p className="text-muted mt-1.5">We will e-mail you a link that works once and expires in 30 minutes.</p>
      </div>
      <Alert>{error}</Alert>
      {sent ? (
        <Alert tone="ok">If an account exists for {email}, a reset link is on its way. In the local setup, open Mailpit at localhost:8025.</Alert>
      ) : (
        <>
          <Field label="Email">
            <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus />
          </Field>
          <Button variant="primary" busy={busy} className="w-full justify-center">Send reset link</Button>
        </>
      )}
      <p className="text-sm"><Link href="/login" className="text-cobalt font-semibold hover:underline">Back to sign in</Link></p>
    </form>
  );
}
