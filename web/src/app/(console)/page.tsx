"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Alert, PageHeader } from "@/components/ui";
import { api, describe } from "@/lib/api";
import { useSession } from "@/lib/session";

type Stats = {
  users: { total: number; active: number; disabled: number; mfa_enabled: number; locked: number };
  roles: number;
  active_sessions: number;
  pending_invitations: number;
  active_api_keys: number;
  logins_last_30_days: { day: string; succeeded: number; failed: number }[];
};

export default function OverviewPage() {
  const { me, can } = useSession();
  const router = useRouter();
  const [stats, setStats] = useState<Stats | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    if (me?.scope === "platform") return router.replace("/platform");
    if (!can("tenant:read")) return;
    api("/tenant/stats").then((r) => setStats(r.data)).catch((e) => setError(describe(e)));
  }, [me, can, router]);

  if (me?.scope === "tenant" && !can("tenant:read")) {
    return (
      <>
        <PageHeader title={`Welcome, ${me.user.full_name.split(" ")[0]}`} intro="Your roles in this organization don't include any admin pages." />
        <p className="text-muted">
          Manage your profile, password and two-factor authentication in <Link className="text-cobalt font-semibold" href="/account">your account</Link>.
        </p>
      </>
    );
  }

  // Fixed 30-day axis so a quiet month still reads as a timeline.
  const days = Array.from({ length: 30 }, (_, i) => {
    const d = new Date();
    d.setUTCDate(d.getUTCDate() - (29 - i));
    const key = d.toISOString().slice(0, 10);
    return stats?.logins_last_30_days.find((x) => x.day === key) || { day: key, succeeded: 0, failed: 0 };
  });
  const max = Math.max(1, ...days.map((d) => d.succeeded + d.failed));
  const mfaShare = stats && stats.users.total ? Math.round((stats.users.mfa_enabled / stats.users.total) * 100) : 0;

  return (
    <>
      <PageHeader title={me?.tenant?.name || "Overview"} intro="Who has access, how they sign in, and what needs attention." />
      <Alert>{error}</Alert>
      {stats && (
        <>
          <dl className="grid grid-cols-2 lg:grid-cols-4 border-y border-line divide-x divide-line">
            {[
              { k: "People with access", v: stats.users.active, sub: `${stats.users.disabled} disabled`, href: "/users" },
              { k: "Using two-factor", v: `${mfaShare}%`, sub: `${stats.users.mfa_enabled} of ${stats.users.total} people`, href: "/settings" },
              { k: "Signed-in sessions", v: stats.active_sessions, sub: `${stats.users.locked} account${stats.users.locked === 1 ? "" : "s"} locked`, href: "/users" },
              { k: "Waiting to join", v: stats.pending_invitations, sub: `${stats.roles} roles, ${stats.active_api_keys} API keys`, href: "/invitations" },
            ].map((s) => (
              <Link key={s.k} href={s.href} className="px-5 py-5 hover:bg-surface first:pl-0 lg:first:pl-5">
                <dt className="text-sm text-muted">{s.k}</dt>
                <dd className="text-2xl font-bold tracking-tight mt-1">{s.v}</dd>
                <dd className="text-xs text-muted mt-1">{s.sub}</dd>
              </Link>
            ))}
          </dl>

          <section className="mt-10">
            <h2 className="font-bold">Sign-ins, last 30 days</h2>
            <p className="text-sm text-muted mt-1">Failed attempts are shown in red; repeated failures lock an account for 15 minutes.</p>
            {stats.logins_last_30_days.length === 0 ? (
              <p className="text-muted mt-6">No sign-ins recorded yet.</p>
            ) : (
              <>
              <div className="mt-6 flex items-end gap-1.5 h-44 border-b border-line" role="img" aria-label="Daily sign-ins chart">
                {days.map((d) => (
                  <div key={d.day} className="flex-1 min-w-2 flex flex-col justify-end h-full group relative">
                    <div className="bg-danger rounded-t-sm" style={{ height: `${(d.failed / max) * 100}%` }} />
                    <div className="bg-cobalt" style={{ height: `${(d.succeeded / max) * 100}%` }} />
                    <span className="pointer-events-none absolute -top-14 left-1/2 -translate-x-1/2 whitespace-nowrap rounded bg-ink px-2 py-1 text-xs text-white opacity-0 group-hover:opacity-100">
                      {d.day}: {d.succeeded} ok, {d.failed} failed
                    </span>
                  </div>
                ))}
              </div>
              <div className="flex justify-between text-xs text-muted mt-2">
                <span>{days[0].day}</span>
                <span>Today</span>
              </div>
              </>
            )}
          </section>
        </>
      )}
    </>
  );
}
