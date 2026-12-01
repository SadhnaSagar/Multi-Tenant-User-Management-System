"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api, describe, tokenStore } from "@/lib/api";
import { useSession } from "@/lib/session";
import { initials, toast } from "./ui";

type NavItem = { href: string; label: string; perm?: string };

const tenantNav: NavItem[] = [
  { href: "/", label: "Overview", perm: "tenant:read" },
  { href: "/users", label: "People", perm: "user:read" },
  { href: "/roles", label: "Roles & access", perm: "role:read" },
  { href: "/invitations", label: "Invitations", perm: "invitation:read" },
  { href: "/api-keys", label: "API keys", perm: "apikey:read" },
  { href: "/audit", label: "Audit log", perm: "audit:read" },
  { href: "/settings", label: "Organization settings", perm: "tenant:read" },
];

const platformNav: NavItem[] = [
  { href: "/platform", label: "Organizations" },
  { href: "/platform/accounts", label: "All accounts" },
  { href: "/platform/audit", label: "Platform audit log" },
];

export function Shell({ children }: { children: React.ReactNode }) {
  const { me, loading, can, signIn, signOut } = useSession();
  const router = useRouter();
  const path = usePathname();
  const [switching, setSwitching] = useState(false);

  useEffect(() => {
    if (!loading && !me) router.replace("/login");
    if (!loading && me?.mfa_setup_required && path !== "/account") router.replace("/account?enrol=1");
  }, [loading, me, path, router]);

  if (loading || !me) {
    return <div className="min-h-screen grid place-items-center text-muted">Loading your workspace…</div>;
  }

  const nav = me.scope === "platform" ? platformNav : tenantNav.filter((n) => !n.perm || can(n.perm));
  const others = me.memberships.filter((m) => m.code !== me.tenant?.code && m.membership_status === "active" && m.tenant_status === "active");

  const switchTo = async (code: string) => {
    setSwitching(true);
    try {
      const d = (await api("/auth/switch-tenant", { method: "POST", body: { tenant_code: code } })).data;
      tokenStore.set({ access: d.access_token, refresh: d.refresh_token });
      await signIn(d.access_token, d.refresh_token);
      router.push("/");
      toast(`Switched to ${d.tenant.name}`);
    } catch (e) {
      toast(describe(e), "danger");
    } finally {
      setSwitching(false);
    }
  };

  return (
    <div className="min-h-screen md:grid md:grid-cols-[264px_1fr]">
      <aside className="border-b md:border-b-0 md:border-r border-line bg-surface md:min-h-screen flex flex-col">
        {/* Keycard: the organization this session is bound to */}
        <div className="p-5">
          <div className="relative rounded-xl border border-line bg-canvas px-4 pt-6 pb-4">
            <span aria-hidden className="absolute left-1/2 top-2 h-1.5 w-10 -translate-x-1/2 rounded-full bg-line" />
            {me.scope === "platform" ? (
              <>
                <p className="text-xs text-muted">Signed in to</p>
                <p className="font-bold text-lg leading-tight">Platform administration</p>
              </>
            ) : (
              <div className="flex items-center gap-3">
                <span className="grid h-11 w-11 shrink-0 place-items-center rounded-lg bg-cobalt text-white font-bold">
                  {initials(me.tenant!.name)}
                </span>
                <div className="min-w-0">
                  <p className="font-bold leading-tight line-clamp-2">{me.tenant!.name}</p>
                  <p className="text-xs text-muted">Organization code {me.tenant!.code}</p>
                </div>
              </div>
            )}
            {others.length > 0 && (
              <label className="mt-4 block">
                <span className="sr-only">Switch organization</span>
                <select
                  disabled={switching}
                  value=""
                  onChange={(e) => e.target.value && switchTo(e.target.value)}
                  className="w-full h-9 rounded-md border border-line bg-surface px-2 text-sm"
                >
                  <option value="">Switch organization…</option>
                  {others.map((m) => (
                    <option key={m.code} value={m.code}>
                      {m.name}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
        </div>

        <nav className="px-3 flex md:flex-col gap-0.5 overflow-x-auto" aria-label="Main">
          {nav.map((n) => {
            const active = n.href === "/" ? path === "/" : path.startsWith(n.href);
            return (
              <Link
                key={n.href}
                href={n.href}
                aria-current={active ? "page" : undefined}
                className={`whitespace-nowrap rounded-md px-3 py-2 text-sm font-semibold ${
                  active ? "bg-cobalt-soft text-cobalt" : "text-muted hover:text-ink hover:bg-canvas"
                }`}
              >
                {n.label}
              </Link>
            );
          })}
          <Link href="/account" className="md:hidden whitespace-nowrap rounded-md px-3 py-2 text-sm font-semibold text-muted">Your account</Link>
          <button onClick={signOut} className="md:hidden whitespace-nowrap rounded-md px-3 py-2 text-sm font-semibold text-muted">Sign out</button>
        </nav>

        <div className="mt-auto p-5 border-t border-line hidden md:block">
          <Link href="/account" className="flex items-center gap-3 group">
            <span className="grid h-9 w-9 place-items-center rounded-full bg-ink text-white text-sm font-bold">{initials(me.user.full_name)}</span>
            <span className="min-w-0">
              <span className="block text-sm font-semibold truncate group-hover:text-cobalt">{me.user.full_name}</span>
              <span className="block text-xs text-muted truncate">{me.roles.map((r) => r.name).join(", ") || me.user.email}</span>
            </span>
          </Link>
          <button onClick={signOut} className="mt-4 text-sm font-semibold text-muted hover:text-danger">
            Sign out
          </button>
        </div>
      </aside>
      <main className="px-5 py-8 md:px-10 md:py-10 max-w-6xl w-full">{children}</main>
    </div>
  );
}
