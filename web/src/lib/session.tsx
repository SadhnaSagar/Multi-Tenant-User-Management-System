"use client";

import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api, tokenStore } from "./api";

export type Me = {
  user: { id: string; email: string; full_name: string; mfa_enabled: boolean; is_platform_admin: boolean };
  scope: "tenant" | "platform";
  tenant?: { id: string; name: string; code: string };
  roles: { id: string; name: string; is_owner: boolean }[];
  permissions: string[];
  mfa_setup_required: boolean;
  memberships: { tenant_id: string; name: string; code: string; tenant_status: string; membership_status: string }[];
};

type Ctx = {
  me: Me | null;
  loading: boolean;
  can: (perm: string) => boolean;
  reload: () => Promise<void>;
  signIn: (access: string, refresh: string) => Promise<void>;
  signOut: () => Promise<void>;
};

const SessionContext = createContext<Ctx>(null as unknown as Ctx);

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);

  const reload = useCallback(async () => {
    if (!tokenStore.get()) {
      setMe(null);
      setLoading(false);
      return;
    }
    try {
      setMe((await api<{ data: Me }>("/me")).data);
    } catch {
      setMe(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    reload();
  }, [reload]);

  const signIn = async (access: string, refresh: string) => {
    tokenStore.set({ access, refresh });
    setLoading(true);
    await reload();
  };

  const signOut = async () => {
    try {
      await api("/auth/logout", { method: "POST" });
    } catch {
      /* already signed out */
    }
    tokenStore.clear();
    setMe(null);
    window.location.href = "/login";
  };

  const can = (perm: string) => !!me?.permissions.includes(perm);

  return <SessionContext.Provider value={{ me, loading, can, reload, signIn, signOut }}>{children}</SessionContext.Provider>;
}

export const useSession = () => useContext(SessionContext);
