"use client";

import { useCallback, useEffect, useState } from "react";
import { Alert, Button, Input, PageHeader, Pager, Table, Tag, fmtDate, toast } from "@/components/ui";
import { api, describe } from "@/lib/api";
import { useSession } from "@/lib/session";

type Account = { id: string; email: string; full_name: string; status: string; is_platform_admin: boolean; mfa_enabled: boolean; locked_until?: string; last_login_at?: string };

export default function AccountsPage() {
  const { me } = useSession();
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [data, setData] = useState<{ data: Account[]; pagination: any } | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      setData(await api(`/platform/users?${new URLSearchParams({ page: String(page), limit: "20", search })}`));
    } catch (e) {
      setError(describe(e));
    }
  }, [page, search]);
  useEffect(() => { const t = setTimeout(load, 200); return () => clearTimeout(t); }, [load]);

  const act = async (fn: () => Promise<unknown>, msg: string) => {
    try { await fn(); toast(msg); load(); } catch (e) { setError(describe(e)); }
  };

  return (
    <>
      <PageHeader title="All accounts" intro="Accounts across every organization. Disabling or deleting an account here signs the person out of all organizations." />
      <Input className="max-w-xs mb-4" placeholder="Search name or e-mail" value={search} onChange={(e) => { setSearch(e.target.value); setPage(1); }} aria-label="Search" />
      <Alert>{error}</Alert>
      <Table head={["Account", "Status", "Last sign-in", ""]} empty="No accounts match.">
        {data?.data.map((a) => {
          const locked = a.locked_until && new Date(a.locked_until) > new Date();
          const self = a.id === me?.user.id;
          return (
            <tr key={a.id}>
              <td><p className="font-semibold">{a.full_name}{a.is_platform_admin && <span className="text-muted font-normal"> (platform admin)</span>}</p><p className="text-muted">{a.email}</p></td>
              <td className="space-x-1">
                <Tag tone={a.status === "active" ? "ok" : "danger"}><span className="capitalize">{a.status}</span></Tag>
                {locked && <Tag tone="warn">Locked</Tag>}
                {a.mfa_enabled && <Tag>2FA</Tag>}
              </td>
              <td className="text-muted whitespace-nowrap">{fmtDate(a.last_login_at)}</td>
              <td className="text-right whitespace-nowrap space-x-2">
                {locked && <Button onClick={() => act(() => api(`/platform/users/${a.id}/unlock`, { method: "POST" }), `${a.full_name} unlocked`)}>Unlock</Button>}
                {!self && (
                  <Button onClick={() => act(() => api(`/platform/users/${a.id}`, { method: "PATCH", body: { status: a.status === "active" ? "disabled" : "active" } }),
                    a.status === "active" ? "Account disabled" : "Account enabled")}>
                    {a.status === "active" ? "Disable" : "Enable"}
                  </Button>
                )}
                {!self && (
                  <Button variant="danger" onClick={() => confirm(`Delete ${a.email} from the whole platform?`) &&
                    act(() => api(`/platform/users/${a.id}`, { method: "DELETE" }), "Account deleted")}>Delete</Button>
                )}
              </td>
            </tr>
          );
        })}
      </Table>
      {data && <Pager page={data.pagination.page} totalPages={data.pagination.total_pages} total={data.pagination.total} onPage={setPage} />}
    </>
  );
}
