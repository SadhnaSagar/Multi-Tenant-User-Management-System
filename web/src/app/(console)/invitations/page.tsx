"use client";

import { useCallback, useEffect, useState } from "react";
import { Alert, Button, PageHeader, Pager, Select, Table, Tag, fmtDate, toast } from "@/components/ui";
import { api, describe } from "@/lib/api";
import { useSession } from "@/lib/session";

type Inv = { id: string; email: string; full_name: string; status: string; roles: { id: string; name: string }[]; expires_at: string; created_at: string };

const tone: Record<string, "ok" | "warn" | "neutral" | "danger"> = { pending: "warn", accepted: "ok", revoked: "danger", expired: "neutral" };

export default function InvitationsPage() {
  const { can } = useSession();
  const [status, setStatus] = useState("pending");
  const [page, setPage] = useState(1);
  const [data, setData] = useState<{ data: Inv[]; pagination: any } | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    const p = new URLSearchParams({ page: String(page), limit: "20" });
    if (status) p.set("status", status);
    try {
      setData(await api(`/invitations?${p}`));
    } catch (e) {
      setError(describe(e));
    }
  }, [page, status]);
  useEffect(() => { load(); }, [load]);

  const act = async (fn: () => Promise<unknown>, msg: string) => {
    try {
      await fn();
      toast(msg);
      load();
    } catch (e) {
      setError(describe(e));
    }
  };

  return (
    <>
      <PageHeader title="Invitations" intro="People who were invited but haven't joined yet. Resending issues a new link and the old one stops working." />
      <div className="mb-4">
        <Select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} aria-label="Status">
          <option value="pending">Waiting to join</option>
          <option value="accepted">Joined</option>
          <option value="expired">Expired</option>
          <option value="revoked">Revoked</option>
          <option value="">All</option>
        </Select>
      </div>
      <Alert>{error}</Alert>
      <Table head={["Invited", "Roles on joining", "Status", "Expires", ""]} empty="No invitations in this view. Invite people from the People page.">
        {data?.data.map((i) => (
          <tr key={i.id}>
            <td><p className="font-semibold">{i.full_name || i.email}</p>{i.full_name && <p className="text-muted">{i.email}</p>}</td>
            <td>{i.roles.map((r) => r.name).join(", ") || <span className="text-muted">No role</span>}</td>
            <td><Tag tone={tone[i.status]}><span className="capitalize">{i.status}</span></Tag></td>
            <td className="text-muted whitespace-nowrap">{fmtDate(i.expires_at)}</td>
            <td className="text-right whitespace-nowrap space-x-2">
              {(i.status === "pending" || i.status === "expired") && can("invitation:create") && (
                <Button onClick={() => act(() => api(`/invitations/${i.id}/resend`, { method: "POST" }), `New link sent to ${i.email}`)}>Resend</Button>
              )}
              {i.status === "pending" && can("invitation:delete") && (
                <Button variant="danger" onClick={() => act(() => api(`/invitations/${i.id}`, { method: "DELETE" }), "Invitation revoked")}>Revoke</Button>
              )}
            </td>
          </tr>
        ))}
      </Table>
      {data && <Pager page={data.pagination.page} totalPages={data.pagination.total_pages} total={data.pagination.total} onPage={setPage} />}
    </>
  );
}
