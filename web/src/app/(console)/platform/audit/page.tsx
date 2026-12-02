"use client";

import { AuditTable } from "@/components/audit-table";
import { PageHeader } from "@/components/ui";

export default function PlatformAuditPage() {
  return (
    <>
      <PageHeader title="Platform audit log" intro="Events from every organization, including platform-level actions such as creating or suspending organizations." />
      <AuditTable endpoint="/platform/audit-logs" />
    </>
  );
}
