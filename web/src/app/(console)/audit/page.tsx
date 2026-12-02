"use client";

import { AuditTable } from "@/components/audit-table";
import { PageHeader } from "@/components/ui";

export default function AuditPage() {
  return (
    <>
      <PageHeader
        title="Audit log"
        intro="Every sign-in, change to people, roles, permissions and settings, newest first. Entries can't be edited or deleted. Select a row for details."
      />
      <AuditTable endpoint="/audit-logs" exportable />
    </>
  );
}
