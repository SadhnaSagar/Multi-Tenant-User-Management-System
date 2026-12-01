export default function PublicLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen grid lg:grid-cols-[1fr_minmax(420px,520px)]">
      <section className="hidden lg:flex flex-col justify-between bg-ink text-white p-14">
        <p className="font-bold">Access console</p>
        <div className="max-w-md">
          <p className="text-2xl font-bold leading-tight tracking-tight">One account. Many organizations. Exactly the access each one grants.</p>
          <p className="mt-5 text-white/70 leading-relaxed">
            Your session is bound to a single organization. Roles, permissions and audit history never cross between them.
          </p>
        </div>
        <p className="text-sm text-white/50">Sessions expire after 15 minutes of token life and renew silently while you work.</p>
      </section>
      <section className="flex items-center justify-center p-6 sm:p-12 bg-surface">
        <div className="w-full max-w-sm">{children}</div>
      </section>
    </div>
  );
}
