"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import type { ReactNode } from "react";
import { useAuth, useRequireUser } from "@/lib/auth";
import type { StreamStatus } from "@/lib/stream";
import { clean } from "@/lib/sanitize";

const NAV = [
  { href: "/", label: "Overview" },
  { href: "/detections/", label: "Detections" },
];

export function LiveBadge({ status }: { status: StreamStatus }) {
  const label =
    status === "live" ? "Live" : status === "reconnecting" ? "Reconnecting" : "Connecting";
  return (
    <span
      data-testid="live-status"
      data-status={status}
      className="inline-flex items-center gap-2 font-mono text-xs text-mute"
    >
      <span
        aria-hidden
        className={`h-2 w-2 rounded-full ${status === "live" ? "pulse bg-accent" : "bg-mute"}`}
      />
      {label}
    </span>
  );
}

/** Page frame for signed-in pages. Renders nothing sensitive until the login is confirmed. */
export function Shell({ children, right }: { children: ReactNode; right?: ReactNode }) {
  const user = useRequireUser();
  const { logout } = useAuth();
  const router = useRouter();
  const pathname = usePathname();

  if (!user) {
    return (
      <main className="grid min-h-screen place-items-center font-mono text-sm text-mute">
        Loading…
      </main>
    );
  }

  const onLogout = async () => {
    await logout();
    router.replace("/login/");
  };

  return (
    <div className="mx-auto flex min-h-screen max-w-6xl flex-col px-5">
      <header className="flex items-center justify-between gap-4 border-b border-line py-4">
        <div className="flex items-center gap-8">
          <Link href="/" className="font-mono text-sm tracking-wide text-accent">
            Haunted House Honeypot
          </Link>
          <nav className="flex gap-5 text-sm" aria-label="Main">
            {NAV.map((item) => {
              const active =
                item.href === "/"
                  ? pathname === "/" || pathname.startsWith("/session")
                  : pathname.startsWith(item.href.replace(/\/$/, ""));
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  aria-current={active ? "page" : undefined}
                  className={active ? "text-text" : "text-mute hover:text-text"}
                >
                  {item.label}
                </Link>
              );
            })}
          </nav>
        </div>
        <div className="flex items-center gap-4 text-sm">
          {right}
          <span className="font-mono text-xs text-mute" data-testid="whoami">
            {clean(user.username)} · {user.role}
          </span>
          <button
            type="button"
            onClick={onLogout}
            className="rounded border border-line px-3 py-1 text-mute hover:border-mute hover:text-text"
          >
            Log out
          </button>
        </div>
      </header>
      <main className="flex-1 py-8">{children}</main>
    </div>
  );
}
