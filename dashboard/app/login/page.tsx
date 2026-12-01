"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";

function messageFor(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 401) return "Invalid username or password.";
    if (err.status === 429) {
      const wait = err.retryAfter ? ` Try again in ${Math.ceil(err.retryAfter / 60)} min.` : "";
      return `Too many failed attempts.${wait}`;
    }
    if (err.status === 503) return "The database is unavailable.";
  }
  return "Could not sign in. Check that the dashboard API is reachable.";
}

export default function LoginPage() {
  const { state, login } = useAuth();
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (state.status === "authenticated") router.replace("/");
  }, [state.status, router]);

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await login(username, password);
      setPassword("");
    } catch (err) {
      setError(messageFor(err));
      setPassword("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="grid min-h-screen place-items-center px-5">
      <form onSubmit={onSubmit} className="w-full max-w-sm" aria-labelledby="login-title">
        <p className="mb-1 font-mono text-sm text-accent">Haunted House Honeypot</p>
        <h1 id="login-title" className="mb-8 text-2xl font-medium">
          Sign in
        </h1>

        <label className="mb-4 block text-sm">
          <span className="mb-1 block text-mute">Username</span>
          <input
            name="username"
            autoComplete="username"
            required
            maxLength={64}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="w-full rounded border border-line bg-panel px-3 py-2 font-mono text-sm"
          />
        </label>

        <label className="mb-6 block text-sm">
          <span className="mb-1 block text-mute">Password</span>
          <input
            name="password"
            type="password"
            autoComplete="current-password"
            required
            maxLength={256}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded border border-line bg-panel px-3 py-2 font-mono text-sm"
          />
        </label>

        {error && (
          <p role="alert" className="mb-4 border-l-2 border-accent pl-3 text-sm">
            {error}
          </p>
        )}

        <button
          type="submit"
          disabled={busy}
          className="w-full rounded bg-accent px-3 py-2 text-sm font-medium text-ink hover:brightness-110 disabled:opacity-50"
        >
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </main>
  );
}
