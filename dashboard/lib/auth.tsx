"use client";

import { useRouter } from "next/navigation";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  ApiError,
  getJson,
  postLogin,
  postLogout,
  setCsrfToken,
  setUnauthorizedHandler,
} from "./api";
import type { UserInfo } from "./types";

type AuthState =
  | { status: "loading"; user: null }
  | { status: "anonymous"; user: null }
  | { status: "authenticated"; user: UserInfo };

interface AuthContextValue {
  state: AuthState;
  /** Re-read GET /api/me (also the source of the CSRF token). */
  refresh: () => Promise<void>;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({ status: "loading", user: null });

  const refresh = useCallback(async () => {
    try {
      const me = await getJson<UserInfo>("/api/me");
      setCsrfToken(me.csrf_token);
      setState({ status: "authenticated", user: me });
    } catch (err) {
      setCsrfToken(null);
      // A failed /me because the server is down is not "logged out", but the UI cannot do
      // anything useful either way, so both lead to the login page, which shows errors.
      if (!(err instanceof ApiError) || err.status !== 401) console.warn("auth check failed");
      setState({ status: "anonymous", user: null });
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setCsrfToken(null);
      setState({ status: "anonymous", user: null });
    });
    void refresh();
    return () => setUnauthorizedHandler(null);
  }, [refresh]);

  const login = useCallback(
    async (username: string, password: string) => {
      await postLogin(username, password);
      await refresh(); // the CSRF token is read from /api/me, not from the login response
    },
    [refresh],
  );

  const logout = useCallback(async () => {
    try {
      await postLogout();
    } finally {
      setCsrfToken(null);
      setState({ status: "anonymous", user: null });
    }
  }, []);

  const value = useMemo(() => ({ state, refresh, login, logout }), [state, refresh, login, logout]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}

/** For protected pages: returns the user once known, and sends anonymous visitors to /login/. */
export function useRequireUser(): UserInfo | null {
  const { state } = useAuth();
  const router = useRouter();
  useEffect(() => {
    if (state.status === "anonymous") router.replace("/login/");
  }, [state.status, router]);
  return state.user;
}
