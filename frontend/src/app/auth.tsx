import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { api, hasToken, setToken, setUnauthorizedHandler } from "../services/api";
import type { Role, User } from "../services/types";

interface AuthState {
  user: User | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  can: (perm: Permission) => boolean;
}

/** Mirrors backend RBAC for UI affordances only; the backend always enforces. */
export type Permission =
  | "project:create"
  | "project:write"
  | "source:write"
  | "environment:approve"
  | "migration:approve"
  | "secret:classify"
  | "audit:read"
  | "admin:users"
  | "source_server:manage"
  | "source_server:discover"
  | "environment:review"
  | "llm:admin"
  | "settings:admin";

const ROLE_PERMS: Record<Role, Permission[]> = {
  platform_admin: [
    "project:create", "project:write", "source:write", "environment:approve", "migration:approve", "secret:classify", "audit:read",
    "admin:users", "source_server:manage", "source_server:discover", "environment:review", "llm:admin",
    "settings:admin",
  ],
  migration_engineer: ["project:create", "project:write", "source:write", "secret:classify", "source_server:discover", "environment:review"],
  reviewer: ["environment:approve", "migration:approve", "secret:classify", "environment:review"],
  deployment_operator: [],
  auditor: ["audit:read"],
  viewer: [],
};

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  // After a reload the token comes back from sessionStorage: ask the server who it belongs to before
  // deciding between the app and the login page (an expired/revoked token just shows the login page).
  const [restoring, setRestoring] = useState(hasToken);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setToken(null);
      setUser(null);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    if (!restoring) return;
    let live = true;
    api.get<User>("/auth/me")
      .then((u) => { if (live) setUser(u); })
      .catch(() => { if (live) setToken(null); })
      .finally(() => { if (live) setRestoring(false); });
    return () => { live = false; };
  }, [restoring]);

  const login = useCallback(async (username: string, password: string) => {
    const res = await api.post<{ access_token: string }>("/auth/login", { username, password });
    setToken(res.access_token);
    setUser(await api.get<User>("/auth/me"));
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.post("/auth/logout");
    } finally {
      setToken(null);
      setUser(null);
    }
  }, []);

  const can = useCallback((perm: Permission) => !!user && ROLE_PERMS[user.role].includes(perm), [user]);

  if (restoring) {
    return <div role="status" className="flex h-screen items-center justify-center text-sm text-slate-500">Restoring your session…</div>;
  }
  return <AuthContext.Provider value={{ user, login, logout, can }}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
