import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../app/auth";
import { roleLabel } from "../app/roles";
import { ChangePasswordDialog } from "../components/ChangePasswordDialog";
import { ErrorBoundary } from "../components/ErrorBoundary";
import { cx, Icon, Logo } from "../components/ui";

function NavItem({ to, icon, children, end }: { to: string; icon: string; children: string; end?: boolean }) {
  return (
    <NavLink to={to} end={end} className={({ isActive }) => cx(
      "group flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm font-medium transition-colors",
      isActive ? "bg-white/10 text-white" : "text-slate-400 hover:bg-white/5 hover:text-white")}>
      <Icon name={icon} className="h-[18px] w-[18px] opacity-80 group-hover:opacity-100" />
      {children}
    </NavLink>
  );
}

function Section({ children }: { children: string }) {
  return (
    <div className="hidden px-2.5 pb-1 pt-4 text-[11px] font-semibold uppercase tracking-wider text-slate-500 first:pt-2 lg:block">
      {children}
    </div>
  );
}

/** Account menu: who am I, change password (local accounts only), sign out. */
function UserMenu({ dark, placement }: { dark?: boolean; placement: "up" | "down" }) {
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const [pwOpen, setPwOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const directory = user?.auth_source === "ad";
  const name = user?.display_name || user?.username || "";
  const initials = name.split(/[\s._-]+/).filter(Boolean).map((p) => p[0]).join("").slice(0, 2).toUpperCase() || "?";

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("mousedown", onDown); document.removeEventListener("keydown", onKey); };
  }, [open]);

  return (
    <div ref={box} className="relative">
      <button onClick={() => setOpen((o) => !o)} aria-haspopup="menu" aria-expanded={open} aria-label="Account menu"
        className={cx("flex w-full items-center gap-2.5 rounded-md px-1.5 py-1.5 text-left transition-colors",
          dark ? "hover:bg-white/5" : "hover:bg-slate-100")}>
        <span className={cx("flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-xs font-semibold",
          dark ? "bg-indigo-500/20 text-indigo-200" : "bg-indigo-50 text-indigo-700")}>{initials}</span>
        <span className="min-w-0 flex-1 leading-tight">
          <span className={cx("block truncate text-sm font-medium", dark ? "text-white" : "text-slate-800")}>{name}</span>
          <span className={cx("block truncate text-xs", dark ? "text-slate-400" : "text-slate-500")}>{roleLabel(user?.role ?? "")}</span>
        </span>
        <Icon name="chevronRight" className={cx("transition-transform", dark ? "text-slate-500" : "text-slate-400",
          open ? (placement === "up" ? "-rotate-90" : "rotate-90") : "")} />
      </button>
      {open && (
        <div role="menu" className={cx("absolute z-30 w-64 overflow-hidden rounded-lg bg-white text-sm shadow-xl ring-1 ring-slate-900/10",
          placement === "up" ? "bottom-full left-0 mb-2" : "right-0 top-full mt-2")}>
          <div className="border-b border-slate-100 px-4 py-3">
            <div className="truncate font-medium text-slate-900">{name}</div>
            <div className="truncate text-xs text-slate-500">
              {user?.username} · {directory ? "Active Directory account" : "Local account"}
            </div>
          </div>
          {directory ? (
            <p className="px-4 py-2.5 text-xs text-slate-500">
              Your password is managed in Active Directory. Change it there (e.g. Ctrl+Alt+Del on Windows).
            </p>
          ) : (
            <button role="menuitem" onClick={() => { setOpen(false); setPwOpen(true); }}
              className="flex w-full items-center gap-2 px-4 py-2.5 text-left text-slate-700 hover:bg-slate-50">
              <Icon name="key" className="text-slate-400" /> Change password
            </button>
          )}
          <button role="menuitem" onClick={() => void logout()}
            className="flex w-full items-center gap-2 border-t border-slate-100 px-4 py-2.5 text-left text-slate-700 hover:bg-slate-50">
            <Icon name="logout" className="text-slate-400" /> Sign out
          </button>
        </div>
      )}
      {pwOpen && <ChangePasswordDialog onClose={() => setPwOpen(false)} />}
    </div>
  );
}

export function AppLayout() {
  const { can } = useAuth();
  const location = useLocation();
  const admin = can("admin:users") || can("llm:admin") || can("settings:admin");
  return (
    <div className="min-h-screen bg-slate-50 lg:pl-60">
      <aside className="flex flex-col bg-slate-900 lg:fixed lg:inset-y-0 lg:left-0 lg:w-60">
        <div className="flex items-center justify-between gap-2.5 px-4 py-4">
          <div className="flex items-center gap-2.5">
            <Logo />
            <div className="leading-tight">
              <div className="text-sm font-semibold text-white">Container Migration</div>
              <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Platform</div>
            </div>
          </div>
          <div className="lg:hidden"><MobileAccount /></div>
        </div>
        <nav className="flex gap-1 overflow-x-auto px-3 pb-3 lg:flex-1 lg:flex-col lg:overflow-y-auto" aria-label="Main">
          <NavItem to="/" end icon="home">Dashboard</NavItem>
          {can("source_server:discover") && (
            <>
              <Section>Migration</Section>
              <NavItem to="/migrate" icon="cube">Migrate</NavItem>
              <NavItem to="/source-servers" icon="server">Docker servers</NavItem>
            </>
          )}
          <Section>Workspace</Section>
          <NavItem to="/projects" icon="folder">Projects</NavItem>
          {admin && <Section>Administration</Section>}
          {can("admin:users") && <NavItem to="/admin/users" icon="users">Users</NavItem>}
          {can("settings:admin") && <NavItem to="/admin/settings" icon="cog">Settings</NavItem>}
          {can("llm:admin") && <NavItem to="/admin/llm" icon="sparkles">AI providers</NavItem>}
        </nav>
        <div className="hidden border-t border-white/10 p-3 lg:block">
          <UserMenu dark placement="up" />
        </div>
      </aside>
      <main className="mx-auto max-w-[88rem] px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
        <ErrorBoundary resetKey={location.pathname}>
          <Outlet />
        </ErrorBoundary>
      </main>
    </div>
  );
}

function MobileAccount() {
  return <div className="w-48"><UserMenu dark placement="down" /></div>;
}
