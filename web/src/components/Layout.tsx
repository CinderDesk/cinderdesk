import { useEffect, useState, type ReactNode } from "react";
import {
  Activity,
  BookUser,
  Command,
  Download,
  FileSearch,
  KeyRound,
  LayoutDashboard,
  Layers,
  LogOut,
  Menu,
  Monitor,
  Moon,
  Settings,
  Sun,
  Terminal,
  Users,
  X,
} from "lucide-react";
import { type TranslationKey, useI18n } from "../i18n";
import { adminApi } from "../lib/api";
import { useAuthStore } from "../store/auth";
import { usePresenceStore } from "../store/presence";
import { CommandPalette } from "./CommandPalette";
import { LanguageSelector } from "./LanguageSelector";
import { StreamFreshnessPill } from "./StatusBadges";

interface NavLink {
  path: string;
  labelKey: TranslationKey;
  icon: typeof Monitor;
  adminOnly?: boolean;
  opOrAdminOnly?: boolean;
}

interface NavGroup {
  id: string;
  labelKey: TranslationKey;
  items: NavLink[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    id: "workspace",
    labelKey: "nav.groupWorkspace",
    items: [
      { path: "/overview", labelKey: "nav.overview", icon: LayoutDashboard },
      { path: "/devices", labelKey: "nav.fleet", icon: Monitor },
      { path: "/address-book", labelKey: "nav.addressBook", icon: BookUser },
    ],
  },
  {
    id: "monitoring",
    labelKey: "nav.groupMonitoring",
    items: [
      {
        path: "/sessions",
        labelKey: "nav.sessions",
        icon: Activity,
        opOrAdminOnly: true,
      },
      {
        path: "/audits",
        labelKey: "nav.audits",
        icon: FileSearch,
        opOrAdminOnly: true,
      },
    ],
  },
  {
    id: "admin",
    labelKey: "nav.groupAdmin",
    items: [
      {
        path: "/groups",
        labelKey: "nav.groups",
        icon: Layers,
        opOrAdminOnly: true,
      },
      { path: "/users", labelKey: "nav.users", icon: Users, adminOnly: true },
      {
        path: "/settings",
        labelKey: "nav.settings",
        icon: Settings,
        adminOnly: true,
      },
    ],
  },
  {
    id: "support",
    labelKey: "nav.groupSupport",
    items: [
      { path: "/account", labelKey: "nav.account", icon: KeyRound },
      { path: "/setup", labelKey: "nav.setup", icon: Terminal },
      { path: "/downloads", labelKey: "nav.downloads", icon: Download },
    ],
  },
];

export function Layout({
  currentPath,
  navigate,
  children,
}: {
  currentPath: string;
  navigate: (path: string) => void;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const user = useAuthStore((s) => s.user);
  const theme = useAuthStore((s) => s.theme);
  const toggleTheme = useAuthStore((s) => s.toggleTheme);
  const clearSession = useAuthStore((s) => s.clearSession);
  const freshness = usePresenceStore((s) => s.freshness);
  const onlineCount = usePresenceStore((s) => s.onlineCount);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // M2-13: Never pretend sign-out succeeded if the server failed to revoke the HttpOnly cookie.
  const handleLogout = async () => {
    if (loggingOut) return;
    setLoggingOut(true);
    setLogoutError(null);
    try {
      await adminApi.logout();
      usePresenceStore.getState().reset();
      clearSession();
      navigate("/login");
    } catch (err) {
      const msg =
        err instanceof Error && err.message
          ? err.message
          : t("common.networkError");
      setLogoutError(t("nav.logoutFailed", { msg }));
    } finally {
      setLoggingOut(false);
    }
  };

  const canSeeLink = (l: NavLink): boolean => {
    if (l.adminOnly) return user?.role === "admin";
    if (l.opOrAdminOnly) {
      return user?.role === "admin" || user?.role === "operator";
    }
    return true;
  };

  const visibleGroups = NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter(canSeeLink),
  })).filter((group) => group.items.length > 0);

  const isNavItemActive = (itemPath: string): boolean =>
    currentPath === itemPath ||
    (itemPath === "/overview" && currentPath === "/") ||
    (itemPath === "/devices" && currentPath.startsWith("/devices/"));

  const roleLabel =
    user?.role === "admin"
      ? t("common.roleAdmin")
      : user?.role === "operator"
        ? t("common.roleOperator")
        : user?.role
          ? t("common.roleUser")
          : "";

  return (
    <div className="flex h-full min-h-screen flex-col md:flex-row">
      {/* Desktop Sidebar */}
      <aside className="cinder-surface hidden w-60 shrink-0 flex-col border-y-0 border-l-0 md:flex">
        <div className="cinder-border flex h-14 items-center border-b px-5">
          <button
            type="button"
            onClick={() => navigate("/overview")}
            className="flex items-center gap-2.5 text-left transition-opacity hover:opacity-85"
          >
            <img
              src="/logo-128.png"
              alt=""
              aria-hidden="true"
              className="h-8 w-8 shrink-0"
            />
            <div className="leading-tight">
              <div className="text-sm font-semibold tracking-tight">
                CinderDesk
              </div>
              <div className="cinder-muted text-[11px]">{t("nav.controlPlane")}</div>
            </div>
          </button>
        </div>

        <nav
          className="flex-1 space-y-4 overflow-y-auto p-3"
          aria-label={t("nav.mainNavigation")}
        >
          {visibleGroups.map((group, groupIdx) => (
            <div
              key={group.id}
              className={
                groupIdx > 0 ? "cinder-border border-t pt-3.5" : undefined
              }
            >
              <div className="cinder-muted mb-1.5 px-3 text-[10px] font-semibold tracking-wider uppercase opacity-80">
                {t(group.labelKey)}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = isNavItemActive(item.path);
                  return (
                    <button
                      key={item.path}
                      type="button"
                      aria-current={active ? "page" : undefined}
                      onClick={() => navigate(item.path)}
                      className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                        active
                          ? "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                          : "cinder-muted hover:bg-black/5 hover:text-[var(--text-primary)] dark:hover:bg-white/5"
                      }`}
                    >
                      <Icon className="h-4 w-4 shrink-0" />
                      <span className="truncate">{t(item.labelKey)}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="cinder-border border-t p-3">
          <div className="cinder-elevated mb-2.5 rounded-lg px-3 py-2">
            <div className="truncate text-xs font-semibold">
              {user?.display_name || user?.username}
            </div>
            <div className="cinder-muted flex items-center justify-between gap-2 text-[11px]">
              <span className="truncate">@{user?.username}</span>
              <span className="shrink-0 uppercase">{roleLabel}</span>
            </div>
          </div>
          <button
            type="button"
            disabled={loggingOut}
            onClick={() => void handleLogout()}
            className="cinder-muted flex w-full items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium hover:bg-rose-500/10 hover:text-rose-600 disabled:opacity-60 dark:hover:text-rose-400"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>{loggingOut ? t("nav.signingOut") : t("nav.signOut")}</span>
          </button>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="cinder-surface flex h-14 shrink-0 items-center justify-between border-x-0 border-t-0 px-4 md:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              className="cinder-elevated rounded-lg p-1.5 md:hidden"
              aria-label={t("nav.toggleMenu")}
            >
              {mobileMenuOpen ? (
                <X className="h-4 w-4" />
              ) : (
                <Menu className="h-4 w-4" />
              )}
            </button>
            <span className="flex items-center gap-1.5 text-sm font-semibold md:hidden">
              <img
                src="/logo-128.png"
                alt=""
                aria-hidden="true"
                className="h-5 w-5 shrink-0"
              />
              CinderDesk
            </span>
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="cinder-elevated cinder-muted hidden items-center gap-2 rounded-lg px-3 py-1.5 text-xs hover:text-[var(--text-primary)] sm:flex"
            >
              <Command className="h-3.5 w-3.5" />
              <span>{t("nav.quickJump")}</span>
              <kbd className="cinder-surface rounded px-1.5 py-0.5 text-[10px]">
                ⌘K
              </kbd>
            </button>
          </div>

          <div className="flex items-center gap-2.5">
            <span className="cinder-muted hidden text-xs sm:inline">
              {t("nav.onlineCount", { count: onlineCount })}
            </span>
            <StreamFreshnessPill freshness={freshness} />
            <LanguageSelector />
            <button
              type="button"
              onClick={toggleTheme}
              className="cinder-elevated rounded-lg p-1.5 transition-colors hover:border-amber-500/40"
              aria-label={
                theme === "dark" ? t("nav.switchToLight") : t("nav.switchToDark")
              }
              title={
                theme === "dark" ? t("nav.switchToLight") : t("nav.switchToDark")
              }
            >
              {theme === "dark" ? (
                <Sun className="h-4 w-4 text-amber-400" />
              ) : (
                <Moon className="h-4 w-4 text-slate-700" />
              )}
            </button>
          </div>
        </header>

        {/* Mobile Nav Drawer */}
        {mobileMenuOpen && (
          <div className="cinder-surface border-x-0 border-t-0 p-3 md:hidden">
            <div className="space-y-3">
              {visibleGroups.map((group, groupIdx) => (
                <div
                  key={group.id}
                  className={
                    groupIdx > 0 ? "cinder-border border-t pt-2.5" : undefined
                  }
                >
                  <div className="cinder-muted mb-1 px-3 text-[10px] font-semibold tracking-wider uppercase opacity-80">
                    {t(group.labelKey)}
                  </div>
                  <div className="space-y-0.5">
                    {group.items.map((item) => {
                      const Icon = item.icon;
                      const active = isNavItemActive(item.path);
                      return (
                        <button
                          key={item.path}
                          type="button"
                          aria-current={active ? "page" : undefined}
                          onClick={() => {
                            navigate(item.path);
                            setMobileMenuOpen(false);
                          }}
                          className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                            active
                              ? "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                              : "hover:bg-amber-500/10"
                          }`}
                        >
                          <Icon className="h-4 w-4 shrink-0" />
                          <span>{t(item.labelKey)}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
              <div className="cinder-border border-t pt-2.5">
                <button
                  type="button"
                  onClick={() => void handleLogout()}
                  className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium text-rose-500"
                >
                  <LogOut className="h-4 w-4" />
                  {t("nav.signOut")}
                </button>
              </div>
            </div>
          </div>
        )}

        {logoutError && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-2 border-b border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-600 dark:text-rose-300 md:px-6"
          >
            <span>{logoutError}</span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={loggingOut}
                onClick={() => void handleLogout()}
                className="rounded-md bg-rose-600 px-2.5 py-1 font-medium text-white hover:bg-rose-500 disabled:opacity-60"
              >
                {t("nav.retrySignOut")}
              </button>
              <button
                type="button"
                onClick={() => setLogoutError(null)}
                className="rounded-md px-2 py-1 hover:bg-rose-500/20"
              >
                {t("common.dismiss")}
              </button>
            </div>
          </div>
        )}

        <main className="min-h-0 flex-1 overflow-y-auto p-4 md:p-6">
          {children}
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        navigate={navigate}
      />
    </div>
  );
}
