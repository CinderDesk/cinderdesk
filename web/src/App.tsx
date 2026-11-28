import { Suspense, lazy, startTransition, useCallback, useEffect, useState } from "react";
import { Layout } from "./components/Layout";
import { useEventStream } from "./hooks/useEventStream";
import { refreshSession } from "./lib/api";
import { safeDecodeUriComponent } from "./lib/route";
import { useAuthStore } from "./store/auth";
import { usePresenceStore } from "./store/presence";
import { FleetView } from "./views/FleetView";
import DeviceDetailView from "./views/DeviceDetailView";
import { LoginView } from "./views/LoginView";

function isDevDemoMode(): boolean {
  return (
    import.meta.env.DEV &&
    typeof window !== "undefined" &&
    new URLSearchParams(window.location.search).get("demo") === "1"
  );
}

const AddressBookView = lazy(() => import("./views/AddressBookView"));
const GroupsView = lazy(() => import("./views/GroupsView"));
const UsersView = lazy(() => import("./views/UsersView"));
const SetupGuideView = lazy(() => import("./views/SetupGuideView"));
const AccountView = lazy(() => import("./views/AccountView"));
const SessionsView = lazy(() => import("./views/SessionsView"));
const AuditsView = lazy(() => import("./views/AuditsView"));
const SettingsView = lazy(() => import("./views/SettingsView"));

function RouteSpinner() {
  return (
    <div className="cinder-muted py-16 text-center text-sm">Loading view...</div>
  );
}

export function App() {
  const [path, setPath] = useState<string>(() => window.location.pathname || "/");
  const accessToken = useAuthStore((s) => s.accessToken);
  const userId = useAuthStore((s) => s.user?.id ?? null);
  const bootstrapped = useAuthStore((s) => s.bootstrapped);

  const navigate = useCallback((nextPath: string) => {
    if (window.location.pathname !== nextPath) {
      window.history.pushState(null, "", nextPath);
    }
    startTransition(() => {
      setPath(nextPath);
    });
  }, []);

  useEffect(() => {
    const onPopState = () => setPath(window.location.pathname || "/");
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  // Silent session bootstrap via HttpOnly rotating refresh cookie
  useEffect(() => {
    if (!bootstrapped) {
      if (isDevDemoMode()) {
        useAuthStore.getState().setSession("dev-demo-token", {
          id: "dev-demo-admin",
          username: "admin",
          display_name: "Administrator",
          email: "admin@cudev.ztoy.me",
          role: "admin",
          is_active: true,
          totp_enabled: true,
          must_change_password: false,
          has_password: true,
          password_changed_at: null,
          note: null,
          last_login_at: new Date().toISOString(),
          created_at: "2026-11-20T06:00:00Z",
        });
        const nowIso = new Date().toISOString();
        usePresenceStore.getState().hydrateSnapshotAndReplay("dev-demo", 1, [
          {
            peer_id: "185669937",
            online: true,
            last_ip: "119.180.16.85",
            last_seen_utc: nowIso,
          },
          {
            peer_id: "271429826",
            online: true,
            last_ip: "221.0.76.231",
            last_seen_utc: nowIso,
          },
          {
            peer_id: "270697900",
            online: true,
            last_ip: "221.0.76.231",
            last_seen_utc: nowIso,
          },
        ]);
        return;
      }
      void refreshSession();
    }
  }, [bootstrapped]);

  useEventStream();

  if (!bootstrapped) {
    return (
      <div className="cinder-muted flex min-h-screen items-center justify-center text-sm">
        Connecting to CinderDesk...
      </div>
    );
  }

  if (!accessToken || path === "/login") {
    return <LoginView onAuthenticated={() => navigate("/devices")} />;
  }

  const deviceMatch = /^\/devices\/([^/]+)$/.exec(path);

  // M2-03: Key the entire authenticated layout subtree by `userId` so cross-tab identity
  // switches immediately unmount and discard any locally mounted form drafts.
  return (
    <Layout key={userId ?? "anon"} currentPath={path} navigate={navigate}>
      <Suspense fallback={<RouteSpinner />}>
        {deviceMatch && deviceMatch[1] ? (
          <DeviceDetailView
            peerId={safeDecodeUriComponent(deviceMatch[1])}
            onBack={() => navigate("/devices")}
          />
        ) : path === "/address-book" ? (
          <AddressBookView />
        ) : path === "/groups" ? (
          <GroupsView />
        ) : path === "/users" ? (
          <UsersView />
        ) : path === "/sessions" ? (
          <SessionsView />
        ) : path === "/audits" ? (
          <AuditsView />
        ) : path === "/settings" ? (
          <SettingsView />
        ) : path === "/account" ? (
          <AccountView />
        ) : path === "/setup" ? (
          <SetupGuideView />
        ) : (
          <FleetView
            onSelectDevice={(peerId) =>
              navigate(`/devices/${encodeURIComponent(peerId)}`)
            }
          />
        )}
      </Suspense>
    </Layout>
  );
}
