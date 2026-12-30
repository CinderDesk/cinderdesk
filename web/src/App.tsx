import { Suspense, lazy, startTransition, useCallback, useEffect, useState } from "react";
import { Layout } from "./components/Layout";
import { useEventStream } from "./hooks/useEventStream";
import { useI18n } from "./i18n";
import { refreshSession } from "./lib/api";
import { safeDecodeUriComponent } from "./lib/route";
import { useAuthStore } from "./store/auth";
import { FleetView } from "./views/FleetView";
import DeviceDetailView from "./views/DeviceDetailView";
import { LoginView } from "./views/LoginView";

const OverviewView = lazy(() => import("./views/OverviewView"));
const AddressBookView = lazy(() => import("./views/AddressBookView"));
const GroupsView = lazy(() => import("./views/GroupsView"));
const UsersView = lazy(() => import("./views/UsersView"));
const SetupGuideView = lazy(() => import("./views/SetupGuideView"));
const DownloadsView = lazy(() => import("./views/DownloadsView"));
const AccountView = lazy(() => import("./views/AccountView"));
const SessionsView = lazy(() => import("./views/SessionsView"));
const AuditsView = lazy(() => import("./views/AuditsView"));
const SettingsView = lazy(() => import("./views/SettingsView"));
const WebClientView = lazy(() => import("./webclient/WebClientView"));

function RouteSpinner() {
  const { t } = useI18n();
  return (
    <div className="cinder-muted py-16 text-center text-sm">
      {t("common.loadingView")}
    </div>
  );
}

export function App() {
  const { t } = useI18n();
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

  const downloadsMatch = /^\/downloads(?:\/([^/]+))?\/?$/.exec(path);
  const requestedDownloadVersion = downloadsMatch?.[1]
    ? safeDecodeUriComponent(downloadsMatch[1])
    : undefined;

  // Silent session bootstrap via HttpOnly rotating refresh cookie (skipped on standalone public `/downloads`)
  useEffect(() => {
    if (!bootstrapped && !downloadsMatch) {
      void refreshSession();
    }
  }, [bootstrapped, downloadsMatch]);

  useEventStream();

  // Public standalone `/downloads` and `/downloads/:version` route: always renders without
  // the console sidebar layout so anonymous visitors and shared links never see console tabs.
  if (downloadsMatch) {
    return (
      <Suspense fallback={<RouteSpinner />}>
        <DownloadsView
          requestedVersion={requestedDownloadVersion}
          navigate={navigate}
        />
      </Suspense>
    );
  }

  if (!bootstrapped) {
    return (
      <div className="cinder-muted flex min-h-screen items-center justify-center text-sm">
        {t("common.connectingToServer")}
      </div>
    );
  }

  if (!accessToken || path === "/login") {
    return <LoginView onAuthenticated={() => navigate("/overview")} />;
  }

  const webClientMatch = /^\/webclient\/([^/]+)$/.exec(path);
  if (webClientMatch && webClientMatch[1]) {
    const targetPeer = safeDecodeUriComponent(webClientMatch[1]);
    return (
      <Suspense key={userId ?? "anon"} fallback={<RouteSpinner />}>
        <WebClientView
          peerId={targetPeer}
          onExit={() => navigate(`/devices/${encodeURIComponent(targetPeer)}`)}
        />
      </Suspense>
    );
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
            onConnectBrowser={(pid) =>
              navigate(`/webclient/${encodeURIComponent(pid)}`)
            }
          />
        ) : path === "/devices" ? (
          <FleetView
            onSelectDevice={(peerId) =>
              navigate(`/devices/${encodeURIComponent(peerId)}`)
            }
            onConnectBrowser={(peerId) =>
              navigate(`/webclient/${encodeURIComponent(peerId)}`)
            }
          />
        ) : path === "/address-book" ? (
          <AddressBookView
            onSelectDevice={(peerId) =>
              navigate(`/devices/${encodeURIComponent(peerId)}`)
            }
            onConnectBrowser={(peerId) =>
              navigate(`/webclient/${encodeURIComponent(peerId)}`)
            }
          />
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
          <OverviewView
            navigate={navigate}
            onSelectDevice={(peerId) =>
              navigate(`/devices/${encodeURIComponent(peerId)}`)
            }
            onConnectBrowser={(peerId) =>
              navigate(`/webclient/${encodeURIComponent(peerId)}`)
            }
          />
        )}
      </Suspense>
    </Layout>
  );
}
