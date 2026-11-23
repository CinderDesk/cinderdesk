import { Suspense, lazy, startTransition, useCallback, useEffect, useState } from "react";
import { Layout } from "./components/Layout";
import { useEventStream } from "./hooks/useEventStream";
import { refreshSession } from "./lib/api";
import { useAuthStore } from "./store/auth";
import { FleetView } from "./views/FleetView";
import { LoginView } from "./views/LoginView";

const DeviceDetailView = lazy(() => import("./views/DeviceDetailView"));
const AddressBookView = lazy(() => import("./views/AddressBookView"));
const UsersView = lazy(() => import("./views/UsersView"));
const SetupGuideView = lazy(() => import("./views/SetupGuideView"));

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
            peerId={decodeURIComponent(deviceMatch[1])}
            onBack={() => navigate("/devices")}
          />
        ) : path === "/address-book" ? (
          <AddressBookView />
        ) : path === "/users" ? (
          <UsersView />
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
