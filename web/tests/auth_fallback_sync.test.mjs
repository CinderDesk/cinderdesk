import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "vite";

const WEB_ROOT = resolve(import.meta.dirname, "..");

/**
 * Bundles `src/lib/api.ts` + `src/store/auth.ts` once into an isolated ESM bundle via Vite
 * so each test can evaluate a fresh browser-tab instance with Web Locks & BroadcastChannel disabled.
 */
async function createBundledHarness() {
  const dir = mkdtempSync(join(tmpdir(), "cinderdesk-web-auth-test-"));
  const entryFile = join(dir, "entry.ts");
  writeFileSync(
    entryFile,
    `export * from ${JSON.stringify(resolve(WEB_ROOT, "src/lib/api.ts"))};\nexport * from ${JSON.stringify(resolve(WEB_ROOT, "src/lib/route.ts"))};\nexport * from ${JSON.stringify(resolve(WEB_ROOT, "src/lib/fleetFocus.ts"))};\nexport * from ${JSON.stringify(resolve(WEB_ROOT, "src/lib/fleetQuery.ts"))};\nexport * from ${JSON.stringify(resolve(WEB_ROOT, "src/lib/presenceQueue.ts"))};\nexport * from ${JSON.stringify(resolve(WEB_ROOT, "src/store/presence.ts"))};\nexport { useAuthStore } from ${JSON.stringify(resolve(WEB_ROOT, "src/store/auth.ts"))};\n`,
  );
  await build({
    root: WEB_ROOT,
    configFile: false,
    logLevel: "silent",
    build: {
      outDir: dir,
      emptyOutDir: false,
      minify: false,
      lib: {
        entry: entryFile,
        formats: ["es"],
        fileName: () => "bundle.mjs",
      },
    },
  });
  return { dir, outFile: join(dir, "bundle.mjs") };
}

function makeFakeBrowserEnv({ storageThrows = false } = {}) {
  const backing = new Map();
  const listeners = new Map();

  const localStorage = {
    getItem(key) {
      if (storageThrows) throw new Error("SecurityError: storage disabled");
      return backing.has(key) ? backing.get(key) : null;
    },
    setItem(key, value) {
      if (storageThrows) throw new Error("QuotaExceededError: storage disabled");
      backing.set(key, String(value));
    },
    removeItem(key) {
      if (storageThrows) throw new Error("SecurityError: storage disabled");
      backing.delete(key);
    },
  };

  const windowObj = {
    setInterval,
    clearInterval,
    addEventListener(type, fn) {
      const list = listeners.get(type) ?? [];
      list.push(fn);
      listeners.set(type, list);
    },
    dispatchStorage(key, newValue) {
      for (const fn of listeners.get("storage") ?? []) {
        fn({ key, newValue });
      }
    },
  };

  // Install globals with BOTH Web Locks and BroadcastChannel absent
  globalThis.window = windowObj;
  globalThis.document = {
    documentElement: {
      classList: {
        toggle() {},
        add() {},
        remove() {},
      },
    },
  };
  Object.defineProperty(globalThis, "localStorage", {
    value: localStorage,
    configurable: true,
    writable: true,
  });
  Object.defineProperty(globalThis, "navigator", {
    value: {},
    configurable: true,
    writable: true,
  });
  Object.defineProperty(globalThis, "BroadcastChannel", {
    value: undefined,
    configurable: true,
    writable: true,
  });

  return { backing, windowObj, localStorage };
}

const USER_1 = {
  id: "u-1",
  username: "alice",
  email: null,
  display_name: "Alice",
  role: "user",
  is_active: true,
  totp_enabled: false,
  must_change_password: false,
  has_password: true,
  password_changed_at: "2026-11-22T00:00:00Z",
  note: null,
  last_login_at: null,
  created_at: "2026-11-22T00:00:00Z",
};

const USER_2 = {
  id: "u-2",
  username: "bob",
  email: null,
  display_name: "Bob",
  role: "user",
  is_active: true,
  totp_enabled: false,
  must_change_password: false,
  has_password: true,
  password_changed_at: "2026-11-22T00:00:00Z",
  note: null,
  last_login_at: null,
  created_at: "2026-11-22T00:00:00Z",
};

const harness = await createBundledHarness();

test.after(() => {
  rmSync(harness.dir, { recursive: true, force: true });
});

test("R03: fallback lock serializes across lease renewals (>10s equivalent) and fails closed on timeout", async () => {
  const { backing, windowObj } = makeFakeBrowserEnv();
  let fetchCount = 0;
  const order = [];
  globalThis.fetch = async (url) => {
    fetchCount += 1;
    order.push(`fetch:${url}`);
    return new Response(
      JSON.stringify({
        kind: "authenticated",
        access_token: "tok-bob",
        expires_in: 900,
        user: USER_2,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=r03-timeout`);
  // Scale 8s lease / 2s renew / 60s wait down proportionally for fast deterministic test
  mod.__setFallbackLockTimingsForTests({
    leaseMs: 100,
    renewMs: 30,
    waitBudgetMs: 350,
  });

  // 1. Another tab holds the lock and renews it beyond leaseMs (160ms > 100ms lease)
  const remoteOwner = "other-tab:1";
  backing.set(
    "cinderdesk_auth_session_lock",
    JSON.stringify({ owner: remoteOwner, expiresAt: Date.now() + 100 }),
  );
  const remoteRenew = setInterval(() => {
    backing.set(
      "cinderdesk_auth_session_lock",
      JSON.stringify({ owner: remoteOwner, expiresAt: Date.now() + 100 }),
    );
  }, 30);

  const loginPromise = mod.adminApi.login("bob", "Pass!1234").then((res) => {
    order.push("tabA:login-done");
    return res;
  });

  await new Promise((r) => setTimeout(r, 150));
  // Tab A MUST still be waiting — ZERO cookie-mutating fetch issued while remote tab holds lock!
  assert.equal(fetchCount, 0, "R03: must not issue fetch while another tab holds renewed lock");

  // Remote tab releases lock -> Tab A acquires in strict serial order
  clearInterval(remoteRenew);
  order.push("remote:released");
  backing.delete("cinderdesk_auth_session_lock");

  const loginRes = await loginPromise;
  assert.equal(loginRes.kind, "authenticated");
  assert.deepEqual(order, [
    "remote:released",
    "fetch:/admin/api/auth/login",
    "tabA:login-done",
  ]);
  assert.equal(mod.useAuthStore.getState().user?.id, "u-2");

  // 2. Hard timeout exceeded -> MUST fail closed (AuthLockError) with ZERO cookie mutation!
  mod.__setFallbackLockTimingsForTests({
    leaseMs: 100,
    renewMs: 30,
    waitBudgetMs: 120,
  });
  backing.set(
    "cinderdesk_auth_session_lock",
    JSON.stringify({ owner: "stuck-live-tab", expiresAt: Date.now() + 5_000 }),
  );
  const beforeFetches = fetchCount;
  await assert.rejects(
    () => mod.adminApi.login("alice", "Pass!1234"),
    (err) => err instanceof mod.AuthLockError && err.reason === "timeout" && err.retryable === true,
  );
  assert.equal(
    fetchCount,
    beforeFetches,
    "R03: timed-out login MUST NOT execute cookie-mutating fetch unlocked",
  );

  // refreshSession on lock timeout returns null without calling fetch or writing logout marker
  const markerBefore = backing.get("cinderdesk_auth_sync_marker");
  const refreshed = await mod.refreshSession();
  assert.equal(refreshed, null);
  assert.equal(fetchCount, beforeFetches);
  assert.equal(backing.get("cinderdesk_auth_sync_marker"), markerBefore);
  void windowObj;
});

test("R03: storage unavailable fails closed with predictable recovery and zero unlocked cookie writes", async () => {
  makeFakeBrowserEnv({ storageThrows: true });
  let fetchCount = 0;
  globalThis.fetch = async () => {
    fetchCount += 1;
    return new Response("{}", { status: 200 });
  };

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=r03-storage`);
  await assert.rejects(
    () => mod.adminApi.login("alice", "Pass!1234"),
    (err) =>
      err instanceof mod.AuthLockError &&
      err.reason === "storage_unavailable" &&
      err.retryable === true,
  );
  assert.equal(fetchCount, 0, "R03: login must not bypass lock when storage throws");

  const tok = await mod.refreshSession();
  assert.equal(tok, null);
  assert.equal(fetchCount, 0, "R03: refreshSession must not bypass lock when storage throws");
  assert.equal(mod.useAuthStore.getState().bootstrapped, true);
});

test("R04: without BroadcastChannel, queued refresh converges to new principal after storage switch", async () => {
  const { backing, windowObj } = makeFakeBrowserEnv();
  let currentCookieUser = USER_1;
  let refreshCalls = 0;

  globalThis.fetch = async (url, init) => {
    if (url === "/admin/api/auth/refresh") {
      refreshCalls += 1;
      const u = currentCookieUser;
      return new Response(
        JSON.stringify({
          kind: "authenticated",
          access_token: `tok-${u.id}-${refreshCalls}`,
          expires_in: 900,
          user: u,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url === "/admin/api/auth/me") {
      const auth = new Headers(init?.headers).get("Authorization");
      return new Response(JSON.stringify({ ...currentCookieUser, seenAuth: auth }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    throw new Error(`unexpected url ${url}`);
  };

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=r04-queued`);
  mod.__setFallbackLockTimingsForTests({ leaseMs: 200, renewMs: 50, waitBudgetMs: 2000 });
  mod.useAuthStore.getState().setSession("tok-u1-initial", USER_1);

  // Another tab holds the lock while switching account from USER_1 -> USER_2
  backing.set(
    "cinderdesk_auth_session_lock",
    JSON.stringify({ owner: "tab-b", expiresAt: Date.now() + 500 }),
  );

  // Tab A's refresh is ALREADY QUEUED waiting for the fallback lock
  const pendingRefresh = mod.refreshSession();
  await new Promise((r) => setTimeout(r, 40));

  // Tab B finishes switching the shared HttpOnly cookie to USER_2, writes sync marker, releases lock
  currentCookieUser = USER_2;
  const markerStr = JSON.stringify({
    type: "session",
    ts: Date.now() + 100,
    tabId: "tab-b",
    userId: USER_2.id,
  });
  backing.set("cinderdesk_auth_sync_marker", markerStr);
  windowObj.dispatchStorage("cinderdesk_auth_sync_marker", markerStr);
  backing.delete("cinderdesk_auth_session_lock");

  const finalToken = await pendingRefresh;
  assert.ok(finalToken && finalToken.startsWith("tok-u-2-"), `expected user-2 token, got ${finalToken}`);
  assert.equal(
    mod.useAuthStore.getState().user?.id,
    USER_2.id,
    "R04: queued refresh MUST converge to new principal USER_2 instead of returning null",
  );
  const me = await mod.adminApi.me();
  assert.equal(me.id, USER_2.id);
});

test("R04: without BroadcastChannel, in-flight refresh converges to new principal after storage switch", async () => {
  const { backing, windowObj } = makeFakeBrowserEnv();
  let callNum = 0;
  let releaseFirstFetch;
  const firstFetchEntered = new Promise((resolve) => {
    releaseFirstFetch = resolve;
  });
  let resolveFirstResponse;

  globalThis.fetch = async (url) => {
    if (url === "/admin/api/auth/refresh") {
      callNum += 1;
      if (callNum === 1) {
        releaseFirstFetch();
        await new Promise((r) => {
          resolveFirstResponse = r;
        });
        // Stale USER_1 response arriving after storage event switched to USER_2
        return new Response(
          JSON.stringify({
            kind: "authenticated",
            access_token: "stale-tok-u1",
            expires_in: 900,
            user: USER_1,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      // Follow-up refresh sees the new shared HttpOnly cookie for USER_2
      return new Response(
        JSON.stringify({
          kind: "authenticated",
          access_token: "fresh-tok-u2",
          expires_in: 900,
          user: USER_2,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    throw new Error(`unexpected url ${url}`);
  };

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=r04-inflight`);
  mod.__setFallbackLockTimingsForTests({ leaseMs: 200, renewMs: 50, waitBudgetMs: 2000 });
  mod.useAuthStore.getState().setSession("tok-u1-initial", USER_1);

  const pendingRefresh = mod.refreshSession();
  await firstFetchEntered;

  // Account switches to USER_2 while Tab A's first refresh fetch is already in flight!
  const markerStr = JSON.stringify({
    type: "session",
    ts: Date.now() + 200,
    tabId: "tab-b",
    userId: USER_2.id,
  });
  backing.set("cinderdesk_auth_sync_marker", markerStr);
  windowObj.dispatchStorage("cinderdesk_auth_sync_marker", markerStr);

  // Release stale USER_1 response
  resolveFirstResponse();

  const finalToken = await pendingRefresh;
  assert.equal(finalToken, "fresh-tok-u2");
  assert.equal(
    mod.useAuthStore.getState().user?.id,
    USER_2.id,
    "R04: in-flight refresh MUST discard stale USER_1 and converge to USER_2 automatically",
  );
  assert.equal(callNum, 2);
});

test("#5: throwing localStorage getter finishes bootstrap cleanly with zero uncoordinated cookie requests", async (t) => {
  const harness = await createBundledHarness();
  t.after(() => rmSync(harness.dir, { recursive: true, force: true }));

  makeFakeBrowserEnv();
  // Override localStorage getter itself to throw SecurityError (strict sandboxed/privacy context)
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    get() {
      throw new Error("SecurityError: The operation is insecure.");
    },
  });

  let fetchCalls = 0;
  globalThis.fetch = async () => {
    fetchCalls += 1;
    throw new Error("fetch must never be called without lock coordination");
  };

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=issue5-getter-throws`);
  const token = await mod.refreshSession();
  assert.equal(token, null);
  assert.equal(
    mod.useAuthStore.getState().bootstrapped,
    true,
    "#5: startup must exit Connecting state even when localStorage getter throws",
  );
  assert.equal(
    fetchCalls,
    0,
    "#5: zero uncoordinated cookie requests may be sent when localStorage getter throws",
  );
});

test("#4: fallback lock lease loss aborts in-flight refresh and prevents stale state commit", async (t) => {
  const harness = await createBundledHarness();
  t.after(() => rmSync(harness.dir, { recursive: true, force: true }));

  const { backing } = makeFakeBrowserEnv();
  let fetchEntered;
  const enteredPromise = new Promise((r) => {
    fetchEntered = r;
  });
  let abortedObserved = false;

  globalThis.fetch = async (_url, init) => {
    fetchEntered();
    return new Promise((resolve, reject) => {
      if (init?.signal?.aborted) {
        abortedObserved = true;
        reject(new Error("aborted"));
        return;
      }
      const timer = setTimeout(() => {
        resolve(
          new Response(
            JSON.stringify({
              kind: "authenticated",
              access_token: "stale-after-lease-loss",
              expires_in: 900,
              user: USER_1,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }, 2000);
      init?.signal?.addEventListener("abort", () => {
        clearTimeout(timer);
        abortedObserved = true;
        reject(new Error("aborted"));
      });
    });
  };

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=issue4-lease-loss`);
  mod.__setFallbackLockTimingsForTests({ leaseMs: 120, renewMs: 30, waitBudgetMs: 1000 });

  const refreshPromise = mod.refreshSession();
  await enteredPromise;

  // Simulate another tab taking over the lease while Tab 1 was paused/throttled
  backing.set(
    "cinderdesk_auth_session_lock",
    JSON.stringify({ owner: "other-tab-takeover", expiresAt: Date.now() + 10_000 }),
  );

  const token = await refreshPromise;
  assert.equal(token, null);
  assert.equal(
    abortedObserved,
    true,
    "#4: in-flight cookie refresh must abort immediately when renewal detects lease loss",
  );
  assert.equal(
    mod.useAuthStore.getState().accessToken,
    null,
    "#4: stale token must never be committed after lease loss",
  );
  assert.equal(
    backing.get("cinderdesk_auth_sync_marker"),
    undefined,
    "#4: lease loss must not broadcast logout",
  );
});

test("#6: BroadcastChannel-less sync recovers automatically after lock timeout and cancels on explicit logout", async (t) => {
  const harness = await createBundledHarness();
  t.after(() => rmSync(harness.dir, { recursive: true, force: true }));

  const { backing, windowObj } = makeFakeBrowserEnv();
  let refreshCalls = 0;
  globalThis.fetch = async (url) => {
    if (url === "/admin/api/auth/refresh") {
      refreshCalls += 1;
      return new Response(
        JSON.stringify({
          kind: "authenticated",
          access_token: "recovered-tok-u2",
          expires_in: 900,
          user: USER_2,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    throw new Error(`unexpected url ${url}`);
  };

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=issue6-recovery`);
  mod.__setFallbackLockTimingsForTests({
    leaseMs: 150,
    renewMs: 40,
    waitBudgetMs: 80,
    syncRecoveryBaseDelayMs: 60,
  });
  mod.useAuthStore.getState().setSession("tok-u1", USER_1);

  // Hold fallback lock from another tab so the initial cross-tab sync refresh times out!
  backing.set(
    "cinderdesk_auth_session_lock",
    JSON.stringify({ owner: "busy-tab", expiresAt: Date.now() + 200 }),
  );

  const switchMarker = JSON.stringify({
    type: "session",
    ts: Date.now() + 100,
    tabId: "tab-b",
    userId: USER_2.id,
  });
  backing.set("cinderdesk_auth_sync_marker", switchMarker);
  windowObj.dispatchStorage("cinderdesk_auth_sync_marker", switchMarker);

  // Wait past the initial 80ms waitBudget -> lock timed out, still logged out locally
  await new Promise((r) => setTimeout(r, 120));
  assert.equal(mod.useAuthStore.getState().user, null);

  // Release the busy lock -> scheduled recovery MUST automatically converge to USER_2!
  backing.delete("cinderdesk_auth_session_lock");
  await new Promise((r) => setTimeout(r, 220));
  assert.equal(
    mod.useAuthStore.getState().user?.id,
    USER_2.id,
    "#6: tab must automatically converge to USER_2 once fallback lock becomes available",
  );
  assert.equal(mod.useAuthStore.getState().accessToken, "recovered-tok-u2");
  assert.equal(refreshCalls, 1);

  // Now verify explicit logout cancels any pending recovery
  backing.set(
    "cinderdesk_auth_session_lock",
    JSON.stringify({ owner: "busy-tab-2", expiresAt: Date.now() + 500 }),
  );
  const switchMarker2 = JSON.stringify({
    type: "session",
    ts: Date.now() + 500,
    tabId: "tab-b",
    userId: USER_1.id,
  });
  backing.set("cinderdesk_auth_sync_marker", switchMarker2);
  windowObj.dispatchStorage("cinderdesk_auth_sync_marker", switchMarker2);
  await new Promise((r) => setTimeout(r, 110));

  // Explicit logout arrives before recovery fires
  const logoutMarker = JSON.stringify({
    type: "logout",
    ts: Date.now() + 800,
    tabId: "tab-b",
  });
  backing.set("cinderdesk_auth_sync_marker", logoutMarker);
  windowObj.dispatchStorage("cinderdesk_auth_sync_marker", logoutMarker);
  backing.delete("cinderdesk_auth_session_lock");
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(
    refreshCalls,
    1,
    "#6: explicit logout must cancel scheduled sync recovery",
  );
  assert.equal(mod.useAuthStore.getState().user, null);
});

test("S2: transient 503 and transport-policy 403 never broadcast logout, while definitive 401 does", async (t) => {
  const harness = await createBundledHarness();
  t.after(() => rmSync(harness.dir, { recursive: true, force: true }));

  const { backing } = makeFakeBrowserEnv();
  let nextStatus = 503;
  globalThis.fetch = async (url) => {
    if (url === "/admin/api/auth/refresh") {
      return new Response(JSON.stringify({ error: "unavailable" }), {
        status: nextStatus,
        headers: { "Content-Type": "application/json" },
      });
    }
    throw new Error(`unexpected url ${url}`);
  };

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=s2-transient-503-403`);
  mod.__setFallbackLockTimingsForTests({ leaseMs: 200, renewMs: 50, waitBudgetMs: 1000 });

  // Case 1: Transient 503 -> bootstrapped=true, NO logout broadcast marker written!
  const tok503 = await mod.refreshSession();
  assert.equal(tok503, null);
  assert.equal(mod.useAuthStore.getState().bootstrapped, true);
  assert.equal(
    backing.get("cinderdesk_auth_sync_marker"),
    undefined,
    "S2: transient 503 must NEVER write logout marker to evict other healthy tabs",
  );

  // Case 2: Transport-policy 403 -> bootstrapped=true, NO logout broadcast marker written!
  nextStatus = 403;
  const tok403 = await mod.refreshSession();
  assert.equal(tok403, null);
  assert.equal(mod.useAuthStore.getState().bootstrapped, true);
  assert.equal(
    backing.get("cinderdesk_auth_sync_marker"),
    undefined,
    "S2: 403 transport/policy error must NEVER broadcast logout to other healthy tabs",
  );

  // Case 3: Definitive 401 -> clears session AND writes logout marker!
  nextStatus = 401;
  const tok401 = await mod.refreshSession();
  assert.equal(tok401, null);
  const rawMarker = backing.get("cinderdesk_auth_sync_marker");
  assert.ok(rawMarker, "S2: definitive 401 must broadcast logout marker");
  assert.equal(JSON.parse(rawMarker).type, "logout");
});

test("#4: fast refresh response resolving BEFORE renewTimer after lease theft never commits or broadcasts", async (t) => {
  const harness = await createBundledHarness();
  t.after(() => rmSync(harness.dir, { recursive: true, force: true }));

  const { backing } = makeFakeBrowserEnv();
  let resolveFetch;
  let fetchEntered;
  const enteredPromise = new Promise((r) => {
    fetchEntered = r;
  });

  globalThis.fetch = async (url) => {
    if (url === "/admin/api/auth/refresh") {
      fetchEntered();
      return new Promise((resolve) => {
        resolveFetch = resolve;
      });
    }
    throw new Error(`unexpected url ${url}`);
  };

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=issue4-fast-commit-race`);
  // Set renewMs to 60s so renewTimer NEVER fires during this test — ONLY synchronous assertLease() catches it!
  mod.__setFallbackLockTimingsForTests({ leaseMs: 5_000, renewMs: 60_000, waitBudgetMs: 1000 });

  const refreshPromise = mod.refreshSession();
  await enteredPromise;

  // Another tab steals the lease BEFORE renewTimer ticks
  backing.set(
    "cinderdesk_auth_session_lock",
    JSON.stringify({ owner: "other-tab-fast-steal", expiresAt: Date.now() + 10_000 }),
  );

  // Fetch immediately resolves with 200 OK before any interval tick
  resolveFetch(
    new Response(
      JSON.stringify({
        kind: "authenticated",
        access_token: "stale-fast-response-token",
        expires_in: 900,
        user: USER_1,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    ),
  );

  const token = await refreshPromise;
  assert.equal(token, null, "#4: superseded fast refresh must not return stale token");
  assert.equal(
    mod.useAuthStore.getState().accessToken,
    null,
    "#4: synchronous assertLease() must prevent stale token commit before renewTimer ticks",
  );
  assert.equal(
    backing.get("cinderdesk_auth_sync_marker"),
    undefined,
    "#4: superseded fast refresh must never broadcast session or logout marker",
  );
});

test("WEB-1: hidden-tab SSE presence queue stays strictly bounded and triggers one resync on visible", async (t) => {
  const harness = await createBundledHarness();
  t.after(() => rmSync(harness.dir, { recursive: true, force: true }));

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=web1-bounded-queue`);

  let hidden = true;
  let nextFrameId = 1;
  const scheduled = new Map();
  const flushedBatches = [];
  let resyncCount = 0;

  const queue = mod.createPresenceBatchQueue({
    maxPending: 20,
    isHidden: () => hidden,
    scheduleFrame: (cb) => {
      const id = nextFrameId++;
      scheduled.set(id, cb);
      return id;
    },
    cancelFrame: (id) => {
      scheduled.delete(id);
    },
    onFlushBatch: (batch) => {
      flushedBatches.push(batch);
    },
    onOverflowResync: () => {
      resyncCount += 1;
    },
  });

  // Simulate 2,000 SSE presence deltas arriving while tab is hidden (rAF paused)
  let maxObservedPending = 0;
  for (let i = 1; i <= 2000; i++) {
    queue.enqueue({
      seq: i,
      boot_id: "boot-1",
      peer_id: `90000${i}`,
      last_ip: "127.0.0.1",
      online: true,
      last_seen_utc: "2026-11-23T00:00:00Z",
    });
    maxObservedPending = Math.max(maxObservedPending, queue.pendingCount());
  }

  assert.ok(
    maxObservedPending <= 20,
    `WEB-1: pending presence queue must stay strictly bounded (observed max=${maxObservedPending})`,
  );
  assert.equal(queue.pendingCount(), 0, "WEB-1: overflowed hidden queue must be cleared immediately");
  assert.equal(queue.needsResync(), true, "WEB-1: overflow while hidden must latch needsResync");
  assert.equal(resyncCount, 0, "WEB-1: hidden tab must defer snapshot resync until visible");
  assert.equal(scheduled.size, 0, "WEB-1: paused rAF must be cancelled on overflow");

  // Tab returns to visible -> triggers exactly ONE full snapshot resync
  hidden = false;
  queue.onVisibilityChange();
  assert.equal(resyncCount, 1, "WEB-1: returning visible must trigger exactly one snapshot resync");
  assert.equal(queue.needsResync(), false);

  // Subsequent normal visible events batch normally via rAF
  queue.enqueue({
    seq: 2001,
    boot_id: "boot-1",
    peer_id: "900009999",
    last_ip: "127.0.0.1",
    online: false,
    last_seen_utc: "2026-11-23T00:00:01Z",
  });
  assert.equal(scheduled.size, 1);
  const [cb] = scheduled.values();
  scheduled.clear();
  cb();
  assert.equal(flushedBatches.length, 1);
  assert.equal(flushedBatches[0].length, 1);
  assert.equal(flushedBatches[0][0].peer_id, "900009999");

  // Visible-tab extreme burst (> maxPending within a single frame) drops the overflowed batch,
  // triggers immediate resync, and keeps any subsequent post-overflow deltas bounded for replay.
  for (let i = 2002; i <= 2030; i++) {
    queue.enqueue({
      seq: i,
      boot_id: "boot-1",
      peer_id: `90000${i}`,
      last_ip: "127.0.0.1",
      online: true,
      last_seen_utc: "2026-11-23T00:00:02Z",
    });
  }
  assert.equal(resyncCount, 2, "WEB-1: visible burst exceeding maxPending triggers immediate resync");
  assert.equal(queue.pendingCount(), 8, "WEB-1: post-overflow deltas remain bounded for snapshot replay");
});

test("WEB-1 P2: foreground slow-snapshot sync buffer stays strictly bounded and converges cleanly via follow-up resync", async (t) => {
  const harness = await createBundledHarness();
  t.after(() => rmSync(harness.dir, { recursive: true, force: true }));

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=web1-slow-snapshot-buffer`);
  const store = mod.usePresenceStore;
  const limit = mod.MAX_SYNC_BUFFER_EVENTS;

  store.getState().beginSync();

  // Case 1: Repeated flapping of 50 peers (5,000 events) coalesces by peer_id to <= 50 entries!
  let seq = 1;
  for (let round = 0; round < 100; round++) {
    const batch = [];
    for (let p = 1; p <= 50; p++) {
      batch.push({
        seq: seq++,
        type: round % 2 === 0 ? "peer.online" : "peer.offline",
        peer_id: `flap-${p}`,
        last_ip: "127.0.0.1",
        observed_at: "2026-11-23T00:00:00Z",
      });
    }
    store.getState().pushEventsBatch(batch);
  }
  assert.equal(store.getState().bufferOverflowed, false);
  assert.ok(
    store.getState().buffer.length <= 50,
    `WEB-1 P2: coalesced buffer must stay <= 50 for 50 flapping peers, got ${store.getState().buffer.length}`,
  );

  // Case 2: Slow snapshot stalls while > MAX_SYNC_BUFFER_EVENTS distinct peers arrive ->
  // buffer stays strictly bounded (drops to 0 on overflow) and triggers follow-up resync!
  let peakBufferLen = store.getState().buffer.length;
  for (let i = 1; i <= limit + 500; i += 25) {
    const batch = [];
    for (let j = i; j < i + 25 && j <= limit + 500; j++) {
      batch.push({
        seq: seq++,
        type: "peer.online",
        peer_id: `burst-${j}`,
        last_ip: "127.0.0.1",
        observed_at: "2026-11-23T00:00:01Z",
      });
    }
    store.getState().pushEventsBatch(batch);
    peakBufferLen = Math.max(peakBufferLen, store.getState().buffer.length);
  }
  assert.ok(
    peakBufferLen <= limit,
    `WEB-1 P2: foreground sync buffer peak must never exceed ${limit} (observed ${peakBufferLen})`,
  );
  assert.equal(store.getState().bufferOverflowed, true);
  assert.equal(store.getState().buffer.length, 0);

  // Slow snapshot #1 resolves -> returns needsFollowup = true and stays in syncing mode!
  const needsFollowup1 = store.getState().hydrateSnapshotAndReplay("boot-1", 100, [
    { peer_id: "p-a", last_ip: "127.0.0.1", online: true, last_seen_utc: "2026-11-23T00:00:00Z" },
  ]);
  assert.equal(needsFollowup1, true, "WEB-1 P2: overflowed slow snapshot must request follow-up resync");
  assert.equal(store.getState().freshness, "syncing");
  assert.equal(store.getState().buffering, true);

  // Follow-up snapshot #2 arrives with final authoritative state + 1 post-snapshot delta -> exact match!
  store.getState().pushEventsBatch([
    {
      seq: 5002,
      type: "peer.online",
      peer_id: "p-c",
      last_ip: "127.0.0.1",
      observed_at: "2026-11-23T00:00:03Z",
    },
  ]);
  const needsFollowup2 = store.getState().hydrateSnapshotAndReplay("boot-1", 5001, [
    { peer_id: "p-a", last_ip: "127.0.0.1", online: false, last_seen_utc: "2026-11-23T00:00:02Z" },
    { peer_id: "p-b", last_ip: "127.0.0.1", online: true, last_seen_utc: "2026-11-23T00:00:02Z" },
  ]);
  assert.equal(needsFollowup2, false);
  assert.equal(store.getState().freshness, "live");
  assert.equal(store.getState().lastSeq, 5002);
  const onlineIds = Object.values(store.getState().byPeerId)
    .filter((r) => r.online)
    .map((r) => r.peer_id)
    .sort();
  assert.deepEqual(onlineIds, ["p-b", "p-c"]);
  assert.equal(store.getState().onlineCount, 2);
});

test("WEB-1 P3: slow-snapshot coalesced buffer preserves newest post-snapshot last_ip across IP-less offline events without overwriting newer snapshot IPs", async (t) => {
  const harness = await createBundledHarness();
  t.after(() => rmSync(harness.dir, { recursive: true, force: true }));

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=web1-p3-last-ip`);
  const store = mod.usePresenceStore;

  // Case 1 (exact parity with live sequential apply):
  // Snapshot seq=10 (offline, 192.0.2.1), buffered seq=11 (online, 192.0.2.2),
  // buffered seq=12 (offline, last_ip omitted) -> MUST retain 192.0.2.2!
  store.getState().reset();
  store.getState().beginSync();
  store.getState().pushEventsBatch([
    {
      seq: 11,
      type: "peer.online",
      peer_id: "peer-ip-1",
      last_ip: "192.0.2.2",
      observed_at: "2026-11-23T00:00:11Z",
    },
    {
      seq: 12,
      type: "peer.offline",
      peer_id: "peer-ip-1",
      observed_at: "2026-11-23T00:00:12Z",
    },
  ]);
  const followup1 = store.getState().hydrateSnapshotAndReplay("boot-ip", 10, [
    {
      peer_id: "peer-ip-1",
      last_ip: "192.0.2.1",
      online: false,
      last_seen_utc: "2026-11-23T00:00:10Z",
    },
  ]);
  assert.equal(followup1, false);
  const rec1 = store.getState().byPeerId["peer-ip-1"];
  assert.equal(rec1.online, false);
  assert.equal(rec1.last_ip, "192.0.2.2", "WEB-1 P3: must preserve post-snapshot online IP across IP-less offline");
  assert.equal(store.getState().lastSeq, 12);
  assert.equal(store.getState().onlineCount, 0);

  // Case 2 (older pre-snapshot IP guard):
  // Buffered seq=9 (online, stale IP 192.0.2.99) + buffered seq=12 (offline, no IP),
  // Snapshot seq=10 already has newer IP 192.0.2.10 -> MUST NOT overwrite 192.0.2.10 with seq=9 IP!
  store.getState().reset();
  store.getState().beginSync();
  store.getState().pushEventsBatch([
    {
      seq: 9,
      type: "peer.online",
      peer_id: "peer-ip-2",
      last_ip: "192.0.2.99",
      observed_at: "2026-11-23T00:00:09Z",
    },
    {
      seq: 12,
      type: "peer.offline",
      peer_id: "peer-ip-2",
      observed_at: "2026-11-23T00:00:12Z",
    },
  ]);
  const followup2 = store.getState().hydrateSnapshotAndReplay("boot-ip", 10, [
    {
      peer_id: "peer-ip-2",
      last_ip: "192.0.2.10",
      online: true,
      last_seen_utc: "2026-11-23T00:00:10Z",
    },
  ]);
  assert.equal(followup2, false);
  const rec2 = store.getState().byPeerId["peer-ip-2"];
  assert.equal(rec2.online, false);
  assert.equal(rec2.last_ip, "192.0.2.10", "WEB-1 P3: pre-snapshot IP (seq=9) must not overwrite newer snapshot IP (seq=10)");
  assert.equal(store.getState().lastSeq, 12);
});

test("Item B: Fleet return focus guard blocks cold-cache & queued rAF focus stealing when user takes focus outside list", async (t) => {
  const harness = await createBundledHarness();
  t.after(() => rmSync(harness.dir, { recursive: true, force: true }));
  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=item-b-fleet-focus`);

  const body = { id: "body" };
  const searchInput = { id: "search-input" };
  const listRow = { id: "row-1" };
  const listContainer = {
    contains: (node) => node === listRow,
  };

  // 1. Normal uninterrupted return (focus on body, not cancelled) -> allowed
  assert.equal(
    mod.canApplyFleetFocusRestore({
      returnFocusCancelled: false,
      listOwnsFocus: mod.doesListOwnActiveFocus(body, body, listContainer),
    }),
    true,
  );

  // 2. Focus already inside list -> allowed (e.g. live SSE row removal fallback)
  assert.equal(
    mod.canApplyFleetFocusRestore({
      returnFocusCancelled: false,
      listOwnsFocus: mod.doesListOwnActiveFocus(listRow, body, listContainer),
    }),
    true,
  );

  // 3. Cold-cache return: user focused search input while devicesQuery was still loading -> BLOCKED
  assert.equal(
    mod.doesListOwnActiveFocus(searchInput, body, listContainer),
    false,
  );
  assert.equal(
    mod.canApplyFleetFocusRestore({
      returnFocusCancelled: false,
      listOwnsFocus: mod.doesListOwnActiveFocus(searchInput, body, listContainer),
    }),
    false,
  );
  assert.equal(
    mod.canApplyFleetFocusRestore({
      returnFocusCancelled: true,
      listOwnsFocus: mod.doesListOwnActiveFocus(body, body, listContainer),
    }),
    false,
  );

  // 4. Queued rAF retry: user Tabbed or clicked outside before rAF fired -> BLOCKED even if element later mounts
  let returnFocusCancelled = false;
  let activeElement = body;
  let focusedEl = null;
  const runTryFocus = (mountedRow) => {
    const allowed = mod.canApplyFleetFocusRestore({
      returnFocusCancelled,
      listOwnsFocus: mod.doesListOwnActiveFocus(activeElement, body, listContainer),
    });
    if (!allowed) return false;
    if (mountedRow) {
      focusedEl = mountedRow;
      activeElement = mountedRow;
      return true;
    }
    return false;
  };
  // Attempt 1: row not yet mounted
  assert.equal(runTryFocus(null), false);
  // Before next rAF, user focuses search input (cancelling return focus)
  returnFocusCancelled = true;
  activeElement = searchInput;
  // Attempt 2: row is now mounted, but rAF MUST NOT steal focus!
  assert.equal(runTryFocus(listRow), false);
  assert.equal(focusedEl, null);
  assert.equal(activeElement, searchInput);
});

test("Fleet placeholderData: only retains previous rows on search-only updates, never across status/page/user switches", async () => {
  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=fleet-placeholder`);
  const approvedPage1 = { total: 2, data: [{ peer_id: "900000001", status: "approved" }] };

  // 1. Search refinement on same user + same statusFilter + same page -> retains previous rows (no flicker)
  assert.equal(
    mod.selectFleetPlaceholderData(
      approvedPage1,
      ["devices", "u-1", "approved", 1, ""],
      ["devices", "u-1", "approved", 1, "host-a"],
    ),
    approvedPage1,
  );

  // 2. Switching admission status (Approved -> Blocked) -> MUST return undefined so Approved rows never show under Blocked!
  assert.equal(
    mod.selectFleetPlaceholderData(
      approvedPage1,
      ["devices", "u-1", "approved", 1, ""],
      ["devices", "u-1", "blocked", 1, ""],
    ),
    undefined,
  );

  // 3. Switching admission status (Approved -> All) -> MUST return undefined
  assert.equal(
    mod.selectFleetPlaceholderData(
      approvedPage1,
      ["devices", "u-1", "approved", 1, ""],
      ["devices", "u-1", "", 1, ""],
    ),
    undefined,
  );

  // 4. Navigating to another uncached page (page 1 -> page 2) -> MUST return undefined
  assert.equal(
    mod.selectFleetPlaceholderData(
      approvedPage1,
      ["devices", "u-1", "approved", 1, ""],
      ["devices", "u-1", "approved", 2, ""],
    ),
    undefined,
  );

  // 5. Switching authenticated principal (u-1 -> u-2) -> MUST return undefined
  assert.equal(
    mod.selectFleetPlaceholderData(
      approvedPage1,
      ["devices", "u-1", "approved", 1, ""],
      ["devices", "u-2", "approved", 1, ""],
    ),
    undefined,
  );

  // 6. Missing previous query metadata -> fails closed (undefined)
  assert.equal(
    mod.selectFleetPlaceholderData(
      approvedPage1,
      undefined,
      ["devices", "u-1", "approved", 1, "host-a"],
    ),
    undefined,
  );
});

test("P2-2: changePassword and completePasswordChange serialize via auth lock, update session, and broadcast sync marker", async () => {
  const { backing } = makeFakeBrowserEnv();
  const seenUrls = [];
  let changeAttempt = 0;

  globalThis.fetch = async (url) => {
    seenUrls.push(String(url));
    if (url === "/admin/api/auth/complete-password-change") {
      return new Response(
        JSON.stringify({
          kind: "authenticated",
          access_token: "tok-after-forced-change",
          expires_in: 900,
          user: { ...USER_1, must_change_password: false },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url === "/admin/api/auth/change-password") {
      changeAttempt += 1;
      if (changeAttempt === 1) {
        // Simulate expired 15m JWT on first attempt -> should release lock, refresh, and retry cleanly without deadlocking!
        return new Response(JSON.stringify({ error: "token expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(
        JSON.stringify({
          kind: "authenticated",
          access_token: "tok-after-self-change",
          expires_in: 900,
          user: { ...USER_1, password_changed_at: "2026-11-25T12:00:00Z" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url === "/admin/api/auth/refresh") {
      return new Response(
        JSON.stringify({
          kind: "authenticated",
          access_token: "tok-refreshed-before-change",
          expires_in: 900,
          user: USER_1,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    throw new Error(`unexpected url ${url}`);
  };

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=p2-2-password-sync`);
  mod.__setFallbackLockTimingsForTests({ leaseMs: 150, renewMs: 40, waitBudgetMs: 150 });

  // 1. Lock held -> completePasswordChange fails closed without issuing cookie-mutating fetch
  backing.set(
    "cinderdesk_auth_session_lock",
    JSON.stringify({ owner: "busy-other-tab", expiresAt: Date.now() + 5_000 }),
  );
  await assert.rejects(
    () => mod.adminApi.completePasswordChange("challenge-1", "StrongKey!2026"),
    (err) => err instanceof mod.AuthLockError && err.reason === "timeout",
  );
  assert.equal(seenUrls.length, 0);

  // 2. Lock released -> completePasswordChange commits new token + broadcasts session marker
  backing.delete("cinderdesk_auth_session_lock");
  const forcedRes = await mod.adminApi.completePasswordChange(
    "challenge-1",
    "StrongKey!2026",
  );
  assert.equal(forcedRes.kind, "authenticated");
  assert.equal(mod.useAuthStore.getState().accessToken, "tok-after-forced-change");
  const marker1 = JSON.parse(backing.get("cinderdesk_auth_sync_marker"));
  assert.equal(marker1.type, "session");
  assert.equal(marker1.userId, USER_1.id);

  // 3. changePassword hits 401 -> releases lock, refreshes, retries locked, updates store & broadcasts
  const changedRes = await mod.adminApi.changePassword("StrongKey!2026", "NewerKey!2026");
  assert.equal(changedRes.kind, "authenticated");
  assert.equal(mod.useAuthStore.getState().accessToken, "tok-after-self-change");
  assert.deepEqual(seenUrls, [
    "/admin/api/auth/complete-password-change",
    "/admin/api/auth/change-password",
    "/admin/api/auth/refresh",
    "/admin/api/auth/change-password",
  ]);
  const marker2 = JSON.parse(backing.get("cinderdesk_auth_sync_marker"));
  assert.equal(marker2.type, "session");
  assert.equal(marker2.userId, USER_1.id);
});

test("N13/N15: refresh and logout send X-Cinder-Csrf header and safeDecodeUriComponent handles malformed URI", async () => {
  makeFakeBrowserEnv();
  const capturedHeaders = [];

  globalThis.fetch = async (url, init = {}) => {
    const hdrs = new Headers(init.headers);
    capturedHeaders.push({
      url: String(url),
      csrf: hdrs.get("x-cinder-csrf"),
    });
    if (url === "/admin/api/auth/refresh") {
      return new Response(
        JSON.stringify({
          kind: "authenticated",
          access_token: "tok-csrf-ok",
          expires_in: 900,
          user: USER_1,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url === "/admin/api/auth/logout") {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    throw new Error(`unexpected url ${url}`);
  };

  const mod = await import(`${pathToFileURL(harness.outFile).href}?case=n13-n15-csrf-uri`);

  const tok = await mod.refreshSession();
  assert.equal(tok, "tok-csrf-ok");
  await mod.adminApi.logout();

  assert.deepEqual(capturedHeaders, [
    { url: "/admin/api/auth/refresh", csrf: "1" },
    { url: "/admin/api/auth/logout", csrf: "1" },
  ]);

  assert.equal(mod.safeDecodeUriComponent("peer%20123"), "peer 123");
  assert.equal(mod.safeDecodeUriComponent("%E0%A4%A"), "%E0%A4%A");
});
