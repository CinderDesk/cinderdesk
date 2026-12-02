import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");

const ts = await import("typescript");

function loadSettingsPatchModule() {
  const srcPath = path.join(webDir, "src", "lib", "settingsPatch.ts");
  const source = fs.readFileSync(srcPath, "utf8");
  const transpiled = ts.default.transpileModule(source, {
    compilerOptions: {
      module: ts.default.ModuleKind.CommonJS,
      target: ts.default.ScriptTarget.ES2022,
    },
  });
  const mod = { exports: {} };
  const sandbox = {
    module: mod,
    exports: mod.exports,
    Set,
    Object,
  };
  vm.runInNewContext(transpiled.outputText, sandbox, { filename: srcPath });
  return mod.exports;
}

const {
  buildDirtySettingsPatch,
  mergeServerSettingsIntoDraft,
  reconcileSavedPasswordPolicy,
  reconcileSavedSettings,
} = loadSettingsPatchModule();

test("F07 + R07: SettingsView sends only dirty keys, gates editing on server load, and preserves in-flight edits during save", () => {
  const server = {
    "admission.policy_mode": "strict_acl",
    "admission.default_device_status": "pending",
    "audit.retention_days": 180,
    "auth.password_policy": {
      min_length: 12,
      max_length: 128,
      min_char_classes: 3,
      forbid_username: true,
      reject_common_passwords: true,
    },
  };

  // Editing only retention_days must NOT include policy_mode/default_device_status/password_policy.
  const dirtyKeys = new Set(["audit.retention_days"]);
  const draft = { ...server, "audit.retention_days": 45 };
  const patch = buildDirtySettingsPatch(draft, dirtyKeys);
  assert.deepEqual(Object.keys(patch), ["audit.retention_days"]);
  assert.equal(patch["audit.retention_days"], 45);

  // Concurrent server update to policy_mode merges cleanly without clobbering dirty retention_days.
  const refreshedServer = {
    ...server,
    "admission.policy_mode": "authenticated_only",
  };
  const merged = mergeServerSettingsIntoDraft(refreshedServer, draft, dirtyKeys);
  assert.equal(merged["admission.policy_mode"], "authenticated_only");
  assert.equal(merged["audit.retention_days"], 45);

  // R07: While PATCH({ "audit.retention_days": 45 }) is in flight, the admin modifies
  // "admission.default_device_status" to "approved". When PATCH resolves with server state
  // (retention_days=45, default_device_status="pending"), retention_days clears while
  // default_device_status MUST remain "approved" and dirty!
  const inFlightDraft = {
    ...draft,
    "admission.default_device_status": "approved",
  };
  const inFlightDirty = new Set([
    "audit.retention_days",
    "admission.default_device_status",
  ]);
  const patchResponse = {
    ...server,
    "audit.retention_days": 45,
  };
  const reconciled = reconcileSavedSettings(
    patchResponse,
    inFlightDraft,
    inFlightDirty,
    patch,
  );
  assert.equal(reconciled.draft["audit.retention_days"], 45);
  assert.equal(reconciled.draft["admission.default_device_status"], "approved");
  assert.deepEqual(
    Array.from(reconciled.dirtyKeys),
    ["admission.default_device_status"],
  );

  // R07b: Editing the SAME key again during save (retention_days 45 -> 60) keeps it dirty.
  const reEditedDraft = { ...draft, "audit.retention_days": 60 };
  const reconciledSameKey = reconcileSavedSettings(
    patchResponse,
    reEditedDraft,
    new Set(["audit.retention_days"]),
    patch,
  );
  assert.equal(reconciledSameKey.draft["audit.retention_days"], 60);
  assert.deepEqual(
    Array.from(reconciledSameKey.dirtyKeys),
    ["audit.retention_days"],
  );

  // Source-level assertions verifying SettingsView uses reconcileSavedSettings and gates editing on isSuccess.
  const viewSrc = fs.readFileSync(
    path.join(webDir, "src/views/SettingsView.tsx"),
    "utf8",
  );
  assert.match(viewSrc, /buildDirtySettingsPatch/);
  assert.match(viewSrc, /reconcileSavedSettings/);
  assert.match(viewSrc, /settingsQuery\.isError/);
  assert.match(viewSrc, /!settingsQuery\.isSuccess \|\| !draft/);
  assert.doesNotMatch(viewSrc, /useState<AdmissionPolicyMode>\("open"\)/);
});

test("F16: GroupsView, AddressBookView, and DeviceDetailView use remote UserSearchSelect instead of static page-1 200 cap", () => {
  for (const rel of [
    "src/views/GroupsView.tsx",
    "src/views/AddressBookView.tsx",
    "src/views/DeviceDetailView.tsx",
  ]) {
    const src = fs.readFileSync(path.join(webDir, rel), "utf8");
    assert.match(src, /UserSearchSelect/, `${rel} must use UserSearchSelect`);
    assert.doesNotMatch(
      src,
      /listUsers\(undefined,\s*1,\s*200\)/,
      `${rel} must not hardcode static page-1 200-user dropdown`,
    );
  }
});

test("A02: UsersView gates password policy form on server load and reconciles in-flight edits on save", () => {
  const submitted = {
    min_length: 14,
    max_length: 128,
    min_char_classes: 4,
    forbid_username: true,
    reject_common_passwords: true,
  };
  const serverResp = { ...submitted };

  // Case 1: No in-flight edits during save -> clears dirty and syncs from server.
  const clean = reconcileSavedPasswordPolicy(serverResp, submitted, submitted);
  assert.equal(clean.dirty, false);
  assert.equal(clean.draft.min_length, 14);
  assert.equal(clean.draft.min_char_classes, 4);
  assert.equal(clean.draft.forbid_username, true);
  assert.equal(clean.draft.reject_common_passwords, true);

  // Case 2: Admin edits `min_char_classes` (4 -> 3) while PATCH is in flight -> preserves edit & stays dirty!
  const inFlight = { ...submitted, min_char_classes: 3 };
  const kept = reconcileSavedPasswordPolicy(serverResp, inFlight, submitted);
  assert.equal(kept.dirty, true);
  assert.equal(kept.draft.min_length, 14);
  assert.equal(kept.draft.min_char_classes, 3);

  const usersSrc = fs.readFileSync(
    path.join(webDir, "src/views/UsersView.tsx"),
    "utf8",
  );
  assert.match(usersSrc, /reconcileSavedPasswordPolicy/);
  assert.match(usersSrc, /!settingsQuery\.isSuccess \|\| !policyDraft/);
  assert.match(usersSrc, /useState<PasswordPolicy \| null>\(null\)/);
  assert.doesNotMatch(
    usersSrc,
    /useState<PasswordPolicy>\(\s*DEFAULT_PASSWORD_POLICY\s*,?\s*\)/,
  );
});

test("A04: OidcProvidersPanel and api.ts expose token_endpoint_auth_method for create, edit, and display", () => {
  const apiSrc = fs.readFileSync(path.join(webDir, "src/lib/api.ts"), "utf8");
  assert.match(apiSrc, /OidcTokenEndpointAuthMethod/);
  assert.match(apiSrc, /token_endpoint_auth_method/);

  const panelSrc = fs.readFileSync(
    path.join(webDir, "src/components/OidcProvidersPanel.tsx"),
    "utf8",
  );
  assert.match(panelSrc, /token_endpoint_auth_method/);
  assert.match(panelSrc, /client_secret_basic/);
  assert.match(panelSrc, /client_secret_post/);
  assert.match(panelSrc, /editTokenAuthMethod/);
});

test("N01 + N03: UsersView locks must_change_password for generated temp passwords and both views synchronously update settings cache on save", () => {
  const usersSrc = fs.readFileSync(
    path.join(webDir, "src/views/UsersView.tsx"),
    "utf8",
  );
  const settingsSrc = fs.readFileSync(
    path.join(webDir, "src/views/SettingsView.tsx"),
    "utf8",
  );

  // N01: generate_temporary always sends must_change_password: true and disables unchecking
  assert.match(
    usersSrc,
    /generate_temporary:\s*true,\s*must_change_password:\s*true/,
  );
  assert.match(usersSrc, /disabled=\{resetMode === "generate"\}/);

  // N03: Synchronous setQueryData BEFORE invalidateQueries prevents form revert during delayed refetch
  for (const [name, src] of [
    ["UsersView", usersSrc],
    ["SettingsView", settingsSrc],
  ]) {
    const setIdx = src.indexOf('queryClient.setQueryData(["settings", userId], updated)');
    const invIdx = src.indexOf('queryClient.invalidateQueries({ queryKey: ["settings", userId] })');
    assert.ok(setIdx > 0, `${name} must call setQueryData(["settings", userId], updated) in onSuccess`);
    assert.ok(invIdx > setIdx, `${name} must call setQueryData BEFORE invalidateQueries`);
  }

  // N03 behavioral simulation: delayed refetch after save must keep saved sub-field intact
  // when admin immediately edits another sub-field and saves a second PATCH.
  let queryCache = {
    "auth.password_policy": {
      min_length: 12,
      max_length: 128,
      min_char_classes: 3,
      forbid_username: true,
      reject_common_passwords: true,
    },
  };
  let policyDraft = { ...queryCache["auth.password_policy"] };
  let policyDirty = false;
  const syncEffect = () => {
    if (!policyDirty) {
      policyDraft = { ...queryCache["auth.password_policy"] };
    }
  };

  // First edit: change min_length 12 -> 16 and save
  policyDirty = true;
  const firstSubmitted = { ...policyDraft, min_length: 16 };
  policyDraft = { ...firstSubmitted };
  const firstUpdated = { "auth.password_policy": { ...firstSubmitted } };

  // onSuccess: synchronously seed cache BEFORE clearing dirty & running effect
  queryCache = firstUpdated;
  const firstReconciled = reconcileSavedPasswordPolicy(
    firstUpdated["auth.password_policy"],
    policyDraft,
    firstSubmitted,
  );
  policyDraft = firstReconciled.draft;
  policyDirty = firstReconciled.dirty;
  syncEffect();

  // Delayed refetch has NOT returned yet, yet draft MUST stay at min_length=16!
  assert.equal(policyDraft.min_length, 16);
  assert.equal(policyDirty, false);

  // Admin immediately changes min_char_classes 3 -> 4 and submits second PATCH
  policyDirty = true;
  policyDraft = { ...policyDraft, min_char_classes: 4 };
  assert.equal(policyDraft.min_length, 16, "first saved sub-field must be preserved in second PATCH");
  assert.equal(policyDraft.min_char_classes, 4);
});

test("v1.0.1: SettingsPatch tracks stun.mode and stun.ice_servers independently and reconciles array equality", () => {
  const server = {
    "admission.policy_mode": "open",
    "admission.default_device_status": "approved",
    "audit.retention_days": 90,
    "auth.password_policy": {
      min_length: 12,
      max_length: 128,
      min_char_classes: 3,
      forbid_username: true,
      reject_common_passwords: true,
    },
    "stun.mode": "builtin",
    "stun.ice_servers": [],
  };

  const draft = {
    ...server,
    "stun.mode": "custom",
    "stun.ice_servers": ["stun:stun.corp.internal:3478"],
  };
  const dirty = new Set(["stun.mode", "stun.ice_servers"]);
  const patch = buildDirtySettingsPatch(draft, dirty);
  assert.deepEqual(Object.keys(patch).sort(), ["stun.ice_servers", "stun.mode"]);
  assert.equal(patch["stun.mode"], "custom");
  assert.deepEqual(Array.from(patch["stun.ice_servers"]), ["stun:stun.corp.internal:3478"]);

  // Clean reconciliation clears both stun keys when unchanged during save
  const clean = reconcileSavedSettings(draft, draft, dirty, patch);
  assert.equal(clean.dirtyKeys.size, 0);
  assert.equal(clean.draft["stun.mode"], "custom");
  assert.deepEqual(Array.from(clean.draft["stun.ice_servers"]), ["stun:stun.corp.internal:3478"]);

  // In-flight edit to stun.ice_servers during save keeps stun.ice_servers dirty
  const inFlight = {
    ...draft,
    "stun.ice_servers": [
      "stun:stun.corp.internal:3478",
      "turn:turn.corp.internal:3478",
    ],
  };
  const keepDirty = reconcileSavedSettings(draft, inFlight, dirty, patch);
  assert.deepEqual(Array.from(keepDirty.dirtyKeys), ["stun.ice_servers"]);
  assert.equal(keepDirty.draft["stun.ice_servers"].length, 2);
});
