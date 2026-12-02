import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Layers, Plus, Shield, Trash2, UserPlus, Users } from "lucide-react";
import UserSearchSelect from "../components/UserSearchSelect";
import { useI18n } from "../i18n";
import {
  adminApi,
  type DeviceGroupItem,
  type UserGroupItem,
} from "../lib/api";
import { useAuthStore } from "../store/auth";

export default function GroupsView() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);
  const userId = user?.id ?? "anon";
  const isAdmin = user?.role === "admin";
  const canRead = isAdmin || user?.role === "operator";

  const [tab, setTab] = useState<"user_groups" | "device_groups">(
    "user_groups",
  );
  const [selectedUserGroupId, setSelectedUserGroupId] = useState<string | null>(
    null,
  );
  const [selectedDeviceGroupId, setSelectedDeviceGroupId] = useState<
    string | null
  >(null);

  const [newUgName, setNewUgName] = useState("");
  const [newUgNote, setNewUgNote] = useState("");
  const [addMemberUserId, setAddMemberUserId] = useState("");

  const [newDgName, setNewDgName] = useState("");
  const [newDgNote, setNewDgNote] = useState("");
  const [aclPrincipalType, setAclPrincipalType] = useState<
    "user" | "user_group"
  >("user_group");
  const [aclPrincipalId, setAclPrincipalId] = useState("");
  const [aclPermission, setAclPermission] = useState<"ro" | "rw" | "full">(
    "rw",
  );

  const userGroupsQuery = useQuery({
    queryKey: ["user-groups", userId],
    queryFn: () => adminApi.listUserGroups(),
    enabled: canRead,
  });

  const deviceGroupsQuery = useQuery({
    queryKey: ["device-groups", userId],
    queryFn: () => adminApi.listDeviceGroups(),
    enabled: canRead,
  });

  const activeUg: UserGroupItem | null =
    userGroupsQuery.data?.data.find((g) => g.id === selectedUserGroupId) ??
    userGroupsQuery.data?.data[0] ??
    null;

  const activeDg: DeviceGroupItem | null =
    deviceGroupsQuery.data?.data.find((g) => g.id === selectedDeviceGroupId) ??
    deviceGroupsQuery.data?.data[0] ??
    null;

  const membersQuery = useQuery({
    queryKey: ["user-group-members", userId, activeUg?.id],
    queryFn: () => adminApi.listUserGroupMembers(activeUg!.id),
    enabled: canRead && tab === "user_groups" && Boolean(activeUg?.id),
  });

  const aclsQuery = useQuery({
    queryKey: ["device-group-acls", userId, activeDg?.id],
    queryFn: () => adminApi.listDeviceGroupAcls(activeDg!.id),
    enabled: canRead && tab === "device_groups" && Boolean(activeDg?.id),
  });

  const createUgMut = useMutation({
    mutationFn: () =>
      adminApi.createUserGroup({
        name: newUgName.trim(),
        note: newUgNote.trim() || undefined,
      }),
    onSuccess: (created) => {
      setNewUgName("");
      setNewUgNote("");
      setSelectedUserGroupId(created.id);
      void queryClient.invalidateQueries({ queryKey: ["user-groups", userId] });
    },
  });

  const deleteUgMut = useMutation({
    mutationFn: (id: string) => adminApi.deleteUserGroup(id),
    onSuccess: () => {
      setSelectedUserGroupId(null);
      void queryClient.invalidateQueries({ queryKey: ["user-groups", userId] });
      void queryClient.invalidateQueries({
        queryKey: ["device-group-acls", userId],
      });
    },
  });

  const addMemberMut = useMutation({
    mutationFn: ({ groupId, uid }: { groupId: string; uid: string }) =>
      adminApi.addUserGroupMember(groupId, uid),
    onSuccess: () => {
      setAddMemberUserId("");
      void queryClient.invalidateQueries({
        queryKey: ["user-group-members", userId],
      });
      void queryClient.invalidateQueries({ queryKey: ["user-groups", userId] });
    },
  });

  const removeMemberMut = useMutation({
    mutationFn: ({ groupId, uid }: { groupId: string; uid: string }) =>
      adminApi.removeUserGroupMember(groupId, uid),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["user-group-members", userId],
      });
      void queryClient.invalidateQueries({ queryKey: ["user-groups", userId] });
    },
  });

  const createDgMut = useMutation({
    mutationFn: () =>
      adminApi.createDeviceGroup({
        name: newDgName.trim(),
        note: newDgNote.trim() || undefined,
      }),
    onSuccess: (created) => {
      setNewDgName("");
      setNewDgNote("");
      setSelectedDeviceGroupId(created.id);
      void queryClient.invalidateQueries({
        queryKey: ["device-groups", userId],
      });
    },
  });

  const deleteDgMut = useMutation({
    mutationFn: (id: string) => adminApi.deleteDeviceGroup(id),
    onSuccess: () => {
      setSelectedDeviceGroupId(null);
      void queryClient.invalidateQueries({
        queryKey: ["device-groups", userId],
      });
    },
  });

  const upsertAclMut = useMutation({
    mutationFn: (groupId: string) =>
      adminApi.upsertDeviceGroupAcl(groupId, {
        principal_type: aclPrincipalType,
        principal_id: aclPrincipalId,
        permission: aclPermission,
      }),
    onSuccess: () => {
      setAclPrincipalId("");
      void queryClient.invalidateQueries({
        queryKey: ["device-group-acls", userId],
      });
      void queryClient.invalidateQueries({
        queryKey: ["device-groups", userId],
      });
    },
  });

  const deleteAclMut = useMutation({
    mutationFn: ({ groupId, aclId }: { groupId: string; aclId: string }) =>
      adminApi.deleteDeviceGroupAcl(groupId, aclId),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["device-group-acls", userId],
      });
      void queryClient.invalidateQueries({
        queryKey: ["device-groups", userId],
      });
    },
  });

  if (!canRead) {
    return (
      <div className="cinder-surface mx-auto max-w-2xl rounded-xl p-8 text-center text-sm text-rose-500">
        {t("groups.noPermission")}
      </div>
    );
  }

  const handleCreateUg = (e: FormEvent) => {
    e.preventDefault();
    if (!newUgName.trim()) return;
    createUgMut.mutate();
  };

  const handleCreateDg = (e: FormEvent) => {
    e.preventDefault();
    if (!newDgName.trim()) return;
    createDgMut.mutate();
  };

  const roleLabel = (r: string) => {
    if (r === "admin") return t("common.roleAdmin");
    if (r === "operator") return t("common.roleOperator");
    return t("common.roleUser");
  };

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">
            {t("groups.title")}
          </h1>
          <p className="cinder-muted text-xs">
            {t("groups.subtitle")}
            {!isAdmin && t("groups.readOnlyOps")}
          </p>
        </div>

        <div className="cinder-surface inline-flex rounded-lg p-1 text-xs">
          <button
            type="button"
            onClick={() => setTab("user_groups")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
              tab === "user_groups"
                ? "bg-amber-500 text-slate-950"
                : "cinder-muted hover:text-[var(--text-primary)]"
            }`}
          >
            <Users className="h-3.5 w-3.5" />
            {t("groups.userGroupsTab", {
              count: userGroupsQuery.data?.total ?? 0,
            })}
          </button>
          <button
            type="button"
            onClick={() => setTab("device_groups")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
              tab === "device_groups"
                ? "bg-amber-500 text-slate-950"
                : "cinder-muted hover:text-[var(--text-primary)]"
            }`}
          >
            <Layers className="h-3.5 w-3.5" />
            {t("groups.deviceGroupsTab", {
              count: deviceGroupsQuery.data?.total ?? 0,
            })}
          </button>
        </div>
      </div>

      {tab === "user_groups" ? (
        <div className="grid gap-5 lg:grid-cols-3">
          {/* Left: User Group List + Create */}
          <div className="space-y-4">
            {isAdmin && (
              <form
                onSubmit={handleCreateUg}
                className="cinder-surface space-y-2.5 rounded-xl p-4"
              >
                <h2 className="text-xs font-semibold">
                  {t("groups.newUserGroup")}
                </h2>
                <input
                  type="text"
                  required
                  value={newUgName}
                  onChange={(e) => setNewUgName(e.target.value)}
                  placeholder={t("groups.ugNamePlaceholder")}
                  className="cinder-elevated w-full rounded-lg px-3 py-1.5 text-xs outline-none focus:border-amber-500"
                />
                <input
                  type="text"
                  value={newUgNote}
                  onChange={(e) => setNewUgNote(e.target.value)}
                  placeholder={t("ab.optionalNotePlaceholder")}
                  className="cinder-elevated w-full rounded-lg px-3 py-1.5 text-xs outline-none focus:border-amber-500"
                />
                {createUgMut.isError && (
                  <p className="text-xs text-rose-500">
                    {(createUgMut.error as Error).message}
                  </p>
                )}
                <button
                  type="submit"
                  disabled={createUgMut.isPending}
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-60"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {t("groups.createUserGroup")}
                </button>
              </form>
            )}

            <div className="cinder-surface overflow-hidden rounded-xl">
              <div className="cinder-border border-b px-4 py-2.5 text-xs font-semibold">
                {t("groups.userGroupsTitle")}
              </div>
              {userGroupsQuery.isLoading ? (
                <div className="cinder-muted p-6 text-center text-xs">
                  {t("common.loading")}
                </div>
              ) : (userGroupsQuery.data?.data ?? []).length === 0 ? (
                <div className="cinder-muted p-6 text-center text-xs">
                  {t("groups.noUserGroups")}
                </div>
              ) : (
                <div className="divide-y divide-[var(--border-hairline)]">
                  {(userGroupsQuery.data?.data ?? []).map((g) => (
                    <button
                      key={g.id}
                      type="button"
                      onClick={() => setSelectedUserGroupId(g.id)}
                      className={`flex w-full items-center justify-between px-4 py-3 text-left text-xs transition-colors ${
                        activeUg?.id === g.id
                          ? "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                          : "hover:bg-black/5 dark:hover:bg-white/5"
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="truncate font-semibold">{g.name}</div>
                        {g.note && (
                          <div className="cinder-muted truncate text-[11px]">
                            {g.note}
                          </div>
                        )}
                      </div>
                      <span className="cinder-elevated ml-2 shrink-0 rounded-full px-2 py-0.5 text-[11px]">
                        {t("groups.membersCount", { count: g.member_count })}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Right: Selected User Group Members */}
          <div className="lg:col-span-2">
            {!activeUg ? (
              <div className="cinder-surface cinder-muted rounded-xl p-10 text-center text-xs">
                {t("groups.selectUgPrompt")}
              </div>
            ) : (
              <div className="cinder-surface space-y-4 rounded-xl p-5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <h2 className="text-base font-semibold">{activeUg.name}</h2>
                    <p className="cinder-muted text-xs">
                      {activeUg.note || t("groups.noDescription")}
                    </p>
                  </div>
                  {isAdmin && (
                    <button
                      type="button"
                      disabled={deleteUgMut.isPending}
                      onClick={() => {
                        if (
                          window.confirm(
                            t("groups.confirmDeleteUg", {
                              name: activeUg.name,
                            }),
                          )
                        ) {
                          deleteUgMut.mutate(activeUg.id);
                        }
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-500/20 dark:text-rose-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      {t("groups.deleteGroup")}
                    </button>
                  )}
                </div>

                {isAdmin && (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (addMemberUserId) {
                        addMemberMut.mutate({
                          groupId: activeUg.id,
                          uid: addMemberUserId,
                        });
                      }
                    }}
                    className="flex flex-wrap items-end gap-2"
                  >
                    <UserSearchSelect
                      value={addMemberUserId}
                      onChange={setAddMemberUserId}
                      emptyOptionLabel={t("groups.selectUserToAdd")}
                      showRole
                      className="min-w-60 flex-1"
                    />
                    <button
                      type="submit"
                      disabled={!addMemberUserId || addMemberMut.isPending}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
                    >
                      <UserPlus className="h-3.5 w-3.5" />
                      {t("groups.addMember")}
                    </button>
                  </form>
                )}

                <div className="cinder-border overflow-hidden rounded-lg border">
                  {membersQuery.isLoading ? (
                    <div className="cinder-muted p-6 text-center text-xs">
                      {t("groups.loadingMembers")}
                    </div>
                  ) : (membersQuery.data?.data ?? []).length === 0 ? (
                    <div className="cinder-muted p-6 text-center text-xs">
                      {t("groups.noMembers")}
                    </div>
                  ) : (
                    <table className="w-full text-left text-xs">
                      <thead className="cinder-elevated cinder-muted">
                        <tr>
                          <th className="px-4 py-2 font-medium">
                            {t("groups.colUsername")}
                          </th>
                          <th className="px-4 py-2 font-medium">
                            {t("groups.colRole")}
                          </th>
                          <th className="px-4 py-2 font-medium">
                            {t("common.status")}
                          </th>
                          {isAdmin && (
                            <th className="px-4 py-2 text-right font-medium">
                              {t("common.actions")}
                            </th>
                          )}
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border-hairline)]">
                        {(membersQuery.data?.data ?? []).map((m) => (
                          <tr key={m.user_id}>
                            <td className="px-4 py-2.5 font-medium">
                              @{m.username}
                              {m.display_name && (
                                <span className="cinder-muted ml-1.5 font-normal">
                                  ({m.display_name})
                                </span>
                              )}
                            </td>
                            <td className="px-4 py-2.5 uppercase">
                              {roleLabel(m.role)}
                            </td>
                            <td className="px-4 py-2.5">
                              {m.is_active
                                ? t("common.active")
                                : t("common.disabled")}
                            </td>
                            {isAdmin && (
                              <td className="px-4 py-2.5 text-right">
                                <button
                                  type="button"
                                  disabled={removeMemberMut.isPending}
                                  onClick={() =>
                                    removeMemberMut.mutate({
                                      groupId: activeUg.id,
                                      uid: m.user_id,
                                    })
                                  }
                                  className="cinder-muted rounded px-2 py-1 hover:bg-rose-500/10 hover:text-rose-500"
                                >
                                  {t("common.remove")}
                                </button>
                              </td>
                            )}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="grid gap-5 lg:grid-cols-3">
          {/* Left: Device Group List + Create */}
          <div className="space-y-4">
            {isAdmin && (
              <form
                onSubmit={handleCreateDg}
                className="cinder-surface space-y-2.5 rounded-xl p-4"
              >
                <h2 className="text-xs font-semibold">
                  {t("groups.newDeviceGroup")}
                </h2>
                <input
                  type="text"
                  required
                  value={newDgName}
                  onChange={(e) => setNewDgName(e.target.value)}
                  placeholder={t("groups.dgNamePlaceholder")}
                  className="cinder-elevated w-full rounded-lg px-3 py-1.5 text-xs outline-none focus:border-amber-500"
                />
                <input
                  type="text"
                  value={newDgNote}
                  onChange={(e) => setNewDgNote(e.target.value)}
                  placeholder={t("ab.optionalNotePlaceholder")}
                  className="cinder-elevated w-full rounded-lg px-3 py-1.5 text-xs outline-none focus:border-amber-500"
                />
                {createDgMut.isError && (
                  <p className="text-xs text-rose-500">
                    {(createDgMut.error as Error).message}
                  </p>
                )}
                <button
                  type="submit"
                  disabled={createDgMut.isPending}
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-60"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {t("groups.createDeviceGroup")}
                </button>
              </form>
            )}

            <div className="cinder-surface overflow-hidden rounded-xl">
              <div className="cinder-border border-b px-4 py-2.5 text-xs font-semibold">
                {t("groups.deviceGroupsTitle")}
              </div>
              {deviceGroupsQuery.isLoading ? (
                <div className="cinder-muted p-6 text-center text-xs">
                  {t("common.loading")}
                </div>
              ) : (deviceGroupsQuery.data?.data ?? []).length === 0 ? (
                <div className="cinder-muted p-6 text-center text-xs">
                  {t("groups.noDeviceGroups")}
                </div>
              ) : (
                <div className="divide-y divide-[var(--border-hairline)]">
                  {(deviceGroupsQuery.data?.data ?? []).map((g) => (
                    <button
                      key={g.id}
                      type="button"
                      onClick={() => setSelectedDeviceGroupId(g.id)}
                      className={`flex w-full items-center justify-between px-4 py-3 text-left text-xs transition-colors ${
                        activeDg?.id === g.id
                          ? "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                          : "hover:bg-black/5 dark:hover:bg-white/5"
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="truncate font-semibold">{g.name}</div>
                        <div className="cinder-muted text-[11px]">
                          {t("groups.dgSummary", {
                            devices: g.device_count,
                            acls: g.acl_count,
                          })}
                        </div>
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Right: Device Group ACL Matrix */}
          <div className="lg:col-span-2">
            {!activeDg ? (
              <div className="cinder-surface cinder-muted rounded-xl p-10 text-center text-xs">
                {t("groups.selectDgPrompt")}
              </div>
            ) : (
              <div className="cinder-surface space-y-4 rounded-xl p-5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <h2 className="text-base font-semibold">{activeDg.name}</h2>
                    <p className="cinder-muted text-xs">
                      {activeDg.note || t("groups.noDescription")} ·{" "}
                      {t("groups.assignedDevices", {
                        count: activeDg.device_count,
                      })}
                    </p>
                  </div>
                  {isAdmin && (
                    <button
                      type="button"
                      disabled={deleteDgMut.isPending}
                      onClick={() => {
                        if (
                          window.confirm(
                            t("groups.confirmDeleteDg", {
                              name: activeDg.name,
                            }),
                          )
                        ) {
                          deleteDgMut.mutate(activeDg.id);
                        }
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-500/20 dark:text-rose-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      {t("groups.deleteGroup")}
                    </button>
                  )}
                </div>

                {isAdmin && (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (aclPrincipalId) {
                        upsertAclMut.mutate(activeDg.id);
                      }
                    }}
                    className="grid items-end gap-2 sm:grid-cols-4"
                  >
                    <select
                      value={aclPrincipalType}
                      onChange={(e) => {
                        setAclPrincipalType(
                          e.target.value as "user" | "user_group",
                        );
                        setAclPrincipalId("");
                      }}
                      className="cinder-elevated rounded-lg px-2.5 py-1.5 text-xs outline-none focus:border-amber-500"
                    >
                      <option value="user_group">{t("ab.userGroup")}</option>
                      <option value="user">{t("ab.directUser")}</option>
                    </select>
                    {aclPrincipalType === "user" ? (
                      <UserSearchSelect
                        value={aclPrincipalId}
                        onChange={setAclPrincipalId}
                        emptyOptionLabel={t("ab.selectUser")}
                      />
                    ) : (
                      <select
                        value={aclPrincipalId}
                        onChange={(e) => setAclPrincipalId(e.target.value)}
                        className="cinder-elevated rounded-lg px-2.5 py-1.5 text-xs outline-none focus:border-amber-500"
                      >
                        <option value="">{t("ab.selectUserGroup")}</option>
                        {(userGroupsQuery.data?.data ?? []).map((ug) => (
                          <option key={ug.id} value={ug.id}>
                            {ug.name}
                          </option>
                        ))}
                      </select>
                    )}
                    <select
                      value={aclPermission}
                      onChange={(e) =>
                        setAclPermission(
                          e.target.value as "ro" | "rw" | "full",
                        )
                      }
                      className="cinder-elevated rounded-lg px-2.5 py-1.5 text-xs outline-none focus:border-amber-500"
                    >
                      <option value="ro">{t("groups.aclRo")}</option>
                      <option value="rw">{t("groups.aclRw")}</option>
                      <option value="full">{t("groups.aclFull")}</option>
                    </select>
                    <button
                      type="submit"
                      disabled={!aclPrincipalId || upsertAclMut.isPending}
                      className="inline-flex items-center justify-center gap-1 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
                    >
                      <Shield className="h-3.5 w-3.5" />
                      {t("groups.saveAcl")}
                    </button>
                  </form>
                )}

                {upsertAclMut.isError && (
                  <p className="text-xs text-rose-500">
                    {(upsertAclMut.error as Error).message}
                  </p>
                )}

                <div className="cinder-border overflow-hidden rounded-lg border">
                  {aclsQuery.isLoading ? (
                    <div className="cinder-muted p-6 text-center text-xs">
                      {t("groups.loadingAcls")}
                    </div>
                  ) : (aclsQuery.data?.data ?? []).length === 0 ? (
                    <div className="cinder-muted p-6 text-center text-xs">
                      {t("groups.noAcls")}
                    </div>
                  ) : (
                    <table className="w-full text-left text-xs">
                      <thead className="cinder-elevated cinder-muted">
                        <tr>
                          <th className="px-4 py-2 font-medium">
                            {t("groups.colType")}
                          </th>
                          <th className="px-4 py-2 font-medium">
                            {t("groups.colPrincipal")}
                          </th>
                          <th className="px-4 py-2 font-medium">
                            {t("groups.colPermission")}
                          </th>
                          {isAdmin && (
                            <th className="px-4 py-2 text-right font-medium">
                              {t("common.actions")}
                            </th>
                          )}
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border-hairline)]">
                        {(aclsQuery.data?.data ?? []).map((acl) => (
                          <tr key={acl.id}>
                            <td className="cinder-muted px-4 py-2.5">
                              {acl.principal_type === "user"
                                ? t("common.roleUser")
                                : t("ab.userGroup")}
                            </td>
                            <td className="px-4 py-2.5 font-medium">
                              {acl.principal_name || acl.principal_id}
                            </td>
                            <td className="px-4 py-2.5">
                              <span className="rounded-full bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold uppercase text-amber-700 dark:text-amber-300">
                                {acl.permission}
                              </span>
                            </td>
                            {isAdmin && (
                              <td className="px-4 py-2.5 text-right">
                                <button
                                  type="button"
                                  disabled={deleteAclMut.isPending}
                                  onClick={() =>
                                    deleteAclMut.mutate({
                                      groupId: activeDg.id,
                                      aclId: acl.id,
                                    })
                                  }
                                  className="cinder-muted rounded px-2 py-1 hover:bg-rose-500/10 hover:text-rose-500"
                                >
                                  {t("groups.revoke")}
                                </button>
                              </td>
                            )}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
