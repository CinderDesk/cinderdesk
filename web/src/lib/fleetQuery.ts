export type FleetDevicesQueryKey = readonly [
  "devices",
  string,
  string,
  number,
  string,
];

/**
 * Only reuse previous query rows as `placeholderData` when the user is refining
 * search text within the exact same principal (`userId`), admission filter
 * (`statusFilter`), and pagination page (`page`).
 *
 * Switching admission status (e.g. Approved -> Blocked), navigating to an
 * uncached page, or switching principal MUST return `undefined` so stale rows
 * from another status/page/user are never displayed or clickable while loading.
 */
export function selectFleetPlaceholderData<T>(
  previousData: T | undefined,
  previousQueryKey: readonly unknown[] | undefined,
  currentQueryKey: FleetDevicesQueryKey,
): T | undefined {
  if (previousData === undefined || !previousQueryKey) {
    return undefined;
  }
  if (
    previousQueryKey[0] !== currentQueryKey[0] ||
    previousQueryKey[1] !== currentQueryKey[1] ||
    previousQueryKey[2] !== currentQueryKey[2] ||
    previousQueryKey[3] !== currentQueryKey[3]
  ) {
    return undefined;
  }
  return previousData;
}
