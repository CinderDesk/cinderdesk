export interface FleetFocusGateInput {
  /** True once the user actively took focus/input outside the virtualized list. */
  returnFocusCancelled: boolean;
  /** True iff `document.activeElement` is null, `document.body`, or inside the virtualized list. */
  listOwnsFocus: boolean;
}

/**
 * Shared guard determining whether Fleet route-return or fallback focus restoration may move
 * DOM focus without overriding intentional user input (audit item B).
 */
export function canApplyFleetFocusRestore(input: FleetFocusGateInput): boolean {
  return !input.returnFocusCancelled && input.listOwnsFocus;
}

/**
 * Evaluates whether the current active element still permits the virtualized list to claim or
 * retain DOM focus (null, `document.body`, or a descendant of `listContainer`).
 */
export function doesListOwnActiveFocus(
  activeElement: Element | null,
  bodyElement: Element | null,
  listContainer: Pick<Node, "contains"> | null,
): boolean {
  if (!activeElement || activeElement === bodyElement) {
    return true;
  }
  return Boolean(listContainer?.contains(activeElement));
}
