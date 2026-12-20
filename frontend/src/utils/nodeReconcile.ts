import type { NodeDisplayRow, NodeLiveRate, NodeStatus } from '../api/types';

/**
 * v1.3.5: Equality & row-reconciliation helpers for NodeStatus 2s/5s polling.
 *
 * Prevents whole-page re-renders and cross-group memo invalidation when poll
 * payloads carry identical figures in fresh JSON object references.
 */

export const nodeLiveKey = (groupId: number, nodeId: string) => `${groupId}:${nodeId}`;

/** Compare two live-rate Maps by size and per-key (upload_bps, download_bps). */
export function sameLiveRates(
  a: Map<string, NodeLiveRate>,
  b: Map<string, NodeLiveRate>,
): boolean {
  if (a === b) return true;
  if (a.size !== b.size) return false;
  for (const [k, va] of a) {
    const vb = b.get(k);
    if (!vb || va.upload_bps !== vb.upload_bps || va.download_bps !== vb.download_bps) {
      return false;
    }
  }
  return true;
}

/** Structural deep equality for plain JSON values (primitives, arrays, objects). */
export function plainDeepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') {
    return false;
  }
  const arrA = Array.isArray(a);
  const arrB = Array.isArray(b);
  if (arrA || arrB) {
    if (!arrA || !arrB || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!plainDeepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;
  const keysA = Object.keys(objA);
  const keysB = Object.keys(objB);
  for (let i = 0; i < keysA.length; i++) {
    const k = keysA[i];
    if (!plainDeepEqual(objA[k], objB[k])) return false;
  }
  for (let i = 0; i < keysB.length; i++) {
    const k = keysB[i];
    if (!Object.prototype.hasOwnProperty.call(objA, k) && objB[k] !== undefined) {
      return false;
    }
  }
  return true;
}

const reconcileKey = (r: { group_id: number; node_id?: string | null }) =>
  `${r.group_id}\u0000${r.node_id ?? ''}`;

/**
 * v1.3.5: Reconcile incoming `/nodes` rows against previous state.
 *
 * Reuses the previous object reference for any node whose fields are all deeply
 * unchanged (even if KVS scan order shuffled). Returns `prev` itself when array
 * length, order, and every element reference are unchanged.
 */
export function reconcileNodeRows(
  prev: NodeStatus[] | null,
  next: NodeStatus[],
): NodeStatus[] {
  if (!prev) return next;
  if (prev.length === 0 && next.length === 0) return prev;

  const buckets = new Map<string, Array<{ row: NodeStatus; used: boolean }>>();
  for (let i = 0; i < prev.length; i++) {
    const row = prev[i];
    const k = reconcileKey(row);
    const list = buckets.get(k);
    if (list) {
      list.push({ row, used: false });
    } else {
      buckets.set(k, [{ row, used: false }]);
    }
  }

  const out = new Array<NodeStatus>(next.length);
  for (let i = 0; i < next.length; i++) {
    const candidate = next[i];
    const list = buckets.get(reconcileKey(candidate));
    let matched: NodeStatus | undefined;
    if (list) {
      for (let j = 0; j < list.length; j++) {
        const entry = list[j];
        if (!entry.used && plainDeepEqual(entry.row, candidate)) {
          entry.used = true;
          matched = entry.row;
          break;
        }
      }
    }
    out[i] = matched ?? candidate;
  }

  if (prev.length === out.length) {
    let allSameRef = true;
    for (let i = 0; i < prev.length; i++) {
      if (prev[i] !== out[i]) {
        allSameRef = false;
        break;
      }
    }
    if (allSameRef) return prev;
  }

  return out;
}

// v1.3.5: WeakMap keyed by immutable `baseRow` object reference caches the last
// merged NodeDisplayRow for that exact baseRow without mutating React refs
// during render (keeps react-hooks/refs clean under React 19 / React Compiler).
const defaultMergedRowCache = new WeakMap<NodeDisplayRow, NodeDisplayRow>();

/**
 * v1.3.5: Overlay pushed live rates onto base node rows while preserving per-row
 * object identity across unrelated group updates:
 * - Returns `baseRow` directly when no override is needed (offline, no live entry,
 *   or live bps already equals `baseRow`'s bps).
 * - Reuses the previously merged row for `baseRow` when `baseRow` identity and
 *   effective `(upload_bps, download_bps)` are unchanged.
 */
export function mergeNodeLiveRates(
  baseRows: NodeDisplayRow[] | null,
  liveRates: Map<string, NodeLiveRate>,
  cache: WeakMap<NodeDisplayRow, NodeDisplayRow> = defaultMergedRowCache,
): NodeDisplayRow[] | null {
  if (!baseRows || liveRates.size === 0) return baseRows;

  let anyOverridden = false;
  const out = baseRows.map((r) => {
    const live = r.online && r.node_id ? liveRates.get(nodeLiveKey(r.group_id, r.node_id)) : undefined;
    if (!live || (r.upload_bps === live.upload_bps && r.download_bps === live.download_bps)) {
      return r;
    }
    anyOverridden = true;
    const prevMerged = cache.get(r);
    if (
      prevMerged &&
      prevMerged.upload_bps === live.upload_bps &&
      prevMerged.download_bps === live.download_bps
    ) {
      return prevMerged;
    }
    const merged: NodeDisplayRow = {
      ...r,
      upload_bps: live.upload_bps,
      download_bps: live.download_bps,
    };
    cache.set(r, merged);
    return merged;
  });

  return anyOverridden ? out : baseRows;
}

/** Shallow element-by-element strict reference equality for group row slices. */
export function areNodeRowArraysEqual(
  a: readonly NodeDisplayRow[],
  b: readonly NodeDisplayRow[],
): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}
