import type { ForwardRule } from '../api/types';
import type { NodeGroupSummary } from '../components/nodes/aggregate';

/**
 * v1.3.5: Equality comparators for Dashboard 10s polling state updates.
 *
 * Compares only the projection of `/rules`, `/groups`, and `/nodes` that the
 * Dashboard actually renders, so volatile per-node fields (`last_seen`,
 * `uptime`, `cpu`, `mem`) never trigger wasted re-renders or chart redraws when
 * fleet totals are unchanged.
 */

export interface DashboardStats {
  rules: number;
  groups: number;
}

export function sameStats(a: DashboardStats, b: DashboardStats): boolean {
  return a.rules === b.rules && a.groups === b.groups;
}

export type DashboardRuleComparable = Pick<
  ForwardRule,
  'id' | 'name' | 'paused' | 'device_group_in'
>;

export function sameRules(
  a: readonly DashboardRuleComparable[],
  b: readonly DashboardRuleComparable[],
): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (
      a[i].id !== b[i].id ||
      a[i].name !== b[i].name ||
      a[i].paused !== b[i].paused ||
      a[i].device_group_in !== b[i].device_group_in
    ) {
      return false;
    }
  }
  return true;
}

export function sameNodeGroupSummaries(
  a: readonly NodeGroupSummary[],
  b: readonly NodeGroupSummary[],
): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const ga = a[i];
    const gb = b[i];
    if (
      ga.group_id !== gb.group_id ||
      ga.group_name !== gb.group_name ||
      ga.online_nodes !== gb.online_nodes ||
      ga.total_nodes !== gb.total_nodes ||
      ga.connections !== gb.connections ||
      ga.upload_bps !== gb.upload_bps ||
      ga.download_bps !== gb.download_bps ||
      ga.upload_bytes !== gb.upload_bytes ||
      ga.download_bytes !== gb.download_bytes ||
      ga.status !== gb.status
    ) {
      return false;
    }
  }
  return true;
}
