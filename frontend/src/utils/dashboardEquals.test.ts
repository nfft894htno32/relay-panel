import { describe, expect, it } from 'vitest';
import type { ForwardRule, NodeStatus } from '../api/types';
import { aggregateNodesByGroup } from '../components/nodes/aggregate';
import { sameNodeGroupSummaries, sameRules, sameStats } from './dashboardEquals';

const mkRule = (over: Partial<ForwardRule> = {}): ForwardRule =>
  ({
    id: 1,
    name: 'HK-Relay',
    paused: false,
    device_group_in: 10,
    traffic_used: 100,
    status: 'running',
    ...over,
  }) as ForwardRule;

const mkNode = (over: Partial<NodeStatus> = {}): NodeStatus =>
  ({
    group_id: 1,
    group_name: 'Group-1',
    group_sort_order: 1,
    node_id: 'n1',
    online: true,
    cpu: 12.5,
    mem: 40.2,
    connections: 4,
    uptime: 100,
    last_seen: '2026-01-01T00:00:00Z',
    upload_bps: 500,
    download_bps: 800,
    boot_upload_bytes: 10_000,
    boot_download_bytes: 20_000,
    ...over,
  }) as NodeStatus;

describe('sameStats', () => {
  it('compares rules and groups counts', () => {
    expect(sameStats({ rules: 3, groups: 2 }, { rules: 3, groups: 2 })).toBe(true);
    expect(sameStats({ rules: 3, groups: 2 }, { rules: 4, groups: 2 })).toBe(false);
    expect(sameStats({ rules: 3, groups: 2 }, { rules: 3, groups: 1 })).toBe(false);
  });
});

describe('sameRules', () => {
  it('ignores non-dashboard fields like traffic_used while detecting id/name/paused/device_group_in changes', () => {
    const a = [mkRule({ traffic_used: 100 })];
    const b = [mkRule({ traffic_used: 999_999 })];
    expect(sameRules(a, b)).toBe(true);

    expect(sameRules(a, [mkRule({ name: 'Renamed' })])).toBe(false);
    expect(sameRules(a, [mkRule({ paused: true })])).toBe(false);
    expect(sameRules(a, [mkRule({ device_group_in: 99 })])).toBe(false);
    expect(sameRules(a, [])).toBe(false);
  });
});

describe('sameNodeGroupSummaries', () => {
  it('treats idle heartbeats with changing cpu/mem/uptime/last_seen as equal', () => {
    const poll1 = aggregateNodesByGroup([
      mkNode({ cpu: 5, mem: 20, uptime: 100, last_seen: '2026-01-01T00:00:00Z' }),
    ]);
    const poll2 = aggregateNodesByGroup([
      mkNode({ cpu: 88, mem: 65, uptime: 110, last_seen: '2026-01-01T00:00:10Z' }),
    ]);
    expect(sameNodeGroupSummaries(poll1, poll2)).toBe(true);
  });

  it('detects changes in aggregated group metrics or group order', () => {
    const base = aggregateNodesByGroup([
      mkNode({ group_id: 1, group_sort_order: 1, connections: 4 }),
      mkNode({ group_id: 2, group_sort_order: 2, connections: 2 }),
    ]);
    const changedConn = aggregateNodesByGroup([
      mkNode({ group_id: 1, group_sort_order: 1, connections: 5 }),
      mkNode({ group_id: 2, group_sort_order: 2, connections: 2 }),
    ]);
    const reordered = aggregateNodesByGroup([
      mkNode({ group_id: 1, group_sort_order: 2, connections: 4 }),
      mkNode({ group_id: 2, group_sort_order: 1, connections: 2 }),
    ]);
    expect(sameNodeGroupSummaries(base, changedConn)).toBe(false);
    expect(sameNodeGroupSummaries(base, reordered)).toBe(false);
  });
});
