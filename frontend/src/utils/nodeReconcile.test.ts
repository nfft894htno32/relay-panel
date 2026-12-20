import { describe, expect, it } from 'vitest';
import type { NodeDisplayRow, NodeLiveRate, NodeStatus } from '../api/types';
import {
  areNodeRowArraysEqual,
  mergeNodeLiveRates,
  nodeLiveKey,
  plainDeepEqual,
  reconcileNodeRows,
  sameLiveRates,
} from './nodeReconcile';

const mkNode = (over: Partial<NodeStatus> = {}): NodeStatus => ({
  group_id: 1,
  group_name: 'HK',
  node_id: 'n1',
  online: true,
  cpu: 10,
  mem: 20,
  connections: 3,
  uptime: 1000,
  last_seen: '2026-01-01T00:00:00Z',
  upload_bps: 100,
  download_bps: 200,
  ...over,
});

const mkRateMap = (items: NodeLiveRate[]): Map<string, NodeLiveRate> => {
  const m = new Map<string, NodeLiveRate>();
  for (const item of items) {
    m.set(nodeLiveKey(item.group_id, item.node_id), item);
  }
  return m;
};

describe('sameLiveRates', () => {
  it('returns true for identical Map references or Maps with equal keys and bps', () => {
    const a = mkRateMap([
      { group_id: 1, node_id: 'n1', upload_bps: 100, download_bps: 200 },
      { group_id: 2, node_id: 'n2', upload_bps: 300, download_bps: 400 },
    ]);
    const b = mkRateMap([
      { group_id: 1, node_id: 'n1', upload_bps: 100, download_bps: 200 },
      { group_id: 2, node_id: 'n2', upload_bps: 300, download_bps: 400 },
    ]);
    expect(sameLiveRates(a, a)).toBe(true);
    expect(sameLiveRates(a, b)).toBe(true);
  });

  it('returns false when size, keys, upload_bps, or download_bps differ', () => {
    const base = mkRateMap([{ group_id: 1, node_id: 'n1', upload_bps: 100, download_bps: 200 }]);
    expect(sameLiveRates(base, new Map())).toBe(false);
    expect(
      sameLiveRates(
        base,
        mkRateMap([{ group_id: 1, node_id: 'n2', upload_bps: 100, download_bps: 200 }]),
      ),
    ).toBe(false);
    expect(
      sameLiveRates(
        base,
        mkRateMap([{ group_id: 1, node_id: 'n1', upload_bps: 101, download_bps: 200 }]),
      ),
    ).toBe(false);
    expect(
      sameLiveRates(
        base,
        mkRateMap([{ group_id: 1, node_id: 'n1', upload_bps: 100, download_bps: 201 }]),
      ),
    ).toBe(false);
  });
});

describe('plainDeepEqual & reconcileNodeRows', () => {
  it('handles nested arrays, quotas, and optional undefined keys', () => {
    const a = mkNode({
      disks: [{ mount: '/', fs_type: 'ext4', total: 100, used: 40 }],
      label: undefined,
    });
    const b = mkNode({
      disks: [{ mount: '/', fs_type: 'ext4', total: 100, used: 40 }],
    });
    expect(plainDeepEqual(a, b)).toBe(true);
    expect(
      plainDeepEqual(a, mkNode({ disks: [{ mount: '/', fs_type: 'ext4', total: 100, used: 41 }] })),
    ).toBe(false);
  });

  it('returns prev array reference when length, order, and all node fields are unchanged', () => {
    const n1 = mkNode({ node_id: 'n1' });
    const n2 = mkNode({ group_id: 2, node_id: 'n2' });
    const prev = [n1, n2];
    const next = [mkNode({ node_id: 'n1' }), mkNode({ group_id: 2, node_id: 'n2' })];

    const out = reconcileNodeRows(prev, next);
    expect(out).toBe(prev);
    expect(out[0]).toBe(n1);
    expect(out[1]).toBe(n2);
  });

  it('reuses unchanged node references when only one node changes or order shuffles', () => {
    const n1 = mkNode({ node_id: 'n1', cpu: 10 });
    const n2 = mkNode({ group_id: 2, node_id: 'n2', cpu: 20 });
    const prev = [n1, n2];

    const partial = reconcileNodeRows(prev, [
      mkNode({ node_id: 'n1', cpu: 55 }),
      mkNode({ group_id: 2, node_id: 'n2', cpu: 20 }),
    ]);
    expect(partial).not.toBe(prev);
    expect(partial[0]).not.toBe(n1);
    expect(partial[0].cpu).toBe(55);
    expect(partial[1]).toBe(n2);

    const shuffled = reconcileNodeRows(prev, [
      mkNode({ group_id: 2, node_id: 'n2', cpu: 20 }),
      mkNode({ node_id: 'n1', cpu: 10 }),
    ]);
    expect(shuffled[0]).toBe(n2);
    expect(shuffled[1]).toBe(n1);
  });
});

describe('mergeNodeLiveRates & areNodeRowArraysEqual', () => {
  it('returns baseRow directly when no live override is needed, and caches merged rows per baseRow', () => {
    const cache = new WeakMap<NodeDisplayRow, NodeDisplayRow>();
    const g1 = mkNode({ group_id: 1, node_id: 'n1', upload_bps: 100, download_bps: 200 });
    const g2 = mkNode({ group_id: 2, node_id: 'n2', upload_bps: 300, download_bps: 400 });
    const base = [g1, g2];

    // Live rate matches baseRow bps -> returns baseRow directly
    const sameAsBase = mergeNodeLiveRates(
      base,
      mkRateMap([{ group_id: 1, node_id: 'n1', upload_bps: 100, download_bps: 200 }]),
      cache,
    )!;
    expect(sameAsBase).toBe(base);
    expect(sameAsBase[0]).toBe(g1);

    // Tick 1: override both groups
    const tick1 = mergeNodeLiveRates(
      base,
      mkRateMap([
        { group_id: 1, node_id: 'n1', upload_bps: 1000, download_bps: 2000 },
        { group_id: 2, node_id: 'n2', upload_bps: 3000, download_bps: 4000 },
      ]),
      cache,
    )!;
    expect(tick1[0].upload_bps).toBe(1000);
    expect(tick1[1].upload_bps).toBe(3000);

    // Tick 2: Group 1 changes, Group 2 keeps same live rate -> Group 2 merged row reference is preserved
    const tick2 = mergeNodeLiveRates(
      base,
      mkRateMap([
        { group_id: 1, node_id: 'n1', upload_bps: 9000, download_bps: 8000 },
        { group_id: 2, node_id: 'n2', upload_bps: 3000, download_bps: 4000 },
      ]),
      cache,
    )!;
    expect(tick2[0]).not.toBe(tick1[0]);
    expect(tick2[0].upload_bps).toBe(9000);
    expect(tick2[1]).toBe(tick1[1]);
    expect(areNodeRowArraysEqual([tick1[1]], [tick2[1]])).toBe(true);
    expect(areNodeRowArraysEqual([tick1[0]], [tick2[0]])).toBe(false);
  });
});
