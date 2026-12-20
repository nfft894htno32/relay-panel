import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import { message } from 'antd';

const { mockGet } = vi.hoisted(() => ({ mockGet: vi.fn() }));

vi.mock('../api/client', () => ({
  default: { get: mockGet },
}));
vi.mock('@ant-design/charts', () => ({
  Column: ({ data }: { data: unknown[] }) => (
    <div data-testid="traffic-column" data-points={JSON.stringify(data)} />
  ),
  Line: ({ data }: { data: unknown[] }) => (
    <div data-testid="metrics-line" data-points={JSON.stringify(data)} />
  ),
}));

import TrafficChart from './TrafficChart';
import NodeMetricsChart from './NodeMetricsChart';

interface CapturedCall {
  url: string;
  signal: AbortSignal;
  resolve: (val: unknown) => void;
  reject: (err: unknown) => void;
}

const ok = <T,>(data: T) => ({ code: 0, message: 'ok', data });

describe('Chart range switching cancellation (F5)', () => {
  let calls: CapturedCall[];
  let errorSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    calls = [];
    mockGet.mockReset();
    mockGet.mockImplementation((url: string, config?: { signal?: AbortSignal }) => {
      return new Promise((resolve, reject) => {
        calls.push({
          url,
          signal: config?.signal as AbortSignal,
          resolve,
          reject,
        });
      });
    });
    errorSpy = vi.spyOn(message, 'error').mockImplementation(() => ({}) as never);
  });

  afterEach(() => {
    errorSpy.mockRestore();
  });

  it('TrafficChart aborts stale requests on rapid range switching, shows latest data, and suppresses abort errors', async () => {
    render(<TrafficChart rules={[{ id: 1, name: 'Rule-A' }]} />);
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toContain('range=7d');
    expect(calls[0].signal.aborted).toBe(false);

    // Rapidly switch 7d -> 1d -> 30d
    fireEvent.click(screen.getByText('range1d'));
    expect(calls[0].signal.aborted).toBe(true);
    expect(calls).toHaveLength(2);
    expect(calls[1].url).toContain('range=1d');

    fireEvent.click(screen.getByText('range30d'));
    expect(calls[1].signal.aborted).toBe(true);
    expect(calls).toHaveLength(3);
    expect(calls[2].url).toContain('range=30d');
    expect(calls[2].signal.aborted).toBe(false);

    // First aborted call rejects with AbortError; second aborted call resolves late with stale data
    await act(async () => {
      calls[0].reject(new DOMException('The operation was aborted.', 'AbortError'));
      calls[1].resolve(
        ok({
          granularity: 'hour',
          since: '2026-01-01 00:00:00',
          buckets: [
            {
              bucket: '2026-01-01 01:00:00',
              group_id: 1,
              group_name: 'STALE-1D',
              real_upload: 10,
              real_download: 10,
              billed_total: 20,
            },
          ],
        }),
      );
      await Promise.resolve();
    });

    expect(errorSpy).not.toHaveBeenCalled();

    // Latest 30d request resolves
    await act(async () => {
      calls[2].resolve(
        ok({
          granularity: 'day',
          since: '2026-01-01 00:00:00',
          buckets: [
            {
              bucket: '2026-01-02 00:00:00',
              group_id: 2,
              group_name: 'LATEST-30D',
              real_upload: 1000,
              real_download: 2000,
              billed_total: 3000,
            },
          ],
        }),
      );
      await Promise.resolve();
    });

    expect(errorSpy).not.toHaveBeenCalled();
    const chartData = screen.getByTestId('traffic-column').getAttribute('data-points') ?? '';
    expect(chartData).toContain('LATEST-30D');
    expect(chartData).not.toContain('STALE-1D');
  });

  it('NodeMetricsChart aborts previous range request, renders latest metrics, and does not toast on abort', async () => {
    render(<NodeMetricsChart />);
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe('/stats/node-metrics?range=1d');
    expect(calls[0].signal.aborted).toBe(false);

    // Switch 1d -> 7d while 1d is still pending
    fireEvent.click(screen.getByText('range7d'));
    expect(calls[0].signal.aborted).toBe(true);
    expect(calls).toHaveLength(2);
    expect(calls[1].url).toBe('/stats/node-metrics?range=7d');
    expect(calls[1].signal.aborted).toBe(false);

    // Aborted 1d request rejects
    await act(async () => {
      calls[0].reject(new DOMException('The operation was aborted.', 'AbortError'));
      await Promise.resolve();
    });
    expect(errorSpy).not.toHaveBeenCalled();

    // Active 7d request resolves
    await act(async () => {
      calls[1].resolve(
        ok({
          granularity: 'hour',
          since: '2026-01-01 00:00:00',
          buckets: [
            {
              bucket: '2026-01-03 12:00:00',
              node_id: 'hk-node',
              group_id: 1,
              group_name: 'HK-7D-Group',
              cpu_avg: 0.42,
              cpu_max: 0.88,
              mem_avg: 0.5,
              mem_max: 0.6,
              conn_avg: 12,
              conn_max: 25,
            },
          ],
        }),
      );
      await Promise.resolve();
    });

    expect(errorSpy).not.toHaveBeenCalled();
    const chartData = screen.getByTestId('metrics-line').getAttribute('data-points') ?? '';
    expect(chartData).toContain('HK-7D-Group');
  });
});
