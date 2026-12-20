import { Card, Segmented, Select, Space, Spin, Empty, message } from 'antd';
import { Column } from '@ant-design/charts';
import axios from 'axios';
import { memo, useCallback, useEffect, useMemo, useState } from 'react';
import api from '../api/client';
import type { ApiEnvelope, TrafficHistoryResponse } from '../api/types';
import { useI18n } from '../i18n/context';
import { formatBytes } from '../utils/format';
import { foldBuckets, OTHER_SERIES, SERIES_COLORS_LIGHT } from '../utils/trafficBuckets';
import type { TrafficPoint } from '../utils/trafficBuckets';

type Range = '1d' | '7d' | '30d';

/** A plotted point with its legend label resolved (the fold layer stays
 *  i18n-free; translation happens here, at render time). */
type ChartPoint = TrafficPoint & { groupLabel: string };

interface Props {
  /** Rules for the admin drill-down Select. Omit to hide the filter (the
   *  Account page: the API pins non-admins to their own uid anyway). */
  rules?: { id: number; name: string }[];
}

/**
 * v1.2.0: traffic-history chart (1d hourly / 7d / 30d daily).
 *
 * The primary series is BILLED traffic — the same number the quota deducts, so
 * this chart can never disagree with "已用流量". Real (unrated) up/down live in
 * the tooltip; on a rate≠1 line the two visibly differ, and showing only the
 * real bytes would read as the panel over-charging.
 *
 * Buckets are stored in UTC; grouping into days happens HERE, in the viewer's
 * timezone — a server-side UTC day starts at 08:00 for a CST viewer and would
 * misfile "yesterday's" traffic.
 */
const TrafficChart = memo(function TrafficChart({ rules }: Props) {
  const { t } = useI18n();
  const [range, setRange] = useState<Range>('7d');
  const [ruleId, setRuleId] = useState<number | undefined>(undefined);
  const [resp, setResp] = useState<TrafficHistoryResponse | null>(null);
  const [loading, setLoading] = useState(true);

  // v1.3.5: cancel stale in-flight request on range/rule switch or unmount,
  // suppressing abort errors and keeping loading=true until the active request settles.
  useEffect(() => {
    const ac = new AbortController();
    const { signal } = ac;
    setLoading(true);
    (async () => {
      try {
        const qs = new URLSearchParams({ range });
        if (ruleId !== undefined) qs.set('rule_id', String(ruleId));
        const res = await api.get<unknown, ApiEnvelope<TrafficHistoryResponse>>(
          `/stats/traffic?${qs}`,
          { signal },
        );
        if (signal.aborted) return;
        if (res.code !== 0 || !res.data) {
          message.error(res.message || t('loadFailed'));
          return;
        }
        setResp(res.data);
      } catch (err: unknown) {
        if (axios.isCancel(err) || signal.aborted) return;
        message.error(t('loadFailed'));
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    })();
    return () => {
      ac.abort();
    };
  }, [range, ruleId, t]);

  /** Zero-fill + viewer-timezone bucketing + per-line slicing. Lives in
   *  utils/trafficBuckets so the parts that actually break (timezone folding,
   *  which lines get their own color) are unit-tested rather than only
   *  observable by squinting at a rendered canvas. */
  const points: ChartPoint[] = useMemo(() => {
    if (!resp) return [];
    return foldBuckets(resp.buckets, resp.since, range === '1d').map((p) => ({
      ...p,
      // The folded tail carries a sentinel rather than a translated string, so
      // the fold logic stays language-independent and testable.
      groupLabel: p.group === OTHER_SERIES ? t('otherLines') : p.group,
    }));
  }, [resp, range, t]);

  const hasData = points.some((p) => p.billed > 0 || p.real_upload > 0 || p.real_download > 0);

  // v1.3.5: stabilize Select/Segmented options, handlers, and @ant-design/charts config objects
  // so useChart's lodash.isEqual check does not trigger full canvas redraws on no-op renders.
  const ruleOptions = useMemo(
    () => (rules ? rules.map((r) => ({ value: r.id, label: r.name })) : []),
    [rules],
  );
  const rangeOptions = useMemo(
    () => [
      { value: '1d', label: t('range1d') },
      { value: '7d', label: t('range7d') },
      { value: '30d', label: t('range30d') },
    ],
    [t],
  );
  const handleRuleChange = useCallback((v: number | undefined) => setRuleId(v), []);
  const handleRangeChange = useCallback((v: string | number) => setRange(v as Range), []);

  const scale = useMemo(() => ({ color: { range: SERIES_COLORS_LIGHT } }), []);
  const legend = useMemo(
    () => ({ color: { position: 'top', layout: { justifyContent: 'flex-end' } } }),
    [],
  );
  const columnStyle = useMemo(() => ({ radiusTopLeft: 4, radiusTopRight: 4 }), []);
  const axis = useMemo(
    () => ({
      // 30 days of labels don't fit; let the axis thin them out.
      x: { labelAutoHide: true, labelAutoRotate: false, title: false },
      y: {
        title: false,
        labelFormatter: (v: number) => formatBytes(v),
      },
    }),
    [],
  );
  const tooltip = useMemo(
    () => ({
      title: (d: ChartPoint) => d.label,
      items: [
        (d: ChartPoint) => ({
          name: `${d.groupLabel} · ${t('billedTraffic')}`,
          value: formatBytes(d.billed),
        }),
        (d: ChartPoint) => ({ name: t('realUpload'), value: formatBytes(d.real_upload) }),
        (d: ChartPoint) => ({ name: t('realDownload'), value: formatBytes(d.real_download) }),
      ],
    }),
    [t],
  );

  return (
    <Card
      title={t('trafficHistory')}
      style={{ marginTop: 16 }}
      extra={
        <Space wrap>
          {rules && rules.length > 0 && (
            <Select
              style={{ minWidth: 160 }}
              allowClear
              placeholder={t('allRules')}
              value={ruleId}
              onChange={handleRuleChange}
              options={ruleOptions}
            />
          )}
          <Segmented
            value={range}
            onChange={handleRangeChange}
            options={rangeOptions}
          />
        </Space>
      }
    >
      <Spin spinning={loading}>
        {!loading && !hasData ? (
          <Empty description={t('noTrafficYet')} image={Empty.PRESENTED_IMAGE_SIMPLE} />
        ) : (
          <Column
            /* @ant-design/charts v2 (G2 v5) options — NOT the v1 G2Plot shape
               (columnStyle/xAxis/yAxis), which v2 ignores. Note for anyone
               debugging "the chart is blank" in an embedded/背景 tab: G2 v5
               renders on requestAnimationFrame, and a hidden tab never fires
               rAF — the canvas stays empty with zero errors. Check
               document.visibilityState before suspecting this config. */
            height={260}
            data={points}
            xField="label"
            yField="billed"
            /* Stacked by line: one bar per time bucket, one segment per line.
               Part-to-whole over time — you see the total AND which line is
               responsible for it, which is the actual question being asked. */
            colorField="groupLabel"
            stack
            scale={scale}
            /* A legend is mandatory at >= 2 series: identity must never rest on
               color alone. Three of the light steps sit below 3:1 against the
               surface, so the label IS the required relief. */
            legend={legend}
            style={columnStyle}
            axis={axis}
            tooltip={tooltip}
          />
        )}
      </Spin>
    </Card>
  );
});

export default TrafficChart;
