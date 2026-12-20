import { Card, Col, Row, Statistic, Table, Tag, Typography, Alert, Modal, Button, Space, Tooltip } from 'antd';
import {
  CloudServerOutlined, ApiOutlined, DashboardOutlined, ReloadOutlined,
  ArrowUpOutlined, ArrowDownOutlined,
} from '@ant-design/icons';
import axios from 'axios';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../api/client';
import type { ApiEnvelope, ForwardRule, DeviceGroup, NodeStatus } from '../api/types';
import { useI18n } from '../i18n/context';
import { aggregateNodesByGroup, type NodeGroupSummary } from '../components/nodes/aggregate';
import TrafficChart from '../components/TrafficChart';
import NodeMetricsChart from '../components/NodeMetricsChart';
import { formatBps, formatBytes } from '../utils/format';
import { sameNodeGroupSummaries, sameRules, sameStats } from '../utils/dashboardEquals';
import { PanelUpdateButton } from '../components/PanelUpdateButton';
import { useIsMobile, useTableScroll } from '../hooks/useIsMobile';

const { Text } = Typography;

const GROUP_ROW_STYLE = { cursor: 'pointer' } as const;
const statusColor = (s: string) =>
  s === 'online' ? 'green' : s === 'partial' ? 'orange' : 'red';

interface VersionInfo {
  current_version: string;
  latest_version: string;
  has_update: boolean;
  is_outdated: boolean;
  release_url: string;
  release_notes: string;
  published_at: string;
  check_failed: boolean;
  error_message: string;
}

const IGNORED_KEY = 'relaypanel_ignored_version';
const DEPLOY_DOC_URL = 'https://github.com/nfft894htno32/relay-panel/blob/main/README.md#-更新';

export default function Dashboard() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const isMobile = useIsMobile();
  const tableScroll = useTableScroll();
  const [stats, setStats] = useState({ rules: 0, groups: 0 });
  const [ruleList, setRuleList] = useState<ForwardRule[]>([]);
  // v1.3.5: store pre-aggregated NodeGroupSummary[] so volatile node fields
  // (last_seen/uptime/cpu/mem) never trigger Dashboard re-renders while idle.
  const [groups, setGroups] = useState<NodeGroupSummary[]>([]);
  const [versionInfo, setVersionInfo] = useState<VersionInfo | null>(null);
  const [showChangelog, setShowChangelog] = useState(false);
  const [versionRefreshing, setVersionRefreshing] = useState(false);
  const [loadFailed, setLoadFailed] = useState(false);

  const loadControllerRef = useRef<AbortController | null>(null);
  const versionControllerRef = useRef<AbortController | null>(null);

  // v1.3.5: StrictMode-safe in-flight guard + concurrent /rules, /groups, /nodes fetch.
  const load = useCallback(async () => {
    if (document.hidden) return;
    if (loadControllerRef.current) return;
    const ac = new AbortController();
    loadControllerRef.current = ac;
    try {
      const [coreSettled, nodesSettled] = await Promise.allSettled([
        Promise.all([
          api.get<unknown, ApiEnvelope<ForwardRule[]>>('/rules', { signal: ac.signal }),
          api.get<unknown, ApiEnvelope<DeviceGroup[]>>('/groups', { signal: ac.signal }),
        ]),
        api.get<unknown, ApiEnvelope<NodeStatus[]>>('/nodes', { signal: ac.signal }),
      ]);

      if (ac.signal.aborted) return;

      if (coreSettled.status === 'fulfilled') {
        const [rules, deviceGroups] = coreSettled.value;
        if (rules.code !== 0 || deviceGroups.code !== 0) {
          setLoadFailed(true);
        } else {
          setLoadFailed(false);
          const nextStats = {
            rules: rules.data?.length || 0,
            groups: deviceGroups.data?.length || 0,
          };
          setStats((prev) => (sameStats(prev, nextStats) ? prev : nextStats));
          const nextRules = rules.data || [];
          setRuleList((prev) => (sameRules(prev, nextRules) ? prev : nextRules));
        }
      } else {
        const err = coreSettled.reason;
        if (!axios.isCancel(err) && !ac.signal.aborted) {
          setLoadFailed(true);
        }
      }

      if (nodesSettled.status === 'fulfilled') {
        const nextGroups = aggregateNodesByGroup(nodesSettled.value.data || []);
        setGroups((prev) => (sameNodeGroupSummaries(prev, nextGroups) ? prev : nextGroups));
      }
    } finally {
      if (loadControllerRef.current === ac) {
        loadControllerRef.current = null;
      }
    }
  }, []);

  const checkVersion = useCallback(async (forceRefresh = false) => {
    if (!forceRefresh && versionControllerRef.current) return;
    versionControllerRef.current?.abort();
    const ac = new AbortController();
    versionControllerRef.current = ac;
    if (forceRefresh) setVersionRefreshing(true);
    try {
      // ?refresh=true bypasses the 30-minute server-side cache so the manual
      // "check update" button always queries GitHub live. Backend accepts
      // true/false/1/0; frontend standardizes on "true".
      const url = forceRefresh ? '/system/version?refresh=true' : '/system/version';
      const res = await api.get<unknown, VersionInfo>(url, { signal: ac.signal });
      if (ac.signal.aborted) return;
      setVersionInfo(res);
    } catch (err: unknown) {
      if (axios.isCancel(err) || ac.signal.aborted) return;
      // axios errors expose the response on err.response (AxiosError); other
      // throws just have a message. Read whatever is available and surface it
      // so the user can diagnose (was hardcoded "Network error" which always
      // showed even when the panel reached GitHub but a different layer
      // failed).
      const e = err as {
        response?: { data?: { error_message?: string; message?: string } };
        message?: string;
      };
      const serverMsg =
        e?.response?.data?.error_message ||
        e?.response?.data?.message ||
        e?.message;
      // v1.3.5: functional update avoids stale versionInfo === null closure in the 30m interval.
      setVersionInfo((prev) => ({
        current_version: prev?.current_version || '',
        latest_version: prev?.latest_version || '',
        has_update: false,
        is_outdated: false,
        release_url: '',
        release_notes: '',
        published_at: '',
        check_failed: true,
        error_message: serverMsg || 'Unknown error',
      }));
    } finally {
      if (forceRefresh && !ac.signal.aborted) {
        setVersionRefreshing(false);
      }
      if (versionControllerRef.current === ac) {
        versionControllerRef.current = null;
      }
    }
  }, []);

  useEffect(() => {
    void load();
    void checkVersion();
    const ti = window.setInterval(() => {
      void load();
    }, 10000);
    const tv = window.setInterval(() => {
      void checkVersion();
    }, 1800000); // 30 min
    return () => {
      window.clearInterval(ti);
      window.clearInterval(tv);
      loadControllerRef.current?.abort();
      loadControllerRef.current = null;
      versionControllerRef.current?.abort();
      versionControllerRef.current = null;
    };
  }, [load, checkVersion]);

  // v1.3.5: pause polling while hidden and immediately refresh when tab becomes visible.
  useEffect(() => {
    const handleVisibilityChange = () => {
      if (!document.hidden) {
        void load();
      }
    };
    document.addEventListener('visibilitychange', handleVisibilityChange);
    return () => {
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [load]);

  const chartRules = useMemo(
    () => ruleList.map((r) => ({ id: r.id, name: r.name })),
    [ruleList],
  );
  // v1.2.12: enabled / total rules per inbound group. Every node of a group
  // runs that group's rules, so this is also each machine's count when a
  // machine has its own group — and how a new machine is checked against the
  // old ones.
  const rulesByGroup = useMemo(() => {
    const m = new Map<number, { enabled: number; total: number }>();
    for (const r of ruleList) {
      const c = m.get(r.device_group_in) ?? { enabled: 0, total: 0 };
      c.total += 1;
      if (!r.paused) c.enabled += 1;
      m.set(r.device_group_in, c);
    }
    return m;
  }, [ruleList]);

  const groupColumns = useMemo(() => {
    const statusLabel = (s: string) =>
      s === 'online' ? t('groupStatusOnline')
        : s === 'partial' ? t('groupStatusPartial')
          : t('groupStatusOffline');

    return [
      {
        title: t('groupName'), key: 'group', width: 200,
        render: (_: unknown, r: NodeGroupSummary) => (
          <Space size={6}>
            <Text strong>{r.group_name || '-'}</Text>
            <Text type="secondary" style={{ fontSize: 12 }}>ID: {r.group_id}</Text>
          </Space>
        ),
      },
      {
        title: t('status'), key: 'status', width: 100,
        render: (_: unknown, r: NodeGroupSummary) => (
          <Tag color={statusColor(r.status)}>{statusLabel(r.status)}</Tag>
        ),
      },
      {
        title: t('groupNodes'), key: 'nodes', width: 90,
        render: (_: unknown, r: NodeGroupSummary) => (
          <span className="rp-mono">{r.online_nodes}/{r.total_nodes}</span>
        ),
      },
      {
        title: t('groupRules'), key: 'rules', width: 100,
        render: (_: unknown, r: NodeGroupSummary) => {
          const c = rulesByGroup.get(r.group_id) ?? { enabled: 0, total: 0 };
          return (
            <Tooltip title={t('groupRulesHint')}>
              <span className="rp-mono">{c.enabled}/{c.total}</span>
            </Tooltip>
          );
        },
      },
      {
        title: t('connections'), dataIndex: 'connections', key: 'connections', width: 90,
        render: (v: number) => <span className="rp-mono">{v}</span>,
      },
      {
        title: t('groupRate'), key: 'rate', width: 180,
        render: (_: unknown, r: NodeGroupSummary) => (
          <span className="rp-mono" style={{ display: 'inline-flex', flexWrap: 'wrap', gap: 8 }}>
            <Text type="secondary" style={{ fontSize: 12 }}>
              <ArrowUpOutlined /> {formatBps(r.upload_bps)}
            </Text>
            <Text type="secondary" style={{ fontSize: 12 }}>
              <ArrowDownOutlined /> {formatBps(r.download_bps)}
            </Text>
          </span>
        ),
      },
      {
        title: t('groupTraffic'), key: 'traffic', width: 200,
        render: (_: unknown, r: NodeGroupSummary) => (
          <Tooltip title={t('groupTrafficHint')}>
            <span className="rp-mono" style={{ display: 'inline-flex', flexWrap: 'wrap', gap: 8 }}>
              <Text type="secondary" style={{ fontSize: 12 }}>
                <ArrowUpOutlined /> {formatBytes(r.upload_bytes)}
              </Text>
              <Text type="secondary" style={{ fontSize: 12 }}>
                <ArrowDownOutlined /> {formatBytes(r.download_bytes)}
              </Text>
            </span>
          </Tooltip>
        ),
      },
    ];
  }, [t, rulesByGroup]);

  const handleGroupRow = useCallback(
    () => ({ onClick: () => navigate('/nodes'), style: GROUP_ROW_STYLE }),
    [navigate],
  );

  // Version banner logic
  const ignoredVersion = localStorage.getItem(IGNORED_KEY);
  const showUpdateBanner = versionInfo?.has_update
    && versionInfo.latest_version !== ignoredVersion;

  const handleIgnore = () => {
    if (versionInfo) {
      localStorage.setItem(IGNORED_KEY, versionInfo.latest_version);
      setVersionInfo({ ...versionInfo, has_update: false });
    }
  };

  const bannerMsg = versionInfo?.is_outdated
    ? t('versionOutdated').replace('{version}', versionInfo.latest_version)
    : t('newVersionFound').replace('{version}', versionInfo?.latest_version || '');

  return (
    <>
      {loadFailed && (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 16 }}
          title={t('loadFailed')}
          description={t('loadFailedRetry')}
        />
      )}
      {versionInfo?.check_failed && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          title={t('updateCheckFailed')}
          description={versionInfo.error_message || t('versionCheckFailed')}
        />
      )}
      {showUpdateBanner && (
        <Alert
          type={versionInfo?.is_outdated ? 'error' : 'info'}
          showIcon
          style={{ marginBottom: 16 }}
          title={bannerMsg}
          action={
            <Space>
              <Button size="small" onClick={handleIgnore}>{t('ignoreVersion')}</Button>
              <Button size="small" onClick={() => setShowChangelog(true)}>{t('viewChangelog')}</Button>
              <PanelUpdateButton
                currentVersion={versionInfo?.current_version || ''}
                targetVersion={versionInfo?.latest_version || ''}
                manualUrl={DEPLOY_DOC_URL}
              />
            </Space>
          }
        />
      )}
      {!versionInfo?.check_failed && !showUpdateBanner && versionInfo && (
        <Alert
          type="success"
          showIcon
          style={{ marginBottom: 16 }}
          title={`${t('currentVersion')}: v${versionInfo.current_version} · ${t('upToDate')}`}
        />
      )}

      <div className="rp-page-header">
        <h2 className="rp-page-title">
          <DashboardOutlined /> {t('dashboard')}
          {versionInfo && (
            <Space size="middle" style={{ marginLeft: 16, fontSize: 13, fontWeight: 'normal' }}>
              <Text type="secondary">
                {t('currentVersion')}: <span className="rp-mono">v{versionInfo.current_version}</span>
              </Text>
              {versionInfo.has_update && (
                <Text type="warning">
                  {t('latestVersion')}: <span className="rp-mono">{versionInfo.latest_version}</span>
                </Text>
              )}
            </Space>
          )}
        </h2>
        <Tooltip title={t('checkUpdate')}>
          <Button
            icon={<ReloadOutlined />}
            loading={versionRefreshing}
            onClick={() => checkVersion(true)}
          >
            {t('checkUpdate')}
          </Button>
        </Tooltip>
      </div>
      <Row gutter={isMobile ? 8 : 16} style={{ marginBottom: 20 }}>
        <Col span={12}>
          <Card className="rp-stat-card"><Statistic title={t('forwardRules')} value={stats.rules} prefix={<ApiOutlined style={{ color: 'var(--rp-primary)' }} />} /></Card>
        </Col>
        <Col span={12}>
          <Card className="rp-stat-card"><Statistic title={t('deviceGroups')} value={stats.groups} prefix={<CloudServerOutlined style={{ color: 'var(--rp-primary)' }} />} /></Card>
        </Col>
      </Row>

      {/* v1.2.0: fleet-wide traffic trend, with per-rule drill-down. */}
      <TrafficChart rules={chartRules} />

      {/* v1.2.4: node CPU / memory / connections, directly below the traffic
          chart — the two answer "how much" and "was the box coping", which is
          the order you ask them in. Admin-only endpoint, and this page is
          already admin-only. */}
      <NodeMetricsChart />

      <Card title={t('nodeStatus')} extra={<Text type="secondary" style={{ fontSize: 12 }}>{t('autoRefresh10s')}</Text>}>
        {groups.length === 0
          ? <div style={{ textAlign: 'center', padding: '40px 0', color: 'var(--rp-text-tertiary)', fontSize: 13 }}>{t('noNodesReporting')}</div>
          : <Table
              dataSource={groups}
              columns={groupColumns}
              rowKey="group_id"
              pagination={false}
              size="small"
              scroll={tableScroll}
              onRow={handleGroupRow}
            />
        }
      </Card>

      <Modal
        title={t('changelogTitle') + ' — ' + (versionInfo?.latest_version || '')}
        open={showChangelog}
        onCancel={() => setShowChangelog(false)}
        footer={[
          <Button key="github" href={versionInfo?.release_url} target="_blank">{t('openReleasePage')}</Button>,
          <Button key="close" type="primary" onClick={() => setShowChangelog(false)}>{t('cancel')}</Button>,
        ]}
      >
        <Text type="secondary" style={{ fontSize: 12 }}>
          {t('currentVersion')}: {versionInfo?.current_version} · {versionInfo?.published_at}
        </Text>
        <pre style={{ whiteSpace: 'pre-wrap', fontSize: 13, marginTop: 12 }}>
          {versionInfo?.release_notes || 'No release notes.'}
        </pre>
      </Modal>
    </>
  );
}
