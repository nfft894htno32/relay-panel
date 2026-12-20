
import { memo, useMemo, type CSSProperties } from 'react';
import { Typography, Button, Space, Tag, Tooltip } from 'antd';
import { CloudDownloadOutlined, CheckCircleOutlined, CloudServerOutlined } from '@ant-design/icons';
import type { Tfn } from './types';
import type { NodeDisplayRow } from '../../api/types';
import { NodeResourceBar, DiskList, hasDiskList } from './NodeResourceBar';
import { NetworkCell, cpuTooltip, memTooltip, statusTag } from './shared';
import { formatBps, formatUptime } from '../../utils/format';
import { versionRelation, versionTagColor } from '../../utils/version';
import { resolveNodeUpgrade, type NodeUpgradeState } from './upgrade';
import { NodeLabelCell } from './NodeLabelCell';
import { NodeTrafficCell } from './NodeTrafficCell';

const { Text } = Typography;

interface Props {
  rows: NodeDisplayRow[];
  panelProtocol: number;
  /** v1.2: the latest NODE release (bare, e.g. "1.1.0"). Nodes compare their
   *  own version against this — NOT the panel version. Empty when unknown. */
  latestNodeVersion?: string;
  /** v1.2: the node-version lookup failed; show a neutral state. */
  nodeVersionCheckFailed?: boolean;
  t: Tfn;
  openDetail: (row: NodeDisplayRow) => void;
  /** v1.0.10/v1.2: admin-only per-node upgrade trigger. When set, each card
   *  shows the node version + an upgrade affordance mirroring the desktop
   *  ladder (PR4), compared against the latest NODE release (PR5). */
  /** Admin view: show each node's version and upgrade state. */
  showUpgrade?: boolean;
  onEditTraffic?: (row: NodeDisplayRow) => void;
}

const MOBILE_LIST_STYLE: CSSProperties = { width: '100%' };
const MOBILE_CARD_STYLE: CSSProperties = { border: '1px solid #f0f0f0', borderRadius: 8, padding: 10 };
// 32×32 minimum tap target (WCAG / mobile guidance).
const MOBILE_TAP_STYLE: CSSProperties = {
  minWidth: 32,
  minHeight: 32,
  display: 'inline-flex',
  alignItems: 'center',
  justifyContent: 'center',
  padding: 0,
};

/** Mobile-friendly compact list — one card per node. No wide table, no
 *  horizontal scroll. Shows: status + version + upgrade + network + speed +
 *  resource bars + uptime + a details button. */
export const NodeMobileList = memo(function NodeMobileList({ rows, panelProtocol, latestNodeVersion = '', nodeVersionCheckFailed = false, t, openDetail, showUpgrade, onEditTraffic }: Props) {
  // v1.3.5: memoize uptime labels object across mobile card renders.
  const labels = useMemo(
    () => ({ d: t('uptimeDay'), h: t('uptimeHour'), m: t('uptimeMinute'), s: t('uptimeSecond') }),
    [t],
  );

  return (
    <Space orientation="vertical" style={MOBILE_LIST_STYLE} size={8}>
      {rows.map((r) => {
        const isPlaceholder = !r.node_id;
        // v1.2 (PR4+PR5): the upgrade affordance mirrors the desktop ladder
        // (PR4) and compares against the latest NODE release (PR5), via the
        // shared resolveNodeUpgrade helper.
        const { state: upgradeState } = showUpgrade
          ? resolveNodeUpgrade(r, latestNodeVersion, panelProtocol, nodeVersionCheckFailed)
          : { state: 'none' as NodeUpgradeState };
        return (
          <div
            key={`${r.group_id}:${r.node_id || 'none'}`}
            // v1.2.5: offline cards are greyed, same signal as the desktop
            // table's offline rows — every figure on the card is the node's
            // last report rather than a live reading.
            className={r.online ? undefined : 'rp-node-offline-card'}
            style={MOBILE_CARD_STYLE}
          >
            {/* The machine's name has a line of its own: squeezed in beside the
                status and version tags it shrank to a bare "…". */}
            {!isPlaceholder && r.label ? (
              <div style={{ marginBottom: 6, fontWeight: 500 }}>
                <NodeLabelCell row={r} t={t} wide />
              </div>
            ) : null}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6, flexWrap: 'wrap', gap: 4 }}>
              {statusTag(r, t, panelProtocol)}
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                {/* node version tag (only when the admin upgrade view is on).
                    When the node-version check failed, render the bare version
                    with no behind-arrow (we can't vouch for any colouring). */}
                {showUpgrade && r.node_version ? (
                  <Tag color={nodeVersionCheckFailed ? undefined : versionTagColor(versionRelation(r.node_version, latestNodeVersion))} className="rp-mono">
                    {`v${r.node_version}`}
                  </Tag>
                ) : null}
                {/* upgrade affordance — same ladder as desktop */}
                {showUpgrade ? (
                  <MobileUpgradeAffordance
                    state={upgradeState}
                    latestNodeVersion={latestNodeVersion}
                    t={t}
                  />
                ) : null}
                <Button
                  size="small"
                  type="link"
                  disabled={isPlaceholder}
                  onClick={() => openDetail(r)}
                  aria-label={t('resourceDetails')}
                >
                  {t('resourceDetails')}
                </Button>
              </span>
            </div>
            <NetworkCell row={r} t={t} />
            {/* The rate/uptime line used a hardcoded #888 (3.5:1 on white,
                under AA) and could not be greyed further on an offline card.
                Both now come from the theme. */}
            <div className="rp-node-meta" style={{ fontSize: 12, marginTop: 4 }}>
              ↑ {formatBps(r.upload_bps)} ↓ {formatBps(r.download_bps)}
              {' · '}{t('systemUptime')}: {formatUptime(r.uptime, labels)}
            </div>
            {!isPlaceholder && (r.traffic_quota || onEditTraffic) && (
              <div style={{ marginTop: 6 }}>
                <Text type="secondary" style={{ fontSize: 11 }}>{t('nodeTrafficQuota')}</Text>
                <NodeTrafficCell row={r} t={t} onEdit={onEditTraffic} compact />
              </div>
            )}
            <div style={{ display: 'flex', gap: 12, marginTop: 6 }}>
              <div style={{ flex: 1 }}>
                <Text type="secondary" style={{ fontSize: 11 }}>CPU</Text>
                <NodeResourceBar value={r.cpu} tooltip={cpuTooltip(r, t)} />
              </div>
              <div style={{ flex: 1 }}>
                <Text type="secondary" style={{ fontSize: 11 }}>{t('mem')}</Text>
                <NodeResourceBar value={r.mem} tooltip={memTooltip(r, t)} />
              </div>
              <div style={{ flex: 1 }}>
                <Text type="secondary" style={{ fontSize: 11 }}>{t('disk')}</Text>
                <NodeResourceBar
                  value={r.disk_usage_percent}
                  tooltip={hasDiskList(r.disks) ? <DiskList disks={r.disks} /> : `${t('disk')}: ${r.disk_usage_percent ?? '-'}%`}
                />
              </div>
            </div>
          </div>
        );
      })}
    </Space>
  );
});

/** The mobile upgrade state for one node — mirrors the desktop upgrade
 *  column's icon/tooltip ladder (read-only: upgrading is done from the group
 *  and page buttons). */
function MobileUpgradeAffordance({
  state,
  latestNodeVersion,
  t,
}: {
  state: NodeUpgradeState;
  latestNodeVersion: string;
  t: Tfn;
}) {
  const tapStyle = MOBILE_TAP_STYLE;
  switch (state) {
    case 'none':
    case 'checkFailed':
      // checkFailed → neutral "-" (a failed lookup must not show a green check
      // or an upgrade button). Use the dedicated message when available.
      return (
        <Tooltip title={state === 'checkFailed' ? t('nodeVersionCheckFailed') : undefined}>
          <Typography.Text type="secondary" aria-label={t('nodeUpgrade')}>-</Typography.Text>
        </Tooltip>
      );
    case 'unknown':
      return <Typography.Text type="secondary" aria-label={t('nodeUpgrade')}>-</Typography.Text>;
    case 'latest':
      return (
        <Tooltip title={t('nodeUpgradeLatest')}>
          <span style={tapStyle} aria-label={t('nodeUpgradeLatest')} role="img">
            <CheckCircleOutlined style={{ color: '#52c41a' }} />
          </span>
        </Tooltip>
      );
    case 'ahead':
      // leading build (node newer than the latest node release): green check
      // with a "leading build" tooltip, never an upgrade/downgrade offer.
      return (
        <Tooltip title={t('nodeVersionAhead')}>
          <span style={tapStyle} aria-label={t('nodeVersionAhead')} role="img">
            <CheckCircleOutlined style={{ color: '#52c41a' }} />
          </span>
        </Tooltip>
      );
    case 'docker':
      return (
        <Tooltip title={t('nodeUpgradeDocker')}>
          <span style={tapStyle} aria-label={t('nodeUpgradeDocker')} role="img">
            <CloudServerOutlined style={{ color: '#faad14' }} />
          </span>
        </Tooltip>
      );
    case 'manual':
      return (
        <Tooltip title={t('nodeUpgradeManual')}>
          <span style={tapStyle} aria-label={t('nodeUpgradeManual')} role="img">
            <CloudDownloadOutlined style={{ color: '#bfbfbf' }} />
          </span>
        </Tooltip>
      );
    case 'protocolIncompatible':
      return <Tag color="red" aria-label={t('protocolIncompatible')}>{t('protocolIncompatible')}</Tag>;
    case 'upgradeable':
      return (
        <Tooltip title={t('nodeUpgradeTip').replace('{v}', latestNodeVersion)}>
          <span style={tapStyle} aria-label={t('nodeUpgradeTip').replace('{v}', latestNodeVersion)} role="img">
            <CloudDownloadOutlined style={{ color: 'var(--ant-color-primary, #6366f1)' }} />
          </span>
        </Tooltip>
      );
    case 'noControlChannel':
      return (
        <Tooltip title={t('nodeUpgradeNoWs')}>
          <span style={tapStyle} aria-label={t('nodeUpgradeNoWs')} role="img">
            <CloudDownloadOutlined style={{ color: '#bfbfbf' }} />
          </span>
        </Tooltip>
      );
    case 'offline':
    default:
      return (
        <Tooltip title={t('offline')}>
          <span style={tapStyle} aria-label={t('offline')} role="img">
            <CloudDownloadOutlined style={{ color: '#bfbfbf' }} />
          </span>
        </Tooltip>
      );
  }
}
