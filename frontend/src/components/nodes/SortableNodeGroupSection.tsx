import { memo, useCallback, useMemo, useState } from 'react';
import type { ComponentProps, KeyboardEvent, MouseEvent, PointerEventHandler } from 'react';
import { HolderOutlined } from '@ant-design/icons';
import { useSortable } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { areNodeRowArraysEqual } from '../../utils/nodeReconcile';
import { NodeGroupSection } from './NodeGroupSection';
import { useSuppressClickAfterDrag } from './useSuppressClickAfterDrag';

type SectionProps = Omit<ComponentProps<typeof NodeGroupSection>, 'dragHandle' | 'dragHeaderProps'>;
type SortableProps = SectionProps & { id: number };

// v1.3.5: compare id + all 10 forwarded NodeGroupSection props so unchanged groups skip re-rendering.
function areSortableNodeGroupPropsEqual(prev: SortableProps, next: SortableProps): boolean {
  return (
    prev.id === next.id &&
    areNodeRowArraysEqual(prev.rows, next.rows) &&
    prev.panelProtocol === next.panelProtocol &&
    prev.latestNodeVersion === next.latestNodeVersion &&
    prev.nodeVersionCheckFailed === next.nodeVersionCheckFailed &&
    prev.isMobile === next.isMobile &&
    prev.t === next.t &&
    prev.openDetail === next.openDetail &&
    prev.onDelete === next.onDelete &&
    prev.onEditTraffic === next.onEditTraffic &&
    prev.onBatchUpgraded === next.onBatchUpgraded
  );
}

/** A node group the admin can drag to a new place in the group list. The whole
 *  header row is the grip (press and move a few pixels); a plain click on it
 *  still folds or unfolds the group. The keyboard way in is the handle. */
export const SortableNodeGroupSection = memo(function SortableNodeGroupSection({
  id,
  rows,
  panelProtocol,
  latestNodeVersion,
  nodeVersionCheckFailed,
  isMobile,
  t,
  openDetail,
  onDelete,
  onEditTraffic,
  onBatchUpgraded,
}: SortableProps) {
  const {
    attributes,
    listeners,
    setNodeRef,
    setActivatorNodeRef,
    transform,
    transition,
    isDragging,
  } = useSortable({ id });

  const swallowClick = useSuppressClickAfterDrag(isDragging);
  // The whole header is the grip, so the handle is only the keyboard way in:
  // it takes no room (and shifts nothing on the header row) until it has focus.
  const [handleFocused, setHandleFocused] = useState(false);

  // Groups slide up or down to make room; they never move sideways or stretch.
  const style = {
    transform: CSS.Transform.toString(
      transform ? { ...transform, x: 0, scaleX: 1, scaleY: 1 } : null,
    ),
    transition,
    position: 'relative' as const,
    zIndex: isDragging ? 10 : undefined,
    opacity: isDragging ? 0.85 : undefined,
  };

  const label = t('dragToReorderGroup');
  const handleStopClick = useCallback((e: MouseEvent<HTMLSpanElement>) => {
    e.stopPropagation();
  }, []);
  const onListenerKeyDown = listeners?.onKeyDown;
  const handleKeyDown = useCallback(
    (e: KeyboardEvent<HTMLSpanElement>) => {
      // Space picks the group up (see the sensor in NodeStatus). Do NOT stop
      // its propagation: while a group is held, the arrow keys and the Space
      // that drops it are handled on `document`, and React stops a native
      // event from getting there when a handler stops it. Enter does nothing
      // on the handle, so keep it from reaching the header's fold toggle.
      onListenerKeyDown?.(e);
      if (e.key === 'Enter') e.stopPropagation();
    },
    [onListenerKeyDown],
  );
  const handleFocus = useCallback(() => setHandleFocused(true), []);
  const handleBlur = useCallback(() => setHandleFocused(false), []);

  const attrRole = attributes.role;
  const attrTabIndex = attributes.tabIndex;
  const attrAriaDisabled = attributes['aria-disabled'];
  const attrAriaPressed = attributes['aria-pressed'];
  const attrAriaRoleDescription = attributes['aria-roledescription'];
  const attrAriaDescribedBy = attributes['aria-describedby'];

  // v1.3.5: stabilize handle and headerProps (keying on primitive dnd-kit attribute
  // fields rather than useSortable's fresh attributes wrapper) so unrelated DndContext
  // renders do not break the inner NodeGroupSection memo boundary.
  const handle = useMemo(
    () => (
      <span
        ref={setActivatorNodeRef}
        role={attrRole}
        tabIndex={attrTabIndex}
        aria-disabled={attrAriaDisabled}
        aria-pressed={attrAriaPressed}
        aria-roledescription={attrAriaRoleDescription}
        aria-describedby={attrAriaDescribedBy}
        aria-label={label}
        title={label}
        data-testid={`group-drag-handle-${id}`}
        // Pointer drags start from the header row (see headerProps); the handle
        // only adds the keyboard way in. The header folds the group on a click
        // and on Enter; the handle must not: a click here is just a stray press.
        onClick={handleStopClick}
        onKeyDown={handleKeyDown}
        onFocus={handleFocus}
        onBlur={handleBlur}
        style={{
          cursor: 'grab',
          touchAction: 'none',
          color: 'var(--ant-color-text-tertiary, #999)',
          display: 'inline-flex',
          overflow: 'hidden',
          // 0 wide cancels the row's 8px gap too.
          width: handleFocused ? undefined : 0,
          marginRight: handleFocused ? 0 : -8,
        }}
      >
        <HolderOutlined />
      </span>
    ),
    [
      setActivatorNodeRef,
      attrRole,
      attrTabIndex,
      attrAriaDisabled,
      attrAriaPressed,
      attrAriaRoleDescription,
      attrAriaDescribedBy,
      label,
      id,
      handleStopClick,
      handleKeyDown,
      handleFocus,
      handleBlur,
      handleFocused,
    ],
  );

  const onPointerDown = listeners?.onPointerDown as PointerEventHandler<HTMLDivElement> | undefined;
  const handleHeaderClick = useCallback(
    (e: MouseEvent<HTMLDivElement>) => {
      // The click that follows a drop must not fold the group.
      if (swallowClick()) e.stopPropagation();
    },
    [swallowClick],
  );

  const headerProps = useMemo(
    () => ({
      onPointerDown,
      onClick: handleHeaderClick,
      style: { cursor: isDragging ? 'grabbing' : 'grab', userSelect: 'none' as const },
      'data-testid': `group-drag-header-${id}`,
      title: label,
    }),
    [onPointerDown, handleHeaderClick, isDragging, id, label],
  );

  return (
    <div ref={setNodeRef} style={style}>
      <NodeGroupSection
        rows={rows}
        panelProtocol={panelProtocol}
        latestNodeVersion={latestNodeVersion}
        nodeVersionCheckFailed={nodeVersionCheckFailed}
        isMobile={isMobile}
        t={t}
        openDetail={openDetail}
        onDelete={onDelete}
        onEditTraffic={onEditTraffic}
        onBatchUpgraded={onBatchUpgraded}
        dragHandle={handle}
        dragHeaderProps={headerProps}
      />
    </div>
  );
}, areSortableNodeGroupPropsEqual);
