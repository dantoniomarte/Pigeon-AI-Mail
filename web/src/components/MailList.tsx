import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  AlertTriangle,
  Archive,
  Lock,
  Mail,
  MailOpen,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
  X,
  SlidersHorizontal,
} from 'lucide-react';

import { avatarHue, decodeMimeWords, displayName, initials, type FolderCounts, type SentStatus } from '../api';
import { deriveActiveIds, remainingSelection, type BulkOutcome } from '../bulk';
import type { LoadState, View } from '../App';
import BulkBar from './BulkBar';
import type { CSSProperties } from 'react';

export interface MailListItem {
  id: string;
  from: string;
  subject: string;
  createdAt: string | null;
  preview: string | null;
  unread: boolean;
  encrypted: boolean;
  status?: SentStatus;
  /** The shared address (alias or catch-all) this copy arrived for, when it did. */
  deliveredFor?: string;
}

/** One selectable "Delivered to" value with the inbox count behind it. */
export interface DeliveredOption {
  address: string;
  count: number;
}

export interface MailListProps {
  view: Exclude<View, 'settings'>;
  items: MailListItem[];
  state: LoadState;
  selectedId: string | null;
  demo: boolean;
  counts?: FolderCounts | null;
  /** Inbox counts per shared address: one pseudo-folder per alias/catch-all. */
  deliveredOptions?: DeliveredOption[];
  /** Active "Delivered to" filter, `null` for the whole folder. */
  deliveredFilter?: string | null;
  /** Active sender filter (issue #143), `null` for all senders. */
  fromFilter?: string | null;
  /** Callback when the sender filter changes. */
  onFromFilterChange?: (value: string | null) => void;
  onDeliveredFilter?: (address: string | null) => void;
  onMarkRead?: (id: string, read: boolean) => void;
  onMove?: (id: string, folder: 'inbox' | 'spam' | 'trash') => void;
  onDelete?: (id: string) => void;
  /** Bulk variants: the same per-message endpoints, applied to a whole selection.
   *  Each resolves with what the server accepted, so the selection can keep the
   *  ids that failed. */
  onMarkReadBulk?: (ids: string[], read: boolean) => Promise<BulkOutcome>;
  onMoveBulk?: (ids: string[], folder: 'inbox' | 'spam' | 'trash') => Promise<BulkOutcome>;
  onDeleteBulk?: (ids: string[]) => Promise<BulkOutcome>;
  /** Backup the current folder as an mbox archive. */
  onExportFolder?: () => void;
  /** Backup the selected rows as .eml files. */
  onExportSelection?: (ids: string[]) => void;
  onEmptyTrash?: () => void;
  /**
   * Rows the server still holds beyond the loaded ones (Gitea #7). The list
   * offers them through a "load more" control instead of truncating the folder
   * silently; `0` hides the control.
   */
  remaining?: number;
  /**
   * The server's own `has_more` for the loaded page. `false` means there is no
   * next page whatever `remaining` says, so the control must not be offered;
   * `undefined` (no page metadata, e.g. the offline demo listing) keeps it.
   */
  hasMore?: boolean;
  /** A page is being appended right now. */
  loadingMore?: boolean;
  onLoadMore?: () => void;
  onSelect: (id: string) => void;
  /** Reports the ids on screen, in display order, so the reader can walk the
   *  very same list without refetching anything. */
  onVisibleIds?: (ids: string[]) => void;
  onRetry: () => void;
  onCompose: () => void;
}

type MailFilter = 'all' | 'unread';

interface Group {
  key: string;
  label: string;
  items: MailListItem[];
}

/** Decorative pigeon-and-envelope illustration used by every empty state. */
export function PigeonArt({ size = 200 }: { size?: number }): JSX.Element {
  return (
    <svg
      viewBox="0 0 220 170"
      width={size}
      height={(size * 170) / 220}
      className="art"
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        <linearGradient id="pigeonArtGlow" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="var(--accent)" stopOpacity="0.26" />
          <stop offset="1" stopColor="var(--enc)" stopOpacity="0.12" />
        </linearGradient>
      </defs>
      <circle cx="110" cy="82" r="66" fill="url(#pigeonArtGlow)" />
      <circle cx="110" cy="82" r="66" fill="none" stroke="var(--border)" strokeDasharray="2 7" />
      <rect x="58" y="86" width="104" height="62" rx="12" fill="var(--surface)" stroke="var(--border-strong)" />
      <path d="M60 97l50 33 50-33" fill="none" stroke="var(--border-strong)" strokeWidth="2" />
      <ellipse cx="112" cy="72" rx="26" ry="16" fill="var(--accent)" />
      <circle cx="136" cy="58" r="12" fill="var(--accent)" />
      <path d="M147 55l13 5-13 6z" fill="var(--warn)" />
      <circle cx="140" cy="55" r="2" fill="#fff" />
      <path
        d="M88 70c8-14 20-19 34-16-6 3-10 7-12 12 8-1 14 1 19 6-11-3-19-1-24 5-6 7-14 5-17-7z"
        fill="#fff"
        opacity="0.2"
      />
      <path d="M44 64h14M40 77h10" stroke="var(--accent)" strokeWidth="2" strokeLinecap="round" opacity="0.5" />
    </svg>
  );
}

function startOfDay(date: Date): number {
  return new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();
}

export default function MailList({
  view,
  items,
  state,
  selectedId,
  demo,
  counts,
  deliveredOptions,
  deliveredFilter,
  fromFilter,
  onFromFilterChange,
  onDeliveredFilter,
  onMarkRead,
  onMove,
  onDelete,
  onMarkReadBulk,
  onMoveBulk,
  onDeleteBulk,
  onExportFolder,
  onExportSelection,
  onEmptyTrash,
  remaining = 0,
  hasMore,
  loadingMore = false,
  onLoadMore,
  onSelect,
  onVisibleIds,
  onRetry,
  onCompose,
}: MailListProps): JSX.Element {
  const { t, i18n } = useTranslation();
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<MailFilter>('all');
  const [filterOpen, setFilterOpen] = useState(false);
  const filterRef = useRef<HTMLDivElement>(null);

  // Close the filter popover on outside click or Escape (issue #143).
  useEffect(() => {
    if (!filterOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      if (filterRef.current && !filterRef.current.contains(event.target as Node)) {
        setFilterOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setFilterOpen(false);
      }
    };
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [filterOpen]);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set<string>());
  const [bulkBusy, setBulkBusy] = useState(false);
  // Two-step confirm, like the drafts list: a bulk delete is irreversible.
  const [confirmDelete, setConfirmDelete] = useState(false);
  // A sent row's delete is permanent too: the first click arms only that row.
  const [armedDeleteId, setArmedDeleteId] = useState<string | null>(null);
  const masterRef = useRef<HTMLInputElement | null>(null);
  // Sent mail is metadata-only on /v1/emails: the PATCH/DELETE message routes
  // would 404 there, so bulk actions only exist for the mailbox folders.
  // Sent mail participates in bulk deletion only (the backend accepts the eml_
  // id on the delete route); read/spam/trash bulk actions stay mailbox-only.
  const bulkEnabled =
    (view !== 'sent' || onDeleteBulk !== undefined) &&
    (onMarkReadBulk !== undefined || onMoveBulk !== undefined || onDeleteBulk !== undefined);

  const timeFormat = useMemo(
    () => new Intl.DateTimeFormat(i18n.language, { hour: '2-digit', minute: '2-digit' }),
    [i18n.language],
  );
  const dateFormat = useMemo(
    () => new Intl.DateTimeFormat(i18n.language, { month: 'short', day: 'numeric' }),
    [i18n.language],
  );
  const fullFormat = useMemo(
    () => new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' }),
    [i18n.language],
  );

  const effectiveFrom = fromFilter ?? null;

  /* Sender filter (issue #143) — distinct senders in the current items. */
  const fromOptions = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of items) {
      const sender = item.from.toLowerCase();
      counts.set(sender, (counts.get(sender) ?? 0) + 1);
    }
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([address, count]) => ({ address, count }));
  }, [items]);

  const hasAddressFilters =
    (deliveredOptions !== undefined &&
      (deliveredOptions.length > 0 || (deliveredFilter ?? null) !== null)) ||
    (onFromFilterChange !== undefined && fromOptions.length > 0);
  const activeFilterCount =
    (deliveredFilter !== null && deliveredFilter !== undefined ? 1 : 0) +
    (effectiveFrom !== null ? 1 : 0);

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return items.filter((item) => {
      if (filter === 'unread' && !item.unread) {
        return false;
      }
      if (effectiveFrom !== null && item.from.toLowerCase() !== effectiveFrom) {
        return false;
      }
      if (needle.length === 0) {
        return true;
      }
      return (
        item.from.toLowerCase().includes(needle) ||
        decodeMimeWords(item.subject ?? '').toLowerCase().includes(needle) ||
        (item.preview ?? '').toLowerCase().includes(needle)
      );
    });
  }, [items, query, filter, effectiveFrom]);

  /* Selection ------------------------------------------------------ */
  const visibleIds = useMemo(() => visible.map((item) => item.id), [visible]);
  // Only ids that are still on screen count: a row hidden by the unread filter
  // or the search box must not be modified behind the user's back.
  const activeIds = useMemo(() => deriveActiveIds(visibleIds, selectedIds), [visibleIds, selectedIds]);
  const allVisibleSelected = visibleIds.length > 0 && activeIds.length === visibleIds.length;
  const someVisibleSelected = activeIds.length > 0 && !allVisibleSelected;
  const masterLabel = allVisibleSelected
    ? t('mail.deselectAll')
    : activeIds.length > 0
      ? t('mail.selectedCount', { count: activeIds.length })
      : t('mail.selectAll');

  // A different folder or filter is a different set of rows.
  useEffect(() => {
    setSelectedIds((current) => (current.size === 0 ? current : new Set<string>()));
    setConfirmDelete(false);
    setArmedDeleteId(null);
  }, [view, filter, deliveredFilter]);

  // An armed row that left the list (deleted, filtered out) disarms again.
  useEffect(() => {
    if (armedDeleteId !== null && !visibleIds.includes(armedDeleteId)) {
      setArmedDeleteId(null);
    }
  }, [visibleIds, armedDeleteId]);

  // `indeterminate` is a DOM property only, so it needs a ref.
  useEffect(() => {
    if (masterRef.current !== null) {
      masterRef.current.indeterminate = someVisibleSelected;
    }
  }, [someVisibleSelected]);

  const reportVisibleIds = useRef(onVisibleIds);
  useEffect(() => {
    reportVisibleIds.current = onVisibleIds;
  }, [onVisibleIds]);
  useEffect(() => {
    reportVisibleIds.current?.(visibleIds);
  }, [visibleIds]);

  const toggleOne = useCallback((id: string, next: boolean) => {
    setSelectedIds((current) => {
      const copy = new Set(current);
      if (next) {
        copy.add(id);
      } else {
        copy.delete(id);
      }
      return copy;
    });
    setConfirmDelete(false);
  }, []);

  const toggleAllVisible = useCallback(() => {
    setSelectedIds((current) => {
      const copy = new Set(current);
      const everyVisible = visibleIds.length > 0 && visibleIds.every((id) => current.has(id));
      for (const id of visibleIds) {
        if (everyVisible) {
          copy.delete(id);
        } else {
          copy.add(id);
        }
      }
      return copy;
    });
    setConfirmDelete(false);
  }, [visibleIds]);

  const clearSelection = useCallback(() => {
    setSelectedIds(new Set<string>());
    setConfirmDelete(false);
  }, []);

  const runBulkAction = useCallback(
    async (action: (ids: string[]) => Promise<BulkOutcome>): Promise<void> => {
      if (activeIds.length === 0 || bulkBusy) {
        return;
      }
      const snapshot = [...activeIds];
      setBulkBusy(true);
      try {
        const outcome = await action(snapshot);
        // Only accepted ids leave the selection: a failed id stays checked (all
        // of them when nothing succeeded) so the retry is one click away.
        setSelectedIds((current) => remainingSelection(current, outcome.applied));
      } finally {
        setBulkBusy(false);
        setConfirmDelete(false);
      }
    },
    [activeIds, bulkBusy],
  );

  const groups = useMemo<Group[]>(() => {
    const today = startOfDay(new Date());
    const yesterday = today - 86_400_000;
    const buckets: Group[] = [
      { key: 'today', label: t('mail.today'), items: [] },
      { key: 'yesterday', label: t('mail.yesterday'), items: [] },
      { key: 'earlier', label: t('mail.earlier'), items: [] },
    ];
    for (const item of visible) {
      // Parse as UTC: SQLite stores datetime('now') as "YYYY-MM-DD HH:MM:SS"
      // without a timezone marker. new Date() parses that as local time,
      // which mis-buckets messages across UTC midnight (issue #140).
      const parsed = item.createdAt === null
        ? null
        : new Date(item.createdAt.replace(' ', 'T') + 'Z');
      const stamp = parsed !== null && !Number.isNaN(parsed.getTime()) ? startOfDay(parsed) : null;
      const bucket = stamp === null ? buckets[2] : stamp === today ? buckets[0] : stamp === yesterday ? buckets[1] : buckets[2];
      bucket?.items.push(item);
    }
    return buckets.filter((bucket) => bucket.items.length > 0);
  }, [visible, t]);

  const emptyCopy = useMemo(() => {
    switch (view) {
      case 'sent':
        return { title: t('mail.emptySentTitle'), body: t('mail.emptySentBody') };
      case 'spam':
        return { title: t('mail.emptySpamTitle'), body: t('mail.emptySpamBody') };
      case 'trash':
        return { title: t('mail.emptyTrashTitle'), body: t('mail.emptyTrashBody') };
      default:
        return { title: t('mail.emptyInboxTitle'), body: t('mail.emptyInboxBody') };
    }
  }, [t, view]);

  const title =
    view === 'sent'
      ? t('mail.sent')
      : view === 'spam'
        ? t('nav.spam')
        : view === 'trash'
          ? t('nav.trash')
          : t('mail.inbox');
  const unreadTotal = items.filter((item) => item.unread).length;
  // The inbox header counts what is unread, not the size of the folder.
  const countLabel =
    view === 'sent'
      ? t('mail.count', { count: items.length })
      : t('mail.unreadCount', { count: unreadTotal });
  const spamCount = counts !== undefined && counts !== null && view === 'inbox' && counts.spam > 0
    ? t('mail.spamCount', { count: counts.spam })
    : null;

  const stamp = (createdAt: string | null): string => {
    if (createdAt === null) {
      return '';
    }
    const parsed = new Date(createdAt.replace(' ', 'T') + 'Z');
    if (Number.isNaN(parsed.getTime())) {
      return '';
    }
    return startOfDay(parsed) === startOfDay(new Date())
      ? timeFormat.format(parsed)
      : dateFormat.format(parsed);
  };

  const fullStamp = (createdAt: string | null): string => {
    if (createdAt === null) {
      return '';
    }
    const parsed = new Date(createdAt.replace(' ', 'T') + 'Z');
    return Number.isNaN(parsed.getTime()) ? '' : fullFormat.format(parsed);
  };

  const renderState = (): JSX.Element | null => {
    // A background refresh (read-marking, badge reconciliation) must not
    // replace the rows the reader is looking at with skeletons: that reset
    // the scroll position while browsing old mail. Loading only renders as
    // a skeleton list when there is nothing to show yet.
    if ((state === 'loading' || state === 'idle') && visible.length === 0) {
      return (
        <div className="mail-list__skeletons" aria-busy="true" aria-label={t('common.loading')}>
          {Array.from({ length: 7 }, (_, index) => (
            <div className="skeleton-row" key={index}>
              <span className="skeleton skeleton--avatar" />
              <span className="skeleton-row__lines">
                <span className="skeleton skeleton--line skeleton--short" />
                <span className="skeleton skeleton--line" />
                <span className="skeleton skeleton--line skeleton--tiny" />
              </span>
            </div>
          ))}
        </div>
      );
    }
    if (state === 'error' || state === 'forbidden') {
      const forbidden = state === 'forbidden';
      return (
        <div className="state-card state-card--compact" role="alert">
          <span className={`state-card__icon${forbidden ? ' state-card__icon--warn' : ''}`}>
            {forbidden ? <ShieldAlert size={22} /> : <AlertTriangle size={22} />}
          </span>
          <h3>{forbidden ? t('mail.forbiddenTitle') : t('mail.errorTitle')}</h3>
          <p>{forbidden ? t('mail.forbiddenBody') : t('mail.errorBody')}</p>
          {!forbidden ? (
            <button type="button" className="btn btn--ghost" onClick={onRetry}>
              <RefreshCw size={15} aria-hidden="true" />
              {t('common.retry')}
            </button>
          ) : null}
        </div>
      );
    }
    if (visible.length === 0) {
      const searching = query.trim().length > 0;
      return (
        <div className="state-card">
          <PigeonArt size={190} />
          <h3>{searching ? t('mail.emptySearchTitle') : emptyCopy.title}</h3>
          <p>{searching ? t('mail.emptySearchBody') : emptyCopy.body}</p>
          {!searching && (view === 'inbox' || view === 'sent') ? (
            <button type="button" className="btn btn--primary" onClick={onCompose}>
              {t('nav.compose')}
            </button>
          ) : null}
        </div>
      );
    }
    return null;
  };

  const stateContent = renderState();

  return (
    <section className="mail-list" aria-label={title}>
      <header className="mail-list__head">
        <div className="mail-list__title">
          {bulkEnabled ? (
            <label className="check-all" title={masterLabel}>
              <input
                ref={masterRef}
                type="checkbox"
                className="checkbox"
                checked={allVisibleSelected}
                disabled={visibleIds.length === 0}
                aria-label={masterLabel}
                onChange={toggleAllVisible}
              />
            </label>
          ) : null}
          <h2>{title}</h2>
          <span className="mail-list__count">
            {countLabel}
            {spamCount !== null ? ` · ${spamCount}` : ''}
          </span>
          {/* Always mounted: a live region announced only when it appears is
              silent in most screen readers. */}
          <span className="sr-only" aria-live="polite" aria-atomic="true">
            {activeIds.length > 0 ? t('mail.selectedCount', { count: activeIds.length }) : ''}
          </span>
        </div>
        <div className="mail-list__tools">
          {onExportFolder ? (
            <button
              type="button"
              className="icon-btn"
              onClick={onExportFolder}
              aria-label={t('mail.exportFolder')}
              title={t('mail.exportFolder')}
            >
              <Archive size={16} />
            </button>
          ) : null}
          {view === 'trash' && onEmptyTrash ? (
            <button
              type="button"
              className="icon-btn"
              onClick={onEmptyTrash}
              aria-label={t('mail.emptyTrash')}
              title={t('mail.emptyTrash')}
            >
              <Trash2 size={16} />
            </button>
          ) : null}
          <button
            type="button"
            className="icon-btn"
            onClick={onRetry}
            aria-label={t('common.refresh')}
            title={t('common.refresh')}
          >
            <RefreshCw size={16} />
          </button>
        </div>
        <div className="mail-list__search">
          <Search size={15} aria-hidden="true" className="mail-list__search-icon" />
          <input
            type="search"
            value={query}
            placeholder={t('mail.searchPlaceholder')}
            aria-label={t('common.search')}
            onChange={(event) => setQuery(event.target.value)}
          />
          {query.length > 0 ? (
            <button
              type="button"
              className="mail-list__search-clear"
              onClick={() => setQuery('')}
              aria-label={t('common.close')}
            >
              <X size={14} />
            </button>
          ) : null}
        </div>
        {activeIds.length > 0 ? (
          <BulkBar
            count={activeIds.length}
            busy={bulkBusy}
            confirmDelete={confirmDelete}
            canMarkRead={onMarkReadBulk !== undefined && view !== 'sent'}
            canSpam={onMoveBulk !== undefined && view !== 'sent' && view !== 'spam'}
            canTrash={onMoveBulk !== undefined && view !== 'sent' && view !== 'trash'}
            canDelete={onDeleteBulk !== undefined}
            onMarkRead={(read) => {
              if (onMarkReadBulk === undefined) {
                return;
              }
              void runBulkAction((ids) => onMarkReadBulk(ids, read));
            }}
            onMove={(folder) => {
              if (onMoveBulk === undefined) {
                return;
              }
              void runBulkAction((ids) => onMoveBulk(ids, folder));
            }}
            canExport={onExportSelection !== undefined}
            onExport={() => {
              if (onExportSelection === undefined) {
                return;
              }
              onExportSelection([...activeIds]);
            }}
            onDelete={() => {
              // First click arms the confirmation, the second one really deletes.
              if (!confirmDelete) {
                setConfirmDelete(true);
                return;
              }
              if (onDeleteBulk === undefined) {
                return;
              }
              void runBulkAction((ids) => onDeleteBulk(ids));
            }}
            onClear={clearSelection}
          />
        ) : (
          <>
            {view === 'inbox' ? (
              <div className="mail-list__filters">
                <div className="segmented" role="group" aria-label={t('mail.all')}>
                  <button
                    type="button"
                    aria-pressed={filter === 'all'}
                    className={`segmented__item${filter === 'all' ? ' is-active' : ''}`}
                    onClick={() => setFilter('all')}
                  >
                    {t('mail.all')}
                  </button>
                  <button
                    type="button"
                    aria-pressed={filter === 'unread'}
                    className={`segmented__item${filter === 'unread' ? ' is-active' : ''}`}
                    onClick={() => setFilter('unread')}
                  >
                    {t('mail.unread')}
                  </button>
                </div>
                {hasAddressFilters ? (
                  <div className="mail-list__filter" ref={filterRef}>
                    <button
                      type="button"
                      className={`btn btn--ghost btn--small mail-list__filter-btn${
                        activeFilterCount > 0 ? ' is-active' : ''
                      }`}
                      aria-expanded={filterOpen}
                      aria-controls="mail-filter-panel"
                      onClick={() => setFilterOpen((open) => !open)}
                    >
                      <SlidersHorizontal size={14} aria-hidden="true" />
                      {t('mail.filters')}
                      {activeFilterCount > 0 ? (
                        <span className="mail-list__filter-count">{activeFilterCount}</span>
                      ) : null}
                    </button>
                    {filterOpen ? (
                      <div
                        id="mail-filter-panel"
                        className="mail-list__filter-panel"
                        role="dialog"
                        aria-label={t('mail.filters')}
                      >
                        {deliveredOptions !== undefined &&
                        (deliveredOptions.length > 0 || (deliveredFilter ?? null) !== null) ? (
                          <label className="mail-list__delivered">
                            <span className="segmented__label">{t('mail.deliveredTo')}</span>
                            <select
                              className="input input--small"
                              value={deliveredFilter ?? ''}
                              onChange={(event) =>
                                onDeliveredFilter?.(
                                  event.target.value.length > 0 ? event.target.value : null,
                                )
                              }
                            >
                              <option value="">{t('mail.deliveredAll')}</option>
                              {deliveredOptions.map((option) => (
                                <option key={option.address} value={option.address}>
                                  {t('mail.deliveredOption', {
                                    address: option.address,
                                    count: option.count,
                                  })}
                                </option>
                              ))}
                            </select>
                          </label>
                        ) : null}
                        {onFromFilterChange !== undefined && fromOptions.length > 0 ? (
                          <label className="mail-list__delivered">
                            <span className="segmented__label">{t('mail.fromFilter')}</span>
                            <select
                              className="input input--small"
                              value={effectiveFrom ?? ''}
                              onChange={(event) => {
                                onFromFilterChange(
                                  event.target.value === '' ? null : event.target.value,
                                );
                              }}
                            >
                              <option value="">{t('mail.fromAll')}</option>
                              {fromOptions.map((option) => (
                                <option key={option.address} value={option.address}>
                                  {t('mail.fromOption', {
                                    address: option.address,
                                    count: option.count,
                                  })}
                                </option>
                              ))}
                            </select>
                          </label>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                ) : null}
                {activeFilterCount > 0 ? (
                  <div className="mail-list__chips">
                    {deliveredFilter !== null && deliveredFilter !== undefined ? (
                      <button
                        type="button"
                        className="chip is-active"
                        onClick={() => onDeliveredFilter?.(null)}
                      >
                        {t('mail.deliveredForShort', { address: deliveredFilter })}
                        <X size={12} aria-hidden="true" />
                        <span className="sr-only">{t('common.close')}</span>
                      </button>
                    ) : null}
                    {effectiveFrom !== null ? (
                      <button
                        type="button"
                        className="chip is-active"
                        onClick={() => onFromFilterChange?.(null)}
                      >
                        {t('mail.fromFilter')}: {effectiveFrom}
                        <X size={12} aria-hidden="true" />
                        <span className="sr-only">{t('common.close')}</span>
                      </button>
                    ) : null}
                  </div>
                ) : null}
              </div>
            ) : null}
          </>
        )}
      </header>

      {demo ? <p className="demo-banner">{t('mail.demoBanner')}</p> : null}

      <div className="mail-list__scroll">
        {stateContent ?? (
          <div className="mail-list__groups">
            {groups.map((group) => (
              <div className="mail-group" key={group.key}>
                <p className="mail-group__label">{group.label}</p>
                <ul className="mail-group__list">
                  {group.items.map((item) => {
                    const hue = avatarHue(item.from);
                    const selected = item.id === selectedId;
                    const checked = selectedIds.has(item.id);
                    return (
                      <li key={item.id} className={checked ? 'is-checked' : undefined}>
                        {bulkEnabled ? (
                          <span className="mail-row__select">
                            <input
                              type="checkbox"
                              className="checkbox"
                              checked={checked}
                              aria-label={`${displayName(item.from)}: ${decodeMimeWords(item.subject ?? '')}`}
                              onChange={(event) => toggleOne(item.id, event.target.checked)}
                              onClick={(event) => event.stopPropagation()}
                              onKeyDown={(event) => {
                                // Space is native; Enter has to toggle by hand.
                                if (event.key === 'Enter') {
                                  event.preventDefault();
                                  toggleOne(item.id, !checked);
                                }
                              }}
                            />
                          </span>
                        ) : null}
                        <button
                          type="button"
                          className={`mail-row${bulkEnabled ? ' mail-row--selectable' : ''}${selected ? ' is-selected' : ''}${item.unread ? ' is-unread' : ''}`}
                          onClick={() => onSelect(item.id)}
                          aria-current={selected ? 'true' : undefined}
                        >
                          <span
                            className="avatar"
                            style={{ '--avatar-hue': hue } as CSSProperties}
                            aria-hidden="true"
                          >
                            {initials(item.from)}
                          </span>
                          <span className="mail-row__content">
                            <span className="mail-row__top">
                              <span className="mail-row__from">{displayName(item.from)}</span>
                              {item.unread ? (
                                <span
                                  className="mail-row__unread-dot"
                                  role="img"
                                  aria-label={t('mail.unreadDot')}
                                />
                              ) : null}
                              <span className="mail-row__time" title={fullStamp(item.createdAt)}>
                                {stamp(item.createdAt)}
                              </span>
                            </span>
                            <span className="mail-row__subject">{decodeMimeWords(item.subject ?? '')}</span>
                            {item.preview !== null && item.preview.length > 0 ? (
                              <span className="mail-row__preview">{item.preview}</span>
                            ) : null}
                            <span className="mail-row__badges">
                              {item.encrypted ? (
                                <span className="badge badge--enc">
                                  <Lock size={11} aria-hidden="true" />
                                  {t('mail.encrypted')}
                                </span>
                              ) : null}
                              {item.status !== undefined ? (
                                <span className={`badge badge--status is-${item.status}`}>
                                  {t(`mail.status.${item.status}`)}
                                </span>
                              ) : null}
                              {item.deliveredFor !== undefined ? (
                                <span
                                  className="badge badge--muted"
                                  title={t('mail.deliveredFor', { address: item.deliveredFor })}
                                >
                                  {t('mail.deliveredForShort', { address: item.deliveredFor })}
                                </span>
                              ) : null}
                            </span>
                          </span>
                        </button>
                        {(view !== 'sent' && (onMarkRead || onMove || onDelete)) || (view === 'sent' && onDelete) ? (
                          <span className="mail-row__actions">
                            {onMarkRead && view !== 'sent' ? (
                              <button
                                type="button"
                                tabIndex={selected ? 0 : -1}
                                className="row-action"
                                onClick={(event) => {
                                  event.stopPropagation();
                                  onMarkRead(item.id, !item.unread);
                                }}
                                aria-label={item.unread ? t('mail.markRead') : t('mail.markUnread')}
                                title={item.unread ? t('mail.markRead') : t('mail.markUnread')}
                              >
                                {item.unread ? <MailOpen size={14} /> : <Mail size={14} />}
                              </button>
                            ) : null}
                            {onMove && view !== 'sent' ? (
                              <button
                                type="button"
                                tabIndex={selected ? 0 : -1}
                                className="row-action"
                                onClick={(event) => {
                                  event.stopPropagation();
                                  onMove(item.id, view === 'spam' ? 'inbox' : 'spam');
                                }}
                                aria-label={view === 'spam' ? t('mail.notSpam') : t('mail.toSpam')}
                                title={view === 'spam' ? t('mail.notSpam') : t('mail.toSpam')}
                              >
                                <ShieldAlert size={14} />
                              </button>
                            ) : null}
                            {onMove && view !== 'sent' && view !== 'trash' ? (
                              <button
                                type="button"
                                tabIndex={selected ? 0 : -1}
                                className="row-action"
                                onClick={(event) => {
                                  event.stopPropagation();
                                  onMove(item.id, 'trash');
                                }}
                                aria-label={t('mail.toTrash')}
                                title={t('mail.toTrash')}
                              >
                                <Trash2 size={14} />
                              </button>
                            ) : null}
                            {onDelete ? (
                              <button
                                type="button"
                                tabIndex={selected ? 0 : -1}
                                className="row-action row-action--danger"
                                onClick={(event) => {
                                  event.stopPropagation();
                                  // Sent rows arm a confirmation first: the
                                  // delete is permanent (no trash) and a
                                  // single mis-click must not destroy mail.
                                  // The inbox row keeps its single-click
                                  // pattern, which already routed through
                                  // the trash flow.
                                  if (view === 'sent' && armedDeleteId !== item.id) {
                                    setArmedDeleteId(item.id);
                                    return;
                                  }
                                  setArmedDeleteId(null);
                                  onDelete(item.id);
                                }}
                                aria-label={
                                  view === 'sent' && armedDeleteId === item.id
                                    ? t('mail.confirmDelete')
                                    : t('mail.deleteForever')
                                }
                                title={
                                  view === 'sent' && armedDeleteId === item.id
                                    ? t('mail.confirmDelete')
                                    : t('mail.deleteForever')
                                }
                              >
                                <X size={14} />
                              </button>
                            ) : null}
                          </span>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
            {/* Gitea #7: the folder is not truncated — the rows the server still
                holds are one click away, and the count says how many. */}
            {onLoadMore !== undefined && remaining > 0 && hasMore !== false ? (
              <div className="mail-list__more">
                <button
                  type="button"
                  className="btn btn--ghost mail-list__more-btn"
                  onClick={onLoadMore}
                  disabled={loadingMore}
                >
                  {loadingMore ? t('common.loading') : t('mail.loadMore', { count: remaining })}
                </button>
                <span className="mail-list__more-count">
                  {t('mail.showingOf', { loaded: items.length, total: items.length + remaining })}
                </span>
              </div>
            ) : null}
          </div>
        )}
      </div>
    </section>
  );
}
