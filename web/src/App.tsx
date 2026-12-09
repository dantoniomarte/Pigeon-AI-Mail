import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { Search, X } from 'lucide-react';

import {
  ApiError,
  type DraftView,
  type InboxMessage,
  type MessageDetail,
  type SelectionExportResult,
  type SentMessage,
  type SentStatus,
  type Theme,
  deleteDraft,
  demoEnrichment,
  isDemoSentId,
  isMessageUnread,
  reconcileReadOverrides,
  emailAddress,
  fetchDrafts,
  fetchFolder,
  fetchMessage,
  fetchSent,
  patchMessage,
  deleteMessage,
  emptyTrash,
  exportFolderMbox,
  exportSelectionMbox,
  formatSize,
  logout,
  type FolderCounts,
  getStoredFrom,
  getStoredKey,
  storeFrom,
  storeKey,
  textToHtml,
  type PageMeta,
} from './api';
import { LANGUAGE_STORAGE_KEY, detectLanguage, ensureLanguage, isLanguageCode } from './i18n';
import { brandingName } from './branding';
import { type BulkOutcome, nextSurvivor, runBulk } from './bulk';
import Compose from './components/Compose';
import AdminPanel from './components/AdminPanel';
import DraftsList from './components/DraftsList';
import MailList, { type DeliveredOption, type MailListItem } from './components/MailList';
import MailView from './components/MailView';
import Settings from './components/Settings';
import Landing from './components/Landing';
import Login from './components/Login';
import Setup from './components/Setup';
import { clearStoredAccountEmail, clearStoredFrom, fetchAccountOrg, fetchInstance, getStoredAccountEmail, hasSession, storeAccountEmail } from './api';
import Sidebar from './components/Sidebar';
import Toast, { type ToastItem, type ToastKind } from './components/Toast';
import TopBar from './components/TopBar';

export type View = 'inbox' | 'sent' | 'spam' | 'trash' | 'drafts' | 'settings' | 'admin';

export type LoadState = 'idle' | 'loading' | 'ready' | 'error' | 'forbidden';

export interface ComposeSeed {
  from: string;
  to: string;
  /** Prefilled Cc line, when continuing a draft that had one. */
  cc?: string;
  subject: string;
  body: string;
  /** Set when the box was opened from `Drafts`: saves patch this row and sends
   *  go through `POST /v1/drafts/{id}/send`. */
  draftId?: string;
  /** Attachments to restore (already base64, as the API stores them). */
  attachments?: { filename: string; content: string }[];
  tags?: string[];
}

const THEME_STORAGE = 'pigeon_theme';
const MOTION_STORAGE = 'pigeon_motion';

/**
 * Reply-all recipients for a received message, as compose lines.
 *
 * Targets everyone the sender addressed: the header recipients when the
 * server captured them (`header_to`/`header_cc`), falling back to the
 * envelope `to` list for rows that predate capture. The user's own address
 * (case-insensitive) is excluded, duplicates collapse, header order is kept:
 * the sender and the `To:` recipients land on the `to` line, the captured
 * `Cc:` recipients on the `cc` line. Entries are returned as the trimmed
 * original strings the server stored (case-folded specs).
 */
export function replyAllTargets(
  message: Pick<MessageDetail, 'from_addr' | 'to' | 'header_to' | 'header_cc'>,
  ownAddress: string,
): { to: string[]; cc: string[] } {
  const own = ownAddress.trim().toLowerCase();
  const headerTo = message.header_to ?? message.to ?? [];
  const headerCc = message.header_cc ?? [];
  const seen = new Set([own]);
  const to: string[] = [];
  const cc: string[] = [];
  const add = (raw: string, target: string[]) => {
    const address = raw.trim().toLowerCase();
    if (address === '' || seen.has(address)) {
      return;
    }
    seen.add(address);
    target.push(raw.trim());
  };
  add(emailAddress(message.from_addr), to);
  headerTo.forEach((address) => add(address, to));
  headerCc.forEach((address) => add(address, cc));
  return { to, cc };
}

function readTheme(): Theme {
  try {
    const stored = localStorage.getItem(THEME_STORAGE);
    if (stored === 'light' || stored === 'dark') {
      return stored;
    }
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}

function readMotion(): boolean {
  try {
    return localStorage.getItem(MOTION_STORAGE) !== 'off';
  } catch {
    return true;
  }
}

function emptySeed(accountEmail: string): ComposeSeed {
  return { from: accountEmail, to: '', subject: '', body: '' };
}

/** One toast the selection backup hands to `notify`. */
export interface SelectionNotice {
  kind: ToastKind;
  message: string;
}

/**
 * Toasts for one selection backup (Gitea #29).
 *
 * A capped archive is a *partial* archive: it is reported as capped and never as
 * a complete backup, so the user knows the rest still has to be exported. It
 * says how much of the selection made it and what the archive really weighs —
 * the cap can be overshot by up to one document per in-flight worker, so a hard
 * "capped at 512 MB" would be a number the file does not have. The ids the
 * server refused keep their own notice, exactly as before.
 */
export function selectionBackupNotices(
  t: TFunction,
  result: SelectionExportResult,
  total: number,
  lang?: string,
): SelectionNotice[] {
  const notices: SelectionNotice[] = [];
  if (result.capped) {
    notices.push({
      kind: 'info',
      message: t('mail.exportCapped', {
        done: result.exported,
        total,
        size: formatSize(result.bytesRetained, lang),
      }),
    });
  }
  if (result.failed.length > 0) {
    // Name what is missing instead of a bare count: a partial archive the user
    // cannot audit is worse than a visible failure.
    notices.push({
      kind: 'info',
      message: t('mail.exportPartial', {
        done: result.exported,
        total,
        failed: result.failed.length,
      }),
    });
  } else if (!result.capped) {
    notices.push({ kind: 'success', message: t('mail.exportDone') });
  }
  return notices;
}

/* Platform-aware hint for the global search shortcut (review note: the
   binding is Ctrl+K everywhere and Cmd+K on Apple keyboards). */
const SEARCH_KEY_HINT =
  typeof navigator !== 'undefined' && /Mac/i.test(navigator.platform || navigator.userAgent || '')
    ? '\u2318K'
    : 'Ctrl K';

export default function App(): JSX.Element {
  const { t, i18n: i18nInstance } = useTranslation();

  const [hostDisplayName, setHostDisplayName] = useState<string | null>(null);
  // The organization of the account, which outranks the host display name in the
  // branding: the tenant whose mail this is names the workspace.
  const [orgName, setOrgName] = useState<string | null>(null);
  const [apiKey, setApiKey] = useState<string | null>(() => getStoredKey());
  const [sessionActive, setSessionActive] = useState<boolean>(false);
  const [sessionChecked, setSessionChecked] = useState<boolean>(false);
  const [apiKeyFallback, setApiKeyFallback] = useState<boolean>(false);
  const [loginOpen, setLoginOpen] = useState<boolean>(false);
  const [accountEmail, setAccountEmail] = useState<string>(() => getStoredAccountEmail());

  // What the header, the landing page and the document title call this
  // workspace: the account's organization, else the host's display name.
  const branding = brandingName(orgName, hostDisplayName);

  // Resolve the HttpOnly session cookie once on mount (JD-A-003).
  useEffect(() => {
    document.title = branding ? branding : 'Pigeon Mail';
  }, [branding]);

  useEffect(() => {
    let cancelled = false;
    fetchInstance()
      .then((info) => {
        if (!cancelled) setHostDisplayName(info.display_name);
      })
      .catch(() => {
        /* branding is cosmetic — a failure just leaves the default */
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    void hasSession().then((active) => {
      if (!cancelled) {
        setSessionActive(active);
        setSessionChecked(true);
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  // The organization behind the branding, once a credential exists: the login
  // answer carries it, and this is the same pair after a reload restores the
  // session cookie. Branding is cosmetic — a failure leaves the fallback in place
  // instead of surfacing an error nobody can act on.
  useEffect(() => {
    if (!sessionActive && (apiKey === null || apiKey.length === 0)) {
      setOrgName(null);
      return;
    }
    let cancelled = false;
    fetchAccountOrg(apiKey)
      .then((org) => {
        if (!cancelled) setOrgName(org.org_name);
      })
      .catch(() => {
        /* branding is cosmetic — keep whatever name is already shown */
      });
    return () => {
      cancelled = true;
    };
  }, [sessionActive, apiKey]);
  const [view, setView] = useState<View>('inbox');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [theme, setTheme] = useState<Theme>(() => readTheme());
  const [motion, setMotion] = useState<boolean>(() => readMotion());
  const [lang, setLang] = useState<string>(() => detectLanguage());
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [composeOpen, setComposeOpen] = useState(false);
  const [composeSeed, setComposeSeed] = useState<ComposeSeed>(() => emptySeed(accountEmail));
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastId = useRef(0);

  const [inbox, setInbox] = useState<InboxMessage[]>([]);
  const [sent, setSent] = useState<SentMessage[]>([]);
  const [drafts, setDrafts] = useState<DraftView[]>([]);
  // Server paging for each listing (Gitea #7): the first page carries the true
  // total and the cursor for the next one, so the list can offer the rest of a
  // large folder without fetching it up front.
  const [inboxPage, setInboxPage] = useState<PageMeta | null>(null);
  const [sentPage, setSentPage] = useState<PageMeta | null>(null);
  const [draftsPage, setDraftsPage] = useState<PageMeta | null>(null);
  // Which listing is appending a page right now (`null` when idle).
  const [loadingMore, setLoadingMore] = useState<'inbox' | 'sent' | 'drafts' | null>(null);
  // A new listing generation starts on every folder/filter/refresh change: a
  // page that arrives afterwards belongs to the previous list and must not be
  // appended to the rows now on screen (same cancellation rule as the effects).
  const inboxGeneration = useRef(0);
  const draftsGeneration = useRef(0);
  // Drafts are fetched on their own so a failure there is visible in the Drafts
  // view instead of being folded into an empty list.
  const [draftsState, setDraftsState] = useState<LoadState>('idle');
  const [demo, setDemo] = useState(false);
  const [listState, setListState] = useState<LoadState>('idle');
  const [reloadToken, setReloadToken] = useState(0);
  const [counts, setCounts] = useState<FolderCounts | null>(null);
  // The "Delivered to" pseudo-folder: `null` is the whole folder, an address
  // narrows the inbox to the copies that arrived for that shared address.
  const [deliveredFilter, setDeliveredFilter] = useState<string | null>(null);
  const [deliveredOptions, setDeliveredOptions] = useState<DeliveredOption[]>([]);
  const [fromFilter, setFromFilter] = useState<string | null>(null);
  const activeFolder = view === 'inbox' || view === 'sent' || view === 'spam' || view === 'trash' ? view : null;

  // The single global search (approved 04 direction): the query lives here so
  // the ONE search surface — the top-bar input — and the list it filters read
  // the same state. The list-local box it replaced is gone.
  const [query, setQuery] = useState('');
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const [detail, setDetail] = useState<MessageDetail | null>(null);
  const [detailState, setDetailState] = useState<LoadState>('idle');
  // Per-message demo flag: a sample read is labelled on its own, so one offline
  // reply never marks every other message as demo content.
  const [detailDemo, setDetailDemo] = useState(false);
  const [detailToken, setDetailToken] = useState(0);
  // Optimistic read overrides: id -> read state the user just set locally. The
  // server's `read` field is authoritative; an override only carries a mutation
  // until the next refresh reconciles it. Never persisted: the server survives
  // reloads and other devices, per-browser localStorage does not.
  const [readOverrides, setReadOverrides] = useState<Map<string, boolean>>(new Map());
  // The ids MailList is actually showing, in display order: the reader walks
  // this list for older/newer instead of refetching anything.
  const [visibleIds, setVisibleIds] = useState<string[]>([]);

  // Reconciliation: the fresh server listing is authoritative for the ids it
  // actually carries. An override is dropped only when the listing confirms
  // its value — the PATCH's own refresh landed. A listing that contradicts an
  // override (PATCH still in flight) or does not mention the id (narrower
  // filter, different folder) keeps it: no snap-back, no flicker (review
  // R3/R4). A failed PATCH never refreshes, so its override survives until
  // the next successful one.
  useEffect(() => {
    setReadOverrides((current) => reconcileReadOverrides(current, inbox));
  }, [inbox]);

  const notify = useCallback((kind: ToastKind, message: string) => {
    toastId.current += 1;
    const id = toastId.current;
    setToasts((current) => [...current, { id, kind, message }]);
  }, []);

  const dismissToast = useCallback((id: number) => {
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  /* Theme, motion and language live on the document root. */
  useEffect(() => {
    document.documentElement.dataset['theme'] = theme;
    try {
      localStorage.setItem(THEME_STORAGE, theme);
    } catch {
      // Ignore storage failures.
    }
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta !== null) {
      meta.setAttribute('content', theme === 'dark' ? '#0f1117' : '#f8f9fa');
    }
  }, [theme]);

  useEffect(() => {
    document.body.dataset['motion'] = motion ? 'on' : 'off';
    try {
      localStorage.setItem(MOTION_STORAGE, motion ? 'on' : 'off');
    } catch {
      // Ignore storage failures.
    }
  }, [motion]);

  useEffect(() => {
    document.documentElement.lang = lang;
    // A non-English bundle is a separate chunk (Gitea #21): load it before
    // switching, so the new language renders translated instead of falling back.
    void (async () => {
      try {
        if (isLanguageCode(lang)) {
          await ensureLanguage(lang);
        }
        if (i18nInstance.language !== lang) {
          await i18nInstance.changeLanguage(lang);
        }
      } catch {
        // A failed chunk load (offline, stale deploy) or a rejected language
        // change must never surface as an unhandled rejection. English is
        // imported statically, so the attempt still leaves readable copy on
        // screen; the document language stays as the user chose it.
        try {
          await i18nInstance.changeLanguage(lang);
        } catch {
          // Nothing left to fall back to: the loaded resources still render.
        }
      }
    })();
    try {
      localStorage.setItem(LANGUAGE_STORAGE_KEY, lang);
    } catch {
      // Ignore storage failures.
    }
  }, [lang, i18nInstance]);

  /* Mailbox data. */
  useEffect(() => {
    if (apiKey === null && !sessionActive) {
      setInbox([]);
      setSent([]);
      setInboxPage(null);
      setSentPage(null);
      setListState('idle');
      return;
    }
    let cancelled = false;
    // Inbox and sent share one request pair, so they share one generation: a
    // folder switch invalidates an in-flight "load more" for either list.
    inboxGeneration.current += 1;
    // The previous listing's paging cursor is gone the moment its replacement
    // starts loading: kept around, a click during the switch asks the *new*
    // folder for the *old* listing's offset.
    setInboxPage(null);
    setSentPage(null);
    setListState('loading');
    void Promise.all([
      activeFolder !== null
        ? fetchFolder(apiKey, activeFolder, deliveredFilter)
        : fetchFolder(apiKey, 'inbox', deliveredFilter),
      fetchSent(apiKey),
    ])
      .then(([inboxResult, sentResult]) => {
        if (cancelled) {
          return;
        }
        setInbox(inboxResult.data);
        setSent(sentResult.data);
        setInboxPage(inboxResult.page ?? null);
        setSentPage(sentResult.page ?? null);
        setDemo(inboxResult.demo || sentResult.demo);
        setListState('ready');
        setCounts(inboxResult.counts ?? null);
        setDeliveredOptions(inboxResult.deliveredForCounts ?? []);
      })
      .catch((error: unknown) => {
        if (cancelled) {
          return;
        }
        if (error instanceof ApiError && error.isUnauthorized) {
          // A revoked/typo'd key or an expired session sends the user back
          // to re-auth (Setup for key mode, Login for session mode).
          storeKey(null);
          setApiKey(null);
          setAccountEmail('');
          clearStoredAccountEmail();
          clearStoredFrom();
          setSessionActive(false);
          setApiKeyFallback(false);
          setListState('idle');
          notify('error', i18nInstance.t('auth.unauthorized'));
          return;
        }
        setListState(error instanceof ApiError && error.isForbidden ? 'forbidden' : 'error');
      });
    return () => {
      cancelled = true;
    };
  }, [apiKey, activeFolder, deliveredFilter, reloadToken, sessionActive, notify, i18nInstance]);

  /* Drafts, fetched separately so their load state can be shown on its own. */
  useEffect(() => {
    if (apiKey === null && !sessionActive) {
      setDrafts([]);
      setDraftsPage(null);
      setDraftsState('idle');
      return;
    }
    let cancelled = false;
    draftsGeneration.current += 1;
    setDraftsState('loading');
    void fetchDrafts(apiKey)
      .then((listing) => {
        if (cancelled) {
          return;
        }
        setDrafts(listing.items);
        setDraftsPage(listing.page ?? null);
        setDraftsState('ready');
      })
      .catch((error: unknown) => {
        if (cancelled) {
          return;
        }
        setDraftsState(error instanceof ApiError && error.isForbidden ? 'forbidden' : 'error');
      });
    return () => {
      cancelled = true;
    };
  }, [apiKey, reloadToken, sessionActive]);

  const refresh = useCallback(() => setReloadToken((token) => token + 1), []);

  /* Paging (Gitea #7): a folder shows its first page and offers the rest. The
     next page is fetched only when the user asks for it — a 350-message folder
     must not become four automatic requests — and a page that arrives after the
     listing was replaced (folder switch, filter, refresh) is dropped instead of
     being appended to rows it does not belong to. */
  const loadMoreInbox = useCallback(() => {
    const page = inboxPage;
    // A page may only be appended to a listing that is fully on screen: while a
    // folder or filter switch is loading, the cursor on hand belongs to the
    // listing it is replacing.
    if (
      listState !== 'ready' ||
      page === null ||
      !page.has_more ||
      page.next_offset === null ||
      loadingMore !== null
    ) {
      return;
    }
    const generation = inboxGeneration.current;
    setLoadingMore('inbox');
    void fetchFolder(apiKey, activeFolder ?? 'inbox', deliveredFilter, page.next_offset)
      .then((result) => {
        if (generation !== inboxGeneration.current) {
          return;
        }
        setInbox((current) => {
          // Newest-first paging over an offset window: a message that arrived
          // between the two requests shifts the window and repeats a row. The
          // id already on screen wins; the archive is a list, not a log.
          const seen = new Set(current.map((message) => message.id));
          return [...current, ...result.data.filter((message) => !seen.has(message.id))];
        });
        setInboxPage(result.page ?? null);
      })
      .catch(() => notify('error', t('mail.loadMoreFailed')))
      .finally(() => setLoadingMore(null));
  }, [apiKey, activeFolder, deliveredFilter, inboxPage, listState, loadingMore, notify, t]);

  const loadMoreSent = useCallback(() => {
    const page = sentPage;
    if (
      listState !== 'ready' ||
      page === null ||
      !page.has_more ||
      page.next_offset === null ||
      loadingMore !== null
    ) {
      return;
    }
    const generation = inboxGeneration.current;
    setLoadingMore('sent');
    void fetchSent(apiKey, page.next_offset)
      .then((result) => {
        if (generation !== inboxGeneration.current) {
          return;
        }
        setSent((current) => {
          const seen = new Set(current.map((message) => message.id));
          return [...current, ...result.data.filter((message) => !seen.has(message.id))];
        });
        setSentPage(result.page ?? null);
      })
      .catch(() => notify('error', t('mail.loadMoreFailed')))
      .finally(() => setLoadingMore(null));
  }, [apiKey, listState, loadingMore, notify, sentPage, t]);

  const loadMoreDrafts = useCallback(() => {
    const page = draftsPage;
    if (
      draftsState !== 'ready' ||
      page === null ||
      !page.has_more ||
      page.next_offset === null ||
      loadingMore !== null
    ) {
      return;
    }
    const generation = draftsGeneration.current;
    setLoadingMore('drafts');
    void fetchDrafts(apiKey, 100, page.next_offset)
      .then((listing) => {
        if (generation !== draftsGeneration.current) {
          return;
        }
        setDrafts((current) => {
          const seen = new Set(current.map((draft) => draft.id));
          return [...current, ...listing.items.filter((draft) => !seen.has(draft.id))];
        });
        setDraftsPage(listing.page ?? null);
      })
      .catch(() => notify('error', t('mail.loadMoreFailed')))
      .finally(() => setLoadingMore(null));
  }, [apiKey, draftsPage, draftsState, loadingMore, notify, t]);

  // These actions only render inside the authenticated mailbox view, where
  // apiKey is non-null; the guard keeps TypeScript honest.
  const key = apiKey ?? '';

  /* Selected message body. Sent mail lives on /v1/emails (metadata only). */
  // Opening a message is what makes it read, and read state feeds the server
  // badge: the PATCH goes out once per message per session (the local set
  // unbolds the row immediately, the refresh reconciles the count).
  const openedPatchedRef = useRef(new Set<string>());
  useEffect(() => {
    if ((apiKey === null && !sessionActive) || selectedId === null || view === 'sent') {
      setDetail(null);
      setDetailState('idle');
      return;
    }
    let cancelled = false;
    setDetailState('loading');
    setDetail(null);
    setDetailDemo(false);
    void fetchMessage(apiKey, selectedId)
      .then((result) => {
        if (cancelled) {
          return;
        }
        setDetail(result.data);
        setDetailDemo(result.demo);
        setDetailState('ready');
        setReadOverrides((current) => {
          if (current.get(selectedId) === true) {
            return current;
          }
          const next = new Map(current);
          next.set(selectedId, true);
          return next;
        });
        // The detail carries the server read state; the reader toggle uses it.
        setDetail((current) =>
          current !== null && current.id === selectedId ? { ...current, read: result.data.read ?? true } : current,
        );
        if (!result.demo && !openedPatchedRef.current.has(selectedId)) {
          openedPatchedRef.current.add(selectedId);
          // The read flag lives on the server now: open marks read. A failure
          // leaves the badge stale until the next refresh; the row is already
          // unbolded and the next PATCH or refresh fixes the count.
          void patchMessage(key, selectedId, { read: true })
            .then(refresh)
            .catch(() => undefined);
        }
      })
      .catch((error: unknown) => {
        if (cancelled) {
          return;
        }
        setDetailState(error instanceof ApiError && error.isForbidden ? 'forbidden' : 'error');
      });
    return () => {
      cancelled = true;
    };
  }, [apiKey, selectedId, detailToken, view, sessionActive, key, refresh]);

  const handleMarkRead = useCallback((id: string, read: boolean) => {
    // Record the per-id read/unread override with the PATCH: the row loses (or
    // regains) its bold weight immediately, before the mailbox reloads. Setting
    // an explicit value matters — deleting the id would silently fall back to
    // the server's read field, which the PATCH has not updated yet.
    const applyRead = (value: boolean): void => {
      setReadOverrides((current) => {
        if (current.get(id) === value) {
          return current;
        }
        const next = new Map(current);
        next.set(id, value);
        return next;
      });
    };
    // Drop the override entirely: the failed PATCH leaves the server value
    // authoritative again, so the row shows the server's truth (review
    // R4-001: keeping a contradicting override on a failed PATCH would mask
    // the failure forever — the refresh that follows confirms nothing).
    const clearReadOverride = (): void => {
      setReadOverrides((current) => {
        if (!current.has(id)) {
          return current;
        }
        const next = new Map(current);
        next.delete(id);
        return next;
      });
    };
    applyRead(read);
    void patchMessage(key, id, { read })
      .then(refresh)
      .catch(() => {
        // The server rejected the change: the row falls back to the server's
        // read state and the toast names the failure.
        clearReadOverride();
        notify('error', t('common.error'));
      });
  }, [key, notify, refresh, t]);

  const handleMove = useCallback((id: string, folder: 'inbox' | 'spam' | 'trash') => {
    void patchMessage(key, id, { folder })
      .then(() => {
        setSelectedId(null);
        refresh();
        notify('success', folder === 'spam' ? t('mail.movedSpam') : folder === 'trash' ? t('mail.movedTrash') : t('mail.movedInbox'));
      })
      .catch(() => notify('error', t('common.error')));
  }, [key, notify, refresh, t]);

  const handleDelete = useCallback((id: string) => {
    // Demo sent rows exist only in this state: the delete is local, a real id
    // still goes through the API. The prefix gate keeps a real sent message
    // from being "deleted" locally while the mixed-state demo flag is on —
    // the server row must own that decision.
    if (demo && view === 'sent' && isDemoSentId(id)) {
      setSent((current) => current.filter((message) => message.id !== id));
      setSelectedId(null);
      notify('success', t('mail.deleted'));
      return;
    }
    void deleteMessage(key, id)
      .then(() => {
        setSelectedId(null);
        refresh();
        notify('success', t('mail.deleted'));
      })
      .catch((error: unknown) => {
        // A queued/scheduled email refuses with 409 and an actionable hint
        // ("cancel it with DELETE /v1/emails/{id}"): surface the detail,
        // not the generic error.
        if (error instanceof ApiError && error.status === 409) {
          notify('error', error.message);
          return;
        }
        notify('error', t('common.error'));
      });
  }, [demo, view, key, notify, refresh, t]);

  const notifyExportError = useCallback(
    (error: unknown) => {
      if (error instanceof ApiError && error.status === 403) {
        notify('error', t('mail.exportForbidden'));
        return;
      }
      notify('error', t('common.error'));
    },
    [notify, t],
  );

  const notifyExport = useCallback(
    (promise: Promise<void>) => {
      void promise.then(() => notify('success', t('mail.exportDone'))).catch(notifyExportError);
    },
    [notify, notifyExportError, t],
  );

  // Folder backup: the server builds the whole mbox archive.
  const handleExportFolder = useCallback(() => {
    notifyExport(exportFolderMbox(key, view === 'inbox' || view === 'sent' || view === 'spam' || view === 'trash' ? view : 'inbox'));
  }, [key, notifyExport, view]);

  // Selection backup: one client-side mbox archive containing exactly the
  // selected messages' original documents (server escapes shared per file).
  const handleExportSelection = useCallback(
    (ids: string[]) => {
      void exportSelectionMbox(key, ids)
        .then((result) => {
          if (result.failed.length > 0) {
            console.warn('[pigeon] selection backup could not export', result.failed);
          }
          for (const notice of selectionBackupNotices(t, result, ids.length, i18nInstance.language)) {
            notify(notice.kind, notice.message);
          }
        })
        .catch(notifyExportError);
    },
    [i18nInstance.language, key, notify, notifyExportError, t],
  );

  const handleEmptyTrash = useCallback(() => {
    void emptyTrash(key)
      .then((deleted: number) => {
        refresh();
        notify('success', t('mail.trashEmptied', { count: deleted }));
      })
      .catch(() => notify('error', t('common.error')));
  }, [key, notify, refresh, t]);

  const handleVisibleIds = useCallback((ids: string[]) => {
    // Compare before storing: MailList reports on every render pass and a new
    // array identity would re-render the whole tree forever.
    setVisibleIds((current) =>
      current.length === ids.length && current.every((id, index) => id === ids[index]) ? current : ids,
    );
  }, []);

  /* Bulk actions: the per-message routes, applied to a whole selection in
     throttled chunks with one reload and one toast instead of N of each. */
  const applyBulk = useCallback(
    async (
      ids: string[],
      apply: (id: string) => Promise<void>,
      copy: { done: (count: number) => string; failed: (done: number, failed: number) => string },
    ): Promise<BulkOutcome> => {
      const outcome = await runBulk(ids, { run: apply });
      if (selectedId !== null && outcome.applied.includes(selectedId)) {
        // The open message may have just left the visible list (read state,
        // folder or deletion): hand the reader the next one instead of dropping
        // the pane to its empty state.
        setSelectedId(nextSurvivor(visibleIds, new Set(outcome.applied), selectedId));
      }
      refresh();
      if (outcome.failed.length === 0) {
        notify('success', copy.done(outcome.applied.length));
      } else {
        // One honest toast: what landed and what did not, never two at once.
        notify(
          outcome.applied.length === 0 ? 'error' : 'info',
          copy.failed(outcome.applied.length, outcome.failed.length),
        );
      }
      return outcome;
    },
    [notify, refresh, selectedId, visibleIds],
  );

  const handleMarkReadBulk = useCallback(
    async (ids: string[], read: boolean): Promise<BulkOutcome> => {
      const outcome = await applyBulk(
        ids,
        (id) => patchMessage(key, id, { read }),
        {
          done: (count) => t('mail.bulkDone', { count }),
          failed: (done, failed) => t('mail.bulkPartial', { count: done, failed }),
        },
      );
      // Move the local read set with the accepted PATCHes, so the rows lose (or
      // regain) their bold weight before the reload finishes.
      const accepted = new Set(outcome.applied);
      if (accepted.size > 0) {
        setReadOverrides((current) => {
          const next = new Map(current);
          for (const id of accepted) {
            next.set(id, read);
          }
          return next;
        });
      }
      return outcome;
    },
    [applyBulk, key, t],
  );

  const handleMoveBulk = useCallback(
    (ids: string[], folder: 'inbox' | 'spam' | 'trash'): Promise<BulkOutcome> =>
      applyBulk(ids, (id) => patchMessage(key, id, { folder }), {
        done: (count) => t('mail.bulkDone', { count }),
        failed: (done, failed) => t('mail.bulkPartial', { count: done, failed }),
      }),
    [applyBulk, key, t],
  );

  const handleDeleteBulk = useCallback(
    (ids: string[]): Promise<BulkOutcome> =>
      applyBulk(ids, (id) => deleteMessage(key, id), {
        done: (count) => t('mail.bulkDeleted', { count }),
        failed: (done, failed) => t('mail.bulkPartial', { count: done, failed }),
      }),
    [applyBulk, key, t],
  );

  const items = useMemo<MailListItem[]>(() => {
    if (view === 'sent') {
      return sent.map((message) => ({
        id: message.id,
        from: message.to !== undefined && message.to.length > 0 ? message.to.join(', ') : t('mail.noRecipients'),
        subject: message.subject ?? t('mail.noSubject'),
        createdAt: message.created_at,
        preview: null,
        unread: false,
        encrypted: true,
        status: message.status as SentStatus,
      }));
    }
    return inbox.map((message) => {
      const enrichment = demo ? demoEnrichment(message.id) : null;
      return {
        id: message.id,
        from: message.from_addr,
        subject: message.subject ?? t('mail.noSubject'),
        createdAt: message.created_at ?? null,
        preview: enrichment?.preview ?? null,
        unread: demo ? (enrichment?.unread ?? false) : isMessageUnread(message, readOverrides),
        encrypted: true,
        deliveredFor: message.delivered_for,
      };
    });
  }, [view, inbox, sent, demo, readOverrides, t]);

  const sentSelection = useMemo<SentMessage | null>(() => {
    if (view !== 'sent' || selectedId === null) {
      return null;
    }
    return sent.find((message) => message.id === selectedId) ?? null;
  }, [view, selectedId, sent]);

  const sentDetail = useMemo<MessageDetail | null>(() => {
    if (sentSelection === null) {
      return null;
    }
    return {
      id: sentSelection.id,
      from_addr: sentSelection.from ?? '',
      to: sentSelection.to,
      subject: sentSelection.subject,
      created_at: sentSelection.created_at,
      // F5: outbound copies are never unread server-side; the field lets the
      // sent reader render the Mark-as-unread action.
      read: true,
    };
  }, [sentSelection]);

  // The sidebar badge is the server's count, not a count of whatever the list is
  // showing: `inbox` holds the *active* folder, so deriving the badge from it made
  // the inbox claim the sent page's size as unread mail. `counts.unread_inbox` is
  // the account's unread inbox, once, however many pages it spans. The local
  // derivation survives only as the fallback for a page that arrived without
  // counts (offline without demo data, or a failed read).
  const unreadCount = useMemo(
    () =>
      counts?.unread_inbox ??
      inbox.filter((message) => (demo ? (demoEnrichment(message.id)?.unread ?? false) : isMessageUnread(message, readOverrides))).length,
    [counts, inbox, demo, readOverrides],
  );

  // Same rule for Sent, which also fixes the badge's silent cap: the listing is
  // one page of `/v1/emails`, `counts.sent` is every outbound row.
  const sentCount = counts?.sent ?? sent.length;

  // Rows the server still holds beyond the ones loaded (Gitea #7). The badge
  // keeps showing the true total; the list says how much of it it is showing.
  const listPage = view === 'sent' ? sentPage : inboxPage;
  const listRemaining = listPage === null ? 0 : Math.max(0, listPage.total - items.length);
  const draftsRemaining = draftsPage === null ? 0 : Math.max(0, draftsPage.total - drafts.length);

  const handleSignOut = useCallback(() => {
    void logout().catch(() => { /* offline sign-out still completes locally */ });
    storeKey(null);
    setApiKey(null);
    setSelectedId(null);
    setInbox([]);
    setSent([]);
    setDrafts([]);
    setView('inbox');
    setReadOverrides(new Map());
    setAccountEmail('');
    clearStoredAccountEmail();
    clearStoredFrom();
    setSessionActive(false);
    setApiKeyFallback(false);
    setLoginOpen(false);
    setSidebarOpen(false);
    setDeliveredFilter(null);
    setFromFilter(null);
    setQuery('');
    setComposeOpen(false);
    setComposeSeed(emptySeed(''));
    notify('info', t('toast.signedOut'));
  }, [notify, t]);

  const handleSelectView = useCallback((next: View) => {
    setView(next);
    setSidebarOpen(false);
    setSelectedId(null);
    // A "Delivered to" filter belongs to the inbox: leaving it must not hide the
    // sent or trash folders behind somebody else's address.
    setDeliveredFilter(null);
    setFromFilter(null);
  }, []);

  /* The off-canvas sidebar closes on Escape, like any other overlay. */
  useEffect(() => {
    if (!sidebarOpen) {
      return;
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setSidebarOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [sidebarOpen]);

  /* ⌘K / Ctrl+K (declared new, S5): the top-bar search is the workspace's only
     search surface, so the shortcut focuses it from anywhere. Two guards: a
     keydown typed into a field is never hijacked (focusing the search would
     pull the caret out of what the user is writing), and an open dialog owns
     the keyboard while it is up. */
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent): void => {
      if (!(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== 'k') {
        return;
      }
      const target = event.target;
      if (target instanceof HTMLElement) {
        const tag = target.tagName;
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable) {
          return;
        }
      }
      if (document.querySelector('[aria-modal="true"]') !== null) {
        return;
      }
      event.preventDefault();
      const input = searchInputRef.current;
      if (input === null) {
        return;
      }
      input.focus();
      input.select();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const startCompose = useCallback(() => {
    setComposeSeed(emptySeed(accountEmail));
    setComposeOpen(true);
  }, [accountEmail]);

  /** Open the compose box on a stored draft. */
  const continueDraft = useCallback((draft: DraftView) => {
    const html = (draft.html ?? '').trim();
    setComposeSeed({
      from: draft.from.trim().length > 0 ? draft.from : getStoredFrom() || accountEmail,
      to: draft.to.join(', '),
      cc: draft.cc.join(', '),
      subject: draft.subject ?? '',
      body: html.length > 0 ? html : textToHtml(draft.text ?? ''),
      draftId: draft.id,
      attachments: draft.attachments.map((file) => ({
        filename: file.filename,
        content: file.content,
      })),
      tags: draft.tags,
    });
    setComposeOpen(true);
  }, [accountEmail]);

  const removeDraft = useCallback(
    (draft: DraftView) => {
      void deleteDraft(key, draft.id)
        .then(() => {
          refresh();
          notify('success', t('drafts.deleted'));
        })
        .catch(() => notify('error', t('common.error')));
    },
    [key, notify, refresh, t],
  );

  const handleReply = useCallback(
    (message: MessageDetail, mode: 'reply' | 'reply-all' | 'forward') => {
      const sender = emailAddress(message.from_addr);
      const subject = message.subject ?? '';
      // Gitea #118: the compose box assigns its seed with `innerHTML` after a
      // sanitizer that keeps `style`, `<style>`, `img`, `a` and `form`, so raw
      // markup here became live HTML in the trusted app origin — outside the
      // sandboxed reader frame and the "Load images" gate. `body_text` is
      // stored verbatim from the sender, so it is escaped like every other
      // plain-text seed (`continueDraft` does the same for a text-only draft);
      // the envelope fields are sender-controlled too.
      const quoted =
        mode === 'forward'
          ? `\n\n---------- ${t('mail.forward')} ----------\n${t('mail.from')}: ${textToHtml(message.from_addr)}\n${t('compose.subject')}: ${textToHtml(subject)}\n\n${textToHtml(message.body_text ?? '')}`
          : '';
      // Reply-all targets everyone the sender addressed: header recipients
      // when the server captured them, falling back to the (envelope) `to`
      // list. Own address excluded, duplicates collapsed — see
      // `replyAllTargets`.
      const targets = mode === 'reply-all' ? replyAllTargets(message, accountEmail) : null;
      setComposeSeed({
        from: getStoredFrom() || accountEmail,
        to: mode === 'reply' ? sender : targets ? targets.to.join(', ') : '',
        ...(targets ? { cc: targets.cc.join(', ') } : {}),
        subject: mode === 'forward' ? subject : subject.startsWith('Re:') ? subject : `Re: ${subject}`,
        body: quoted,
      });
      setComposeOpen(true);
    },
    [t, accountEmail],
  );

  // Login FIRST: a fresh visitor without a session sees the Login screen.
  // Setup (API key) is a fallback for headless/agent usage via a link.
  if (!sessionChecked) {
    return <></>; // resolving the session cookie
  }

  // F4 fix: a stored API key is a valid persistent session (API-key mode
  // persists across reloads); previously the stored key was ignored until
  // the user clicked through Landing again.
  if (!sessionActive && !apiKeyFallback && (apiKey === null || apiKey.length === 0)) {
    if (!loginOpen) {
      return (
        <Landing
          brandingName={branding}
          onLogin={() => setLoginOpen(true)}
          onApiKey={() => {
            setApiKeyFallback(true);
          }}
        />
      );
    }
    return (
      <Login
        onSuccess={(email) => {
          setAccountEmail(email);
          storeAccountEmail(email);
          setSessionActive(true);
          setLoginOpen(false);
        }}
        onUseApiKey={() => {
          setLoginOpen(false);
          setApiKeyFallback(true);
        }}
      />
    );
  }

  if ((apiKey === null && !sessionActive) || apiKeyFallback) {
    return (
      <Setup
        onReady={(key) => {
          storeKey(key);
          setApiKey(key);
          setApiKeyFallback(false);
          setSessionActive(true); // Bearer-only sessions are valid; skip Landing
        }}
        lang={lang}
        onLangChange={(code) => {
          if (isLanguageCode(code)) {
            setLang(code);
          }
        }}
        theme={theme}
        onToggleTheme={() => setTheme((current) => (current === 'light' ? 'dark' : 'light'))}
        motion={motion}
        onToggleMotion={() => setMotion((current) => !current)}
      />
    );
  }

  // The reading pane only exists for a mail folder: Settings and the Admin
  // console both take the whole workspace.
  const showReading = selectedId !== null && view !== 'settings' && view !== 'admin';

  // Older/newer walk the very list MailList renders, in its display order.
  const navIndex = selectedId === null ? -1 : visibleIds.indexOf(selectedId);
  const prevId = navIndex > 0 ? visibleIds[navIndex - 1] : null;
  const nextId = navIndex >= 0 && navIndex + 1 < visibleIds.length ? visibleIds[navIndex + 1] : null;

  return (
    <div
      className={`app${showReading ? ' app--reading' : ''}${view === 'drafts' ? ' app--drafts' : ''}`}
    >
      <TopBar
        brandingName={branding}
        lang={lang}
        onLangChange={(code) => {
          if (isLanguageCode(code)) {
            setLang(code);
          }
        }}
        theme={theme}
        onToggleTheme={() => setTheme((current) => (current === 'light' ? 'dark' : 'light'))}
        motion={motion}
        onToggleMotion={() => setMotion((current) => !current)}
        onOpenSidebar={() => setSidebarOpen((open) => !open)}
        sidebarOpen={sidebarOpen}
      />

      {/* Global search (approved 04 direction): ONE search surface for the
          workspace, centred in the top bar. It is mounted only where there is
          a listing to narrow — the mailbox folders — so Settings, Admin and
          Drafts never show a box that filters nothing. */}
      {activeFolder !== null ? (
        <div className="topbar-search">
          <div className="global-search">
            <Search size={15} aria-hidden="true" className="global-search__icon" />
            <input
              ref={searchInputRef}
              id="global-search"
              className="global-search__input"
              type="search"
              value={query}
              placeholder={t('mail.searchPlaceholder')}
              aria-label={t('common.search')}
              autoComplete="off"
              onChange={(event) => setQuery(event.target.value)}
            />
            {query.length > 0 ? (
              <button
                type="button"
                className="global-search__clear"
                onClick={() => setQuery('')}
                aria-label={t('common.close')}
              >
                <X size={14} aria-hidden="true" />
              </button>
            ) : null}
            <kbd className="global-search__key" aria-hidden="true">
              {SEARCH_KEY_HINT}
            </kbd>
          </div>
        </div>
      ) : null}

      <span className="app__grain" aria-hidden="true" />

      {/* B-009: while the compose dialog is up the page behind it is
          inert — Tab cannot walk onto hidden controls. React 18 renders
          lowercase custom attributes verbatim, so `inert={composeOpen}`
          would emit inert="true" even when false (an inert main!). */}
      <main className="shell" {...(composeOpen ? { inert: '' } : {})}>
        <Sidebar
          counts={counts}
          view={view}
          unreadCount={unreadCount}
          sentCount={sentCount}
          draftsCount={draftsPage?.total ?? drafts.length}
          onSelect={handleSelectView}
          onCompose={startCompose}
          open={sidebarOpen}
          apiKey={apiKey}
          onSignOut={handleSignOut}
          onClose={() => setSidebarOpen(false)}
        />

        {view === 'drafts' ? (
          <DraftsList
            drafts={drafts}
            state={draftsState}
            onContinue={continueDraft}
            onDelete={removeDraft}
            onRefresh={refresh}
            onCompose={startCompose}
            remaining={draftsRemaining}
            hasMore={draftsPage?.has_more}
            loadingMore={loadingMore === 'drafts'}
            onLoadMore={loadMoreDrafts}
          />
        ) : view === 'settings' ? (
          <Settings
            apiKey={apiKey}
            lang={lang}
            onLangChange={setLang}
            theme={theme}
            onThemeChange={setTheme}
            motion={motion}
            onMotionChange={setMotion}
            onSignOut={handleSignOut}
            notify={notify}
          />
        ) : view === 'admin' ? (
          <AdminPanel apiKey={apiKey} notify={notify} />
        ) : (
          <>
            <MailList
              view={view}
              items={items}
              state={listState}
              query={query}
              selectedId={selectedId}
              demo={demo}
              counts={counts}
              deliveredOptions={view === 'inbox' ? deliveredOptions : undefined}
              fromFilter={view === 'inbox' ? fromFilter : null}
              onFromFilterChange={view === 'inbox' ? setFromFilter : undefined}
              deliveredFilter={deliveredFilter}
              onDeliveredFilter={(address) => {
                setDeliveredFilter(address);
                setReloadToken((token) => token + 1);
              }}
              onMarkRead={handleMarkRead}
              onMove={handleMove}
              onDelete={handleDelete}
              onMarkReadBulk={handleMarkReadBulk}
              onMoveBulk={handleMoveBulk}
              onDeleteBulk={handleDeleteBulk}
              onExportFolder={handleExportFolder}
              onExportSelection={handleExportSelection}
              onEmptyTrash={handleEmptyTrash}
              onSelect={setSelectedId}
              onVisibleIds={handleVisibleIds}
              onRetry={() => setReloadToken((token) => token + 1)}
              onCompose={startCompose}
              remaining={listRemaining}
              hasMore={listPage?.has_more}
              loadingMore={loadingMore === (view === 'sent' ? 'sent' : 'inbox')}
              onLoadMore={view === 'sent' ? loadMoreSent : loadMoreInbox}
            />
<MailView
              apiKey={key}
          scheme={theme}
              mode={view === 'sent' ? 'sent' : 'mail'}
              folder={view === 'spam' ? 'spam' : view === 'trash' ? 'trash' : 'inbox'}
              message={view === 'sent' ? sentDetail : detail}
              state={view === 'sent' ? (sentSelection !== null ? 'ready' : 'idle') : detailState}
              sentStatus={sentSelection?.status}
              demo={view === 'sent' ? demo : detailDemo}
              onBack={() => setSelectedId(null)}
              onReply={(message) => handleReply(message, 'reply')}
              onReplyAll={(message) => handleReply(message, 'reply-all')}
              onForward={(message) => handleReply(message, 'forward')}
              onRetry={() => setDetailToken((token) => token + 1)}
              onMarkRead={handleMarkRead}
              onMove={handleMove}
              onDelete={handleDelete}
              prevId={prevId}
              nextId={nextId}
              onNavigate={setSelectedId}
              shortcutsEnabled={!sidebarOpen && !composeOpen}
            />
          </>
        )}
      </main>

      {composeOpen ? (
        <Compose
          apiKey={apiKey}
          seed={composeSeed}
          onClose={() => setComposeOpen(false)}
          onSent={(from) => {
            storeFrom(from);
            setComposeOpen(false);
            setReloadToken((token) => token + 1);
            notify('success', t('toast.sent'));
          }}
          onDraftSaved={() => setReloadToken((token) => token + 1)}
          notify={notify}
        />
      ) : null}

      <Toast items={toasts} onDismiss={dismissToast} />

      <nav className="mobile-tabs" aria-label={t('nav.mail')}>
        <button
          type="button"
          className={`mobile-tabs__item${view === 'inbox' ? ' is-active' : ''}`}
          onClick={() => handleSelectView('inbox')}
          aria-current={view === 'inbox' ? 'page' : undefined}
        >
          {t('nav.inbox')}
        </button>
        <button
          type="button"
          className={`mobile-tabs__item${view === 'sent' ? ' is-active' : ''}`}
          onClick={() => handleSelectView('sent')}
          aria-current={view === 'sent' ? 'page' : undefined}
        >
          {t('nav.sent')}
        </button>
        <button
          type="button"
          className={`mobile-tabs__item${view === 'settings' ? ' is-active' : ''}`}
          onClick={() => handleSelectView('settings')}
          aria-current={view === 'settings' ? 'page' : undefined}
        >
          {t('nav.settings')}
        </button>
        <button
          type="button"
          className="mobile-tabs__item mobile-tabs__item--accent"
          onClick={startCompose}
        >
          {t('nav.compose')}
        </button>
      </nav>
    </div>
  );
}
