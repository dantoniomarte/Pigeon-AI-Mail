import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  AlertTriangle,
  X,
  ArrowLeft,
  ArrowRight,
  ChevronDown,
  ChevronLeft,
  Forward,
  Lock,
  Paperclip,
  RefreshCw,
  Reply,
  ReplyAll,
  ShieldAlert,
  ShieldCheck,
  Mail,
  MailOpen,
  MoreHorizontal,
  Trash2,
} from 'lucide-react';
import type { CSSProperties, KeyboardEvent as ReactKeyboardEvent } from 'react';

import {
  type AttachmentMeta,
  type AuthVerdict,
  type MessageDetail,
  avatarHue,
  buildEmailFrame,
  decodeMimeWords,
  downloadBlob,
  fetchAttachment,
  fetchMessage,
  hasRemoteContent,
  displayName,
  emailAddress,
  formatSize,
  linkifyText,
  initials,
} from '../api';
import type { SentStatus } from '../api';
import type { LoadState } from '../App';
import { PigeonArt } from './MailList';
import AttachmentPreview from './AttachmentPreview';

/**
 * Size above which a download asks for confirmation first (Gitea #30): the
 * attachment's size is known before the transfer, so the user can decide
 * whether an 84 MB file is worth the wait instead of finding out mid-download.
 */
export const ATTACHMENT_WARNING_BYTES = 25 * 1024 * 1024;

/**
 * Smallest gap between two progress updates (Gitea #48).
 *
 * The stream reports every chunk, so an 84 MB transfer used to re-render the
 * whole reader thousands of times. One update per 100 ms — and per 1% of the
 * total when the size is known, whichever is sparser — is plenty for a label
 * that only prints whole percent; the final update is never throttled away.
 */
export const ATTACHMENT_PROGRESS_THROTTLE_MS = 100;

/**
 * How far one ↑/↓ keypress moves the email body (approved 04 direction).
 *
 * A step, not a page: the reader is skimming a long message, and 180px keeps
 * the line the eye was on in view.
 */
export const READER_SCROLL_STEP = 180;

/**
 * Sandbox for both reader iframes (Gitea #160). `allow-scripts` is required by
 * the hash-allowlisted height/scroll reporter; `allow-same-origin` must never
 * be added — together they would let the frame reach into the app.
 */
export const EMAIL_FRAME_SANDBOX = 'allow-popups allow-popups-to-escape-sandbox allow-scripts';

/** Whether one streamed-download chunk may re-render the progress (Gitea #48).
 *
 * Pure and exported so the contract is pinned by direct unit tests: the final
 * chunk always lands exactly ONCE (the latch — a Content-Length that
 * under-declares must not turn every later chunk into a throttle bypass, the
 * re-render storm this exists to prevent), the first chunk lands, and later
 * chunks need 100 ms of silence AND at least 1% of the transfer's bytes — the
 * raw fraction, because the rendered label rounds and the gate must not.
 */
export function shouldAnnounceProgress(
  last: { at: number; received: number } | null,
  received: number,
  total: number | null,
  now: number,
  completeAnnounced: boolean,
): { announce: boolean; latch: boolean } {
  const complete = total !== null && total > 0 && received >= total;
  if (complete && !completeAnnounced) {
    return { announce: true, latch: true };
  }
  if (last === null) {
    return { announce: true, latch: false };
  }
  const tooSoon = now - last.at < ATTACHMENT_PROGRESS_THROTTLE_MS;
  const tooSmall = total !== null && total > 0 && received - last.received < total * 0.01;
  return { announce: !tooSoon && !tooSmall, latch: false };
}

/** The one attachment transfer in flight: which row, how much arrived. */
interface AttachmentProgress {
  id: string;
  received: number;
  total: number | null;
}

export interface MailViewProps {
  mode: 'mail' | 'sent';
  /** Active folder — when 'spam', the spam button becomes 'Not spam' (issue #134). */
  folder?: 'inbox' | 'spam' | 'trash';
  /** Credential for the sent-body fetch: the API key, or null for session mode. */
  apiKey?: string | null;
  /** Active app theme: dark mail frames render with the dark scheme. */
  scheme?: 'light' | 'dark';
  message: MessageDetail | null;
  state: LoadState;
  sentStatus?: SentStatus;
  demo: boolean;
  onBack: () => void;
  onReply: (message: MessageDetail) => void;
  onReplyAll: (message: MessageDetail) => void;
  onForward: (message: MessageDetail) => void;
  onRetry: () => void;
  onMarkRead?: (id: string, read: boolean) => void;
  onMove?: (id: string, folder: 'inbox' | 'spam' | 'trash') => void;
  onDelete?: (id: string) => void;
  /** Older neighbour in the list the reader was opened from, `null` at the end. */
  prevId?: string | null;
  /** Newer neighbour in the same list, `null` at the end. */
  nextId?: string | null;
  onNavigate?: (id: string) => void;
  /** J/K and the arrows stay off while an overlay (drawer, compose) is open. */
  shortcutsEnabled?: boolean;
}

type Tone = 'ok' | 'warn' | 'bad' | 'muted';

const VERDICT_LABELS = ['pass', 'fail', 'softfail', 'neutral', 'none'] as const;

function toneFor(value: string): Tone {
  switch (value) {
    case 'pass':
      return 'ok';
    case 'fail':
      return 'bad';
    case 'softfail':
      return 'warn';
    default:
      return 'muted';
  }
}

function VerdictChip({ name, value }: { name: string; value: string }): JSX.Element {
  const { t } = useTranslation();
  const known = VERDICT_LABELS.some((label) => label === value);
  const label = known ? t(`mail.${value}`) : value;
  const tone = toneFor(value);
  return (
    <span className={`verdict verdict--${tone}`} title={`${name}: ${label}`}>
      <span className="verdict__dot" aria-hidden="true" />
      <span className="verdict__name">{name}</span>
      <span className="verdict__value">{label}</span>
    </span>
  );
}

function bodyOf(message: MessageDetail): { html: string } | { text: string } | null {
  if (message.body_html !== undefined && message.body_html.trim().length > 0) {
    return { html: message.body_html };
  }
  if (message.body_text !== undefined && message.body_text.trim().length > 0) {
    return { text: message.body_text };
  }
  return null;
}

/** Plain-text paragraph: URLs become real links so long addresses stop
 *  deforming the layout or hiding inside the sentence. */
function TextParagraph({ value }: { value: string }): JSX.Element {
  return (
    <p>
      {linkifyText(value).map((token, index) =>
        token.kind === 'link' ? (
          <a key={index} href={token.href} target="_blank" rel="noreferrer">
            {token.value}
          </a>
        ) : (
          <span key={index}>{token.value}</span>
        ),
      )}
    </p>
  );
}

export default function MailView({
  mode,
  folder,
  apiKey = null,
  scheme = 'light',
  message,
  state,
  sentStatus,
  demo,
  onBack,
  onReply,
  onReplyAll,
  onForward,
  onRetry,
  onMarkRead,
  onMove,
  onDelete,
  prevId = null,
  nextId = null,
  onNavigate,
  shortcutsEnabled = true,
}: MailViewProps): JSX.Element {
  const { t, i18n } = useTranslation();
  const isSent = mode === 'sent';
  /**
   * Landmark name of the reader (audit S5).
   *
   * The panel is a `region`, so its `aria-label` is what a screen reader
   * announces when navigating by landmark: hard-coding "Inbox" made the Sent,
   * Spam and Trash readers lie about the folder they were showing. The name is
   * derived from the props the reader already receives, reusing the existing
   * folder keys instead of adding a parallel set.
   */
  const readerLabel = isSent
    ? t('mail.sent')
    : folder === 'spam'
      ? t('nav.spam')
      : folder === 'trash'
        ? t('nav.trash')
        : t('mail.inbox');
  // The sent reader's delete is permanent and irreversible, so the first click
  // only arms the confirmation; a different message disarms it again.
  const [confirmDelete, setConfirmDelete] = useState(false);
  /**
   * Overflow menu (Gitea #188).
   *
   * The bar had grown to six labeled buttons, which pushed the message header
   * around and clipped the date on narrow viewports. The rare and destructive
   * actions (read state, spam, trash, permanent delete) moved behind one
   * disclosure control; Reply/Forward stay visible because they are the two a
   * reader reaches for. The menu is a real `role="menu"`: it closes on Escape,
   * on a pointer outside it, and when focus leaves it.
   */
  const [menuOpen, setMenuOpen] = useState(false);
  const menuButtonRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const menuId = useId();
  useEffect(() => {
    setConfirmDelete(false);
    setMenuOpen(false);
  }, [message?.id]);

  /** Close the overflow menu, optionally handing the focus back to its trigger. */
  const closeMenu = useCallback((restoreFocus: boolean) => {
    setMenuOpen(false);
    if (restoreFocus) {
      menuButtonRef.current?.focus();
    }
  }, []);

  useEffect(() => {
    if (!menuOpen) {
      return;
    }
    // Escape is handled at the document so it works from anywhere inside the
    // menu, and the pointer check uses `pointerdown` (not `click`): the menu is
    // gone before the press lands outside it, so a click on another row still
    // reaches that row.
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key !== 'Escape') {
        return;
      }
      event.preventDefault();
      closeMenu(true);
    };
    const onPointerDown = (event: Event): void => {
      const target = event.target as Node | null;
      if (target === null) {
        return;
      }
      if (menuRef.current?.contains(target) === true) {
        return;
      }
      if (menuButtonRef.current?.contains(target) === true) {
        return;
      }
      closeMenu(false);
    };
    document.addEventListener('keydown', onKeyDown);
    document.addEventListener('pointerdown', onPointerDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('pointerdown', onPointerDown);
    };
  }, [closeMenu, menuOpen]);

  // Opening moves the focus into the menu, so a keyboard user lands on the
  // first action instead of tabbing through the bar again.
  useEffect(() => {
    if (!menuOpen) {
      return;
    }
    menuRef.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
  }, [menuOpen]);

  /** Arrow/Home/End move between the menu's items; Tab leaves the menu. */
  const onMenuKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>): void => {
    if (event.key === 'Tab') {
      // Focus is about to leave the menu: leaving it open would strand a panel
      // behind the focus.
      closeMenu(false);
      return;
    }
    const step = event.key === 'ArrowDown' ? 1 : event.key === 'ArrowUp' ? -1 : 0;
    if (step === 0 && event.key !== 'Home' && event.key !== 'End') {
      return;
    }
    const items = Array.from(menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? []);
    if (items.length === 0) {
      return;
    }
    event.preventDefault();
    const current = items.indexOf(document.activeElement as HTMLElement);
    let next: number;
    if (event.key === 'Home') {
      next = 0;
    } else if (event.key === 'End') {
      next = items.length - 1;
    } else {
      // No item focused yet: down starts at the top, up at the bottom.
      next = current < 0 ? (step > 0 ? 0 : items.length - 1) : (current + step + items.length) % items.length;
    }
    items[next]?.focus();
  };
  // Remote content in HTML mail is opt-in per message, and the choice resets
  // when another message is opened.
  const [remoteImages, setRemoteImages] = useState(false);
  useEffect(() => {
    setRemoteImages(false);
  }, [message?.id]);
  // The sandboxed frame reports its rendered height; sized to content (bounded)
  // so short mail does not show a tall empty panel or push actions off-screen.
  const [frameHeight, setFrameHeight] = useState<number | null>(null);
  // F2: the production policy is `script-src 'self'` plus one SHA-256 hash
  // and no `'unsafe-inline'` (Gitea #133/#160), and a `srcdoc` frame INHERITS
  // it. The hash allowlists exactly `EMAIL_FRAME_REPORTER`, the fixed
  // height/scroll reporter `buildEmailFrame` ships, so the handshake below runs
  // in production again while any sender-injected script stays blocked. If no
  // report arrives the frame keeps the `.reader__frame` CSS clamp height, the
  // fallback #86 documented as usable. Measuring the document from the parent
  // is not an option: the sandbox keeps the origin opaque (no
  // `allow-same-origin`), which is exactly what blocks `contentDocument` reads
  // on a frame that renders a stranger's HTML.
  // O1: switching the theme rebuilds the frame document (new srcDoc), which
  // resets its scroll to the top. The restore below replays the last reported
  // reading fraction, and only once a height has been reported; without the
  // script channel the reader scroll lives in the parent `.reader__scroll`,
  // which the srcDoc swap does not touch.
  // The one frame whose document may drive the layout handshake (Gitea #120).
  // Only one reader frame is mounted at a time (sent or received body), so a
  // single ref covers both.
  const frameRef = useRef<HTMLIFrameElement | null>(null);
  const frameScrollRef = useRef<number | null>(null);
  // Optimistic read-state overrides from the reader toggle: the parent
  // refresh is async, so the label flips immediately and the override clears
  // when another message opens.
  const [readOverride, setReadOverride] = useState<Record<string, boolean>>({});
  useEffect(() => {
    setReadOverride({});
  }, [message?.id]);
  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      // Gitea #120: accept the handshake only from the reader frame's own
      // document. `event.source` is set by the browser to the window that
      // posted, so it identifies the frame exactly; its origin is opaque (the
      // sandbox drops `allow-same-origin`) and therefore only ever "null",
      // which makes source identity the precise check. Without it any window
      // holding a reference to this one — a popup the sandboxed mail opened,
      // or another tab — could jitter the reader height.
      const source = frameRef.current?.contentWindow ?? null;
      if (source === null || event.source !== source) {
        return;
      }
      const data = event.data as { type?: string; value?: number } | null;
      if (
        data !== null &&
        typeof data === 'object' &&
        data.type === 'pigeon-frame-height' &&
        typeof data.value === 'number' &&
        Number.isFinite(data.value) &&
        data.value > 0
      ) {
        setFrameHeight(Math.min(1400, Math.max(240, Math.ceil(data.value))));
      }
      // F1 fix: remember the reading fraction so the theme-flip restore has
      // something to replay (the prod audit found the ref was only read).
      if (
        data !== null &&
        typeof data === 'object' &&
        data.type === 'pigeon-frame-scroll' &&
        typeof data.value === 'number' &&
        Number.isFinite(data.value)
      ) {
        frameScrollRef.current = data.value;
      }
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, []);
  useEffect(() => {
    setFrameHeight(null);
    // JD-B-002: a fresh message must not inherit the previous one's reading
    // fraction (the judge measured a mid-document jump on the next flip).
    frameScrollRef.current = null;
  }, [message?.id]);
  // O1: after the theme changes the frame document is rebuilt; restore the
  // remembered reading position once the new document reports its height.
  const schemeRef = useRef(scheme);
  useEffect(() => {
    const flipped = schemeRef.current !== scheme;
    schemeRef.current = scheme;
    if (!flipped || frameHeight === null || frameScrollRef.current === null) {
      return;
    }
    const value = frameScrollRef.current;
    // Post as soon as each frame element exists (load fires per iframe); the
    // fixed 120 ms timer left a visible jump-to-top flash during the flip.
    const post = (event: Event) => {
      const frame = event.target as HTMLIFrameElement;
      frame.contentWindow?.postMessage({ type: 'pigeon-frame-restore', value }, '*');
    };
    for (const frame of Array.from(document.querySelectorAll<HTMLIFrameElement>('iframe.reader__frame'))) {
      frame.addEventListener('load', post, { once: true });
    }
    const timer = window.setTimeout(() => {
      for (const frame of Array.from(document.querySelectorAll<HTMLIFrameElement>('iframe.reader__frame'))) {
        frame.contentWindow?.postMessage({ type: 'pigeon-frame-restore', value }, '*');
      }
    }, 120);
    return () => {
      window.clearTimeout(timer);
      for (const frame of Array.from(document.querySelectorAll<HTMLIFrameElement>('iframe.reader__frame'))) {
        frame.removeEventListener('load', post);
      }
    };
  }, [scheme, frameHeight]);
  // Sent rows arrive as lifecycle metadata (`/v1/emails`); the body lives
  // behind the message route, so the reader fetches it once per sent message.
  const [sentBody, setSentBody] = useState<MessageDetail | null>(null);
  const [sentBodyState, setSentBodyState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle');
  useEffect(() => {
    if (mode !== 'sent' || message === null) {
      setSentBody(null);
      setSentBodyState('idle');
      return;
    }
    let cancelled = false;
    setSentBodyState('loading');
    setSentBody(null);
    void fetchMessage(apiKey, message.id)
      .then((result) => {
        if (cancelled) return;
        setSentBody(result.data);
        setSentBodyState('ready');
      })
      .catch(() => {
        if (cancelled) return;
        setSentBodyState('error');
      });
    return () => {
      cancelled = true;
    };
  }, [mode, message]);

  // ←/→ walk the list the reader was opened from (older / newer); ↑/↓ belong
  // to the email body and move it only when it actually overflows. K/J stay as
  // the letter aliases production had, as long as the user is not typing
  // somewhere and no other handler took the key first.
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const readerOpen = message !== null || state === 'loading';
  useEffect(() => {
    if (onNavigate === undefined || !readerOpen || !shortcutsEnabled) {
      return;
    }
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) {
        return;
      }
      const target = event.target;
      if (target instanceof HTMLElement) {
        const tag = target.tagName;
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable) {
          return;
        }
      }
      // An open modal (compose) owns the keyboard while it is up.
      if (document.querySelector('[aria-modal="true"]') !== null) {
        return;
      }
      const older = event.key === 'ArrowLeft' || event.key === 'k' || event.key === 'K';
      const newer = event.key === 'ArrowRight' || event.key === 'j' || event.key === 'J';
      if (older && prevId !== null) {
        event.preventDefault();
        onNavigate(prevId);
        return;
      }
      if (newer && nextId !== null) {
        event.preventDefault();
        onNavigate(nextId);
        return;
      }
      if (event.key === 'ArrowUp' || event.key === 'ArrowDown') {
        // The body scrolls only when there is something to scroll: a short
        // message ignores the keys instead of swallowing them.
        const scroller = scrollRef.current;
        if (scroller === null || scroller.scrollHeight <= scroller.clientHeight + 1) {
          return;
        }
        event.preventDefault();
        scroller.scrollTop += event.key === 'ArrowDown' ? READER_SCROLL_STEP : -READER_SCROLL_STEP;
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onNavigate, readerOpen, shortcutsEnabled, prevId, nextId]);

  const effectiveMessage = useMemo(() => {
    if (message === null || message.read === undefined) return message;
    const override = readOverride[message.id];
    if (override === undefined || override === message.read) return message;
    return { ...message, read: override };
  }, [message, readOverride]);

  /* Gitea #19: the frame document is a DOMParser parse plus two full tree walks
     (dark adaptation + sanitization) and string assembly. It was rebuilt on
     every render — each reported frame height, each image load, each read-state
     toggle — so it is computed once per (html, images, scheme) change. */
  const mailHtml =
    message !== null && message.body_html !== undefined && message.body_html.trim().length > 0
      ? message.body_html
      : null;
  // The message's own language, when the sender declared one. `undefined` is
  // what keeps `buildEmailFrame`'s default for mail with no Content-Language:
  // the reader never guesses a language. It is part of the memo key because a
  // language change must rebuild the frame even when the body is unchanged.
  const mailLang = message?.lang ?? undefined;
  const mailFrame = useMemo(
    () => (mailHtml === null ? '' : buildEmailFrame(mailHtml, remoteImages, scheme, mailLang)),
    [mailHtml, remoteImages, scheme, mailLang],
  );
  const sentHtml =
    isSent &&
    sentBody !== null &&
    sentBody.body_html !== undefined &&
    sentBody.body_html.trim().length > 0
      ? sentBody.body_html
      : null;
  const sentLang = sentBody?.lang ?? undefined;
  const sentFrame = useMemo(
    () => (sentHtml === null ? '' : buildEmailFrame(sentHtml, remoteImages, scheme, sentLang)),
    [sentHtml, remoteImages, scheme, sentLang],
  );

  /* Attachment download (Gitea #27): the reader used to render the attachment
     metadata as inert spans, so a received file could not be opened at all.
     Gitea #30 adds what the opaque `await fetchAttachment(...)` lacked: a size
     warning before a large transfer, streamed progress, and a way to cancel. */
  const [downloadingAttachment, setDownloadingAttachment] = useState<string | null>(null);
  /** The row asking for confirmation before a large download (id, or null). */
  const [confirmingAttachment, setConfirmingAttachment] = useState<string | null>(null);
  const [attachmentProgress, setAttachmentProgress] = useState<AttachmentProgress | null>(null);
  const [attachmentError, setAttachmentError] = useState<string | null>(null);
  // The transfer's abort handle: the row's Cancel control aborts through it.
  // It belongs to exactly one transfer at a time — the transfer that stored it
  // is the only one allowed to release it (see `startAttachmentDownload`).
  const attachmentAbort = useRef<AbortController | null>(null);
  // The last progress update that actually reached the screen (Gitea #48): the
  // next chunk is measured against it before it is allowed to re-render.
  const lastProgressUpdate = useRef<{ at: number; received: number } | null>(null);
  // One-shot: the 100% announcement bypasses the throttle exactly once, so a
  // Content-Length that under-declares cannot turn every later chunk into a
  // bypass — the re-render storm the throttle exists to prevent.
  const completeAnnounced = useRef(false);
  // The confirm panel's primary action, and the row buttons a dismissal goes
  // back to: the panel opens with focus on it and Escape returns the focus.
  const confirmButtonRef = useRef<HTMLButtonElement | null>(null);
  const attachmentRowRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  useEffect(() => {
    // Leaving the message cancels its transfer: the bytes are for a reader the
    // user already left, and the next message must start from idle.
    attachmentAbort.current?.abort();
    attachmentAbort.current = null;
    setDownloadingAttachment(null);
    setConfirmingAttachment(null);
    setAttachmentProgress(null);
    setAttachmentError(null);
    // Closing the reader is the same cancellation, but the body above does not
    // run on unmount — only a cleanup does.
    return () => {
      attachmentAbort.current?.abort();
      attachmentAbort.current = null;
    };
  }, [message?.id]);

  useEffect(() => {
    if (confirmingAttachment === null) {
      return;
    }
    // The panel is the next thing to act on, so it takes the focus: a keyboard
    // user lands on its primary action and Escape is already inside the panel.
    confirmButtonRef.current?.focus();
  }, [confirmingAttachment]);

  const startAttachmentDownload = useCallback(
    (attachment: AttachmentMeta) => {
      if (message === null || downloadingAttachment !== null) {
        return;
      }
      const controller = new AbortController();
      attachmentAbort.current = controller;
      lastProgressUpdate.current = null;
      completeAnnounced.current = false;
      setConfirmingAttachment(null);
      setDownloadingAttachment(attachment.id);
      // The stored size is the first estimate; Content-Length corrects it once
      // the response headers arrive.
      setAttachmentProgress({
        id: attachment.id,
        received: 0,
        total: attachment.size > 0 ? attachment.size : null,
      });
      setAttachmentError(null);
      void fetchAttachment(apiKey, message.id, attachment.id, {
        signal: controller.signal,
        onProgress: (received, total) => {
          // Progress belongs to the transfer that owns the handle too: a stale
          // transfer reporting after a message switch used to overwrite the
          // live row's progress, which is what renders its Cancel control.
          if (attachmentAbort.current !== controller) {
            return;
          }
          const now = Date.now();
          // The throttle decision lives in a pure exported helper (pinned by
          // direct unit tests): the raw-byte 1% gate, the time gate, and the
          // one-shot complete bypass all come from it.
          const decision = shouldAnnounceProgress(
            lastProgressUpdate.current,
            received,
            total,
            now,
            completeAnnounced.current,
          );
          if (decision.latch) {
            completeAnnounced.current = true;
          }
          if (!decision.announce) {
            return;
          }
          lastProgressUpdate.current = { at: now, received };
          setAttachmentProgress({ id: attachment.id, received, total });
        },
      })
        .then((blob) => {
          // A transfer cancelled after its bytes arrived (a message switch) must
          // not hand the browser a file the user walked away from.
          if (controller.signal.aborted) {
            return;
          }
          downloadBlob(blob, attachment.filename);
        })
        .catch(() => {
          // A cancelled download is not a failure: no error, just back to idle.
          if (controller.signal.aborted) {
            return;
          }
          setAttachmentError(t('mail.attachmentError'));
        })
        .finally(() => {
          // Only the transfer that owns the handle releases it: a stale
          // transfer finishing after a message switch used to null the *new*
          // transfer's controller, which silently disabled its Cancel button.
          if (attachmentAbort.current !== controller) {
            return;
          }
          attachmentAbort.current = null;
          setDownloadingAttachment((current) => (current === attachment.id ? null : current));
          setAttachmentProgress((current) => (current !== null && current.id === attachment.id ? null : current));
        });
    },
    [apiKey, downloadingAttachment, message, t],
  );

  const handleAttachmentClick = useCallback(
    (attachment: AttachmentMeta) => {
      // Either branch starts something new, so the previous failure is stale:
      // "could not be downloaded" must not sit above a row that is only asking
      // for confirmation now.
      setAttachmentError(null);
      // At or above the warning size the first click only asks (Gitea #30): an
      // 84 MB transfer is not something a stray click should start. 25 MiB
      // exactly is included (Gitea #48) — "or more asks" is the safer default.
      // An unknown size (0) is never gated: it cannot be warned about.
      if (attachment.size >= ATTACHMENT_WARNING_BYTES) {
        setConfirmingAttachment(attachment.id);
        return;
      }
      startAttachmentDownload(attachment);
    },
    [startAttachmentDownload],
  );

  /** Close the size warning and hand the focus back to the row that opened it. */
  const dismissAttachmentConfirm = useCallback(() => {
    const id = confirmingAttachment;
    setConfirmingAttachment(null);
    if (id !== null) {
      // The row button outlives the panel, so it can take the focus back right
      // away: focus must not fall to the document body.
      attachmentRowRefs.current[id]?.focus();
    }
  }, [confirmingAttachment]);

  const cancelAttachmentDownload = useCallback(() => {
    attachmentAbort.current?.abort();
  }, []);

  /** Progress copy for one row, or null when it is not the active transfer. */
  const attachmentProgressLabel = (attachment: AttachmentMeta): string | null => {
    if (attachmentProgress === null || attachmentProgress.id !== attachment.id) {
      return null;
    }
    const total = attachmentProgress.total ?? (attachment.size > 0 ? attachment.size : null);
    if (total !== null && total > 0) {
      const percent = Math.min(100, Math.round((attachmentProgress.received / total) * 100));
      return t('mail.attachmentProgress', { percent });
    }
    return t('mail.attachmentProgressSize', {
      size: formatSize(attachmentProgress.received, i18n.language),
    });
  };

  const fullDate =
    message?.created_at !== undefined
      ? new Intl.DateTimeFormat(i18n.language, { dateStyle: 'long', timeStyle: 'short' }).format(
          new Date(message.created_at),
        )
      : '';

  const renderContent = (): JSX.Element => {
    if (state === 'loading') {
      return (
        <div className="reader__loading" aria-busy="true" aria-label={t('common.loading')}>
          <span className="skeleton skeleton--line skeleton--title" />
          <div className="reader__loading-meta">
            <span className="skeleton skeleton--avatar" />
            <span className="skeleton skeleton--line skeleton--short" />
          </div>
          <span className="skeleton skeleton--line" />
          <span className="skeleton skeleton--line" />
          <span className="skeleton skeleton--line skeleton--short" />
        </div>
      );
    }

    if (state === 'error' || state === 'forbidden') {
      const forbidden = state === 'forbidden';
      return (
        <div className="state-card state-card--centered" role="alert">
          <span className={`state-card__icon${forbidden ? ' state-card__icon--warn' : ''}`}>
            {forbidden ? <ShieldAlert size={24} /> : <AlertTriangle size={24} />}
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

    if (message === null) {
      return (
        <div className="state-card state-card--centered reader__empty">
          <PigeonArt size={220} />
          <h3>{t('mail.selectTitle')}</h3>
          <p>{t('mail.selectBody')}</p>
        </div>
      );
    }

    const body = bodyOf(message);
    const auth: AuthVerdict = message.auth ?? { spf: 'none', dkim: 'none', dmarc: 'none' };
    const hue = avatarHue(message.from_addr);
    // The persistent live region's content (Gitea #48): the active transfer's
    // label, or the empty string while idle. The region itself is always
    // mounted — see the attachments block below.
    const liveAttachment =
      attachmentProgress === null
        ? null
        : (message.attachments ?? []).find((attachment) => attachment.id === attachmentProgress.id) ?? null;
    const liveProgressLabel =
      liveAttachment === null ? '' : (attachmentProgressLabel(liveAttachment) ?? '');
    // Gitea #150 S4: parts the inbound size policy dropped. The count is a
    // property of the message, not an event, so the note below is a plain
    // paragraph in the reading order — no alert, no live region.
    const skippedParts = message.skipped_parts ?? 0;

    return (
      <div className="reader__document">
        <div className="reader__header">
          {demo ? (
            <span className="badge badge--demo">
              <Lock size={11} aria-hidden="true" />
              {t('app.demo')}
            </span>
          ) : null}
          {isSent && sentStatus !== undefined ? (
            <span className={`badge badge--status is-${sentStatus}`}>{t(`mail.status.${sentStatus}`)}</span>
          ) : null}
          <h1 className="reader__subject">{message.subject !== undefined ? decodeMimeWords(message.subject) : t('mail.noSubject')}</h1>

          <div className="reader__identity">
            <span className="avatar avatar--lg" style={{ '--avatar-hue': hue } as CSSProperties} aria-hidden="true">
              {initials(message.from_addr)}
            </span>
            <div className="reader__identity-text">
              <span className="reader__from">{displayName(message.from_addr)}</span>
              <span className="reader__addresses">
                <span>{emailAddress(message.from_addr)}</span>
                {message.to !== undefined && message.to.length > 0 ? (
                  <span className="reader__to">
                    {t('mail.to')} {message.to.join(', ')}
                  </span>
                ) : null}
              </span>
            </div>
            <time
              className="reader__date"
              dateTime={message.created_at}
              title={fullDate.length > 0 ? fullDate : undefined}
            >
              {fullDate}
            </time>
          </div>

          {/* Technical details (approved 04 direction): a disclosure, never a
              data dump. Only rows the payload can actually fill are rendered:
              the seal (a `sealed_body` is XChaCha20-Poly1305 ciphertext, see
              SECURITY.md) and the TLS version the message arrived over
              (`auth.tls`). `MessageDetail` carries no sender-key and no
              Message-ID, so those prototype rows are deliberately absent
              instead of being invented. */}
          {message.sealed_body !== undefined || message.auth?.tls !== undefined ? (
            <details className="reader__details">
              <summary>
                <span>{t('reader.details')}</span>
                <ChevronDown size={12} aria-hidden="true" />
              </summary>
              <dl className="reader__details-grid">
                {message.sealed_body !== undefined ? (
                  <>
                    <dt>{t('reader.sealedWith')}</dt>
                    <dd>XChaCha20-Poly1305</dd>
                  </>
                ) : null}
                {message.auth?.tls !== undefined ? (
                  <>
                    <dt>{t('reader.receivedVia')}</dt>
                    <dd>{message.auth.tls}</dd>
                  </>
                ) : null}
              </dl>
            </details>
          ) : null}

          {!isSent && message.auth !== undefined ? (
            <div className="verdicts" aria-label={t('mail.authTitle')}>
              <VerdictChip name={t('mail.spf')} value={auth.spf} />
              <VerdictChip name={t('mail.dkim')} value={auth.dkim} />
              <VerdictChip name={t('mail.dmarc')} value={auth.dmarc} />
              {auth.tls !== undefined ? (
                <span className="verdict verdict--muted" title={`${t('mail.tls')}: ${auth.tls}`}>
                  <ShieldCheck size={12} aria-hidden="true" />
                  <span className="verdict__name">{t('mail.tls')}</span>
                  <span className="verdict__value">{auth.tls}</span>
                </span>
              ) : null}
            </div>
          ) : null}
        </div>

        <div className={`reader__body${(body !== null && 'html' in body) || (isSent && sentBody !== null && sentBody.body_html !== undefined && sentBody.body_html.trim().length > 0) ? ' reader__body--html' : ''}`}>
          {isSent && sentBodyState === 'loading' ? (
            <div aria-busy="true" aria-label={t('common.loading')}>
              <span className="skeleton skeleton--line" />
              <span className="skeleton skeleton--line skeleton--short" />
              <span className="skeleton skeleton--line" />
            </div>
          ) : isSent && sentBodyState === 'error' ? (
            <p className="reader__note">{t('mail.sentBodyError')}</p>
          ) : isSent && sentBody !== null && sentBody.body_html !== undefined && sentBody.body_html.trim().length > 0 ? (
            <>
              {hasRemoteContent(sentBody.body_html) ? (
                <p className="reader__note reader__images-note">
                  <span>{remoteImages ? t('mail.remoteImagesOn') : t('mail.remoteImagesOff')}</span>
                  <button
                    type="button"
                    className="btn btn--ghost reader__images-toggle"
                    onClick={() => setRemoteImages((value) => !value)}
                  >
                    {remoteImages ? t('mail.blockImages') : t('mail.loadImages')}
                  </button>
                </p>
              ) : null}
              <iframe
                ref={frameRef}
                className="reader__frame"
                title={t('mail.messageBody')}
                sandbox={EMAIL_FRAME_SANDBOX}
                style={frameHeight !== null ? { height: `${frameHeight}px` } : undefined}
                srcDoc={sentFrame}
              />
            </>
          ) : isSent && sentBody !== null && sentBody.body_text !== undefined && sentBody.body_text.trim().length > 0 ? (
            sentBody.body_text.split(/\n{2,}/).map((paragraph, index) => (
              <TextParagraph key={index} value={paragraph} />
            ))
          ) : isSent ? (
            <p className="reader__note">{t('mail.sentBodyError')}</p>
          ) : body !== null && 'html' in body ? (
            <>
              {hasRemoteContent(body.html) ? (
                <p className="reader__note reader__images-note">
                  <span>{remoteImages ? t('mail.remoteImagesOn') : t('mail.remoteImagesOff')}</span>
                  <button
                    type="button"
                    className="btn btn--ghost reader__images-toggle"
                    onClick={() => setRemoteImages((value) => !value)}
                  >
                    {remoteImages ? t('mail.blockImages') : t('mail.loadImages')}
                  </button>
                </p>
              ) : null}
              {/* Same-origin is excluded on purpose: an email is untrusted
                  input. `allow-scripts` exists only for the hash-allowlisted
                  height reporter; the frame CSP is the second layer. */}
              <iframe
                ref={frameRef}
                className="reader__frame"
                title={t('mail.messageBody')}
                sandbox={EMAIL_FRAME_SANDBOX}
                style={frameHeight !== null ? { height: `${frameHeight}px` } : undefined}
                srcDoc={mailFrame}
              />
            </>
          ) : body !== null && 'text' in body ? (
            body.text.split(/\n{2,}/).map((paragraph, index) => (
              <TextParagraph key={index} value={paragraph} />
            ))
          ) : message.sealed_body !== undefined ? (
            <p className="reader__note">{t('mail.sealedBody')}</p>
          ) : (
            <p className="reader__note">{t('mail.noBody')}</p>
          )}
        </div>

        {/* The section opens on either signal: rows to download, or parts the
            size policy dropped. When every part was skipped there is nothing
            left to click, and silence is exactly when the user would wonder
            where the attachment went (Gitea #150 S4). */}
        {skippedParts > 0 || (message.attachments !== undefined && message.attachments.length > 0) ? (
          <div className="reader__attachments">
            <h2 className="reader__section-title">
              <Paperclip size={14} aria-hidden="true" />
              {t('mail.attachments')}
            </h2>
            {/* A skipped part never arrived, so it is not a failed download and
                must not borrow the error note's `role="alert"`. */}
            {skippedParts > 0 ? (
              <p className="reader__note">{t('mail.attachmentsSkipped', { count: skippedParts })}</p>
            ) : null}
            {attachmentError !== null ? (
              <p className="reader__note" role="alert">
                {attachmentError}
              </p>
            ) : null}
            {/* One persistent live region for the whole list (Gitea #48). It is
                mounted from the first render and only its content changes: a
                region that appears together with its text is announced
                unreliably, which is what the old span did. */}
            <p className="attachment__progress" role="status" aria-live="polite">
              {liveProgressLabel}
            </p>
            <ul className="attachment-list">
              {(message.attachments ?? []).map((attachment) => {
                const confirming = confirmingAttachment === attachment.id && downloadingAttachment === null;
                const progressLabel = attachmentProgressLabel(attachment);
                const rowLabel = t('mail.downloadAttachment', { filename: attachment.filename });
                return (
                  <li className="attachment" key={attachment.id}>
                    {/* A real button: Enter/Space download, and the row is a
                        normal tab stop (Gitea #27). Every row is disabled while
                        any download runs: the shared guard rejects a second
                        click, so a clickable-looking row would just do nothing. */}
                    <button
                      type="button"
                      className="attachment__button"
                      ref={(node) => {
                        attachmentRowRefs.current[attachment.id] = node;
                      }}
                      onClick={() => handleAttachmentClick(attachment)}
                      disabled={downloadingAttachment !== null}
                      aria-label={rowLabel}
                      title={rowLabel}
                    >
                      <span className="attachment__icon" aria-hidden="true">
                        <Paperclip size={15} />
                      </span>
                      <span className="attachment__meta">
                        <span className="attachment__name">{attachment.filename}</span>
                        <span className="attachment__size">{formatSize(attachment.size, i18n.language)}</span>
                      </span>
                    </button>
                    {/* Size warning (Gitea #30): the first click on a large
                        attachment only arms these two buttons. The panel takes
                        the focus when it opens, Escape closes it, and its
                        confirm action is named by filename so it is not a bare
                        "Download" next to the row's "Download <filename>"
                        (Gitea #48). */}
                    {confirming ? (
                      <span
                        className="attachment__actions"
                        onKeyDown={(event) => {
                          if (event.key === 'Escape') {
                            dismissAttachmentConfirm();
                          }
                        }}
                      >
                        <span className="attachment__confirm">
                          {t('mail.attachmentConfirm', {
                            size: formatSize(attachment.size, i18n.language),
                          })}
                        </span>
                        <button
                          type="button"
                          className="attachment__action"
                          ref={confirmButtonRef}
                          aria-label={t('mail.attachmentConfirmDownload', { filename: attachment.filename })}
                          onClick={() => startAttachmentDownload(attachment)}
                        >
                          {t('mail.attachmentConfirmStart')}
                        </button>
                        <button type="button" className="attachment__action" onClick={dismissAttachmentConfirm}>
                          {t('common.cancel')}
                        </button>
                      </span>
                    ) : null}
                    {/* The way out of the in-flight transfer. Its progress text
                        lives in the persistent region above the list. */}
                    {progressLabel !== null ? (
                      <span className="attachment__actions">
                        <button
                          type="button"
                          className="attachment__action"
                          aria-label={t('mail.attachmentCancelDownload', { filename: attachment.filename })}
                          onClick={cancelAttachmentDownload}
                        >
                          {t('common.cancel')}
                        </button>
                      </span>
                    ) : null}
                    {/* Preview trigger (Gitea #188, Gitea #190): offered only
                        for the types the client renders without trusting the
                        bytes, and it never opens itself — it opens the modal
                        viewer, which the attachment owns. */}
                    <AttachmentPreview
                      apiKey={apiKey}
                      messageId={message.id}
                      attachment={attachment}
                      scheme={scheme}
                    />
                  </li>
                );
              })}
            </ul>
          </div>
        ) : null}


      </div>
    );
  };

  // What the overflow menu offers for this message: each item keeps the guard
  // its old bar button had, so a read-only surface still shows no actions.
  const menuHasRead = !isSent && onMarkRead !== undefined && effectiveMessage !== null;
  const menuHasSpam = !isSent && onMove !== undefined && message !== null;
  const menuHasTrash = !isSent && onMove !== undefined && message !== null;
  const menuHasDelete = onDelete !== undefined && message !== null;
  const hasMenuActions = menuHasRead || menuHasSpam || menuHasTrash || menuHasDelete;

  return (
    <section className="reader" aria-label={readerLabel}>
      <header className="reader__bar">
        <button type="button" className="icon-btn reader__back" onClick={onBack} aria-label={t('common.back')}>
          <ChevronLeft size={19} />
        </button>
        <span className="reader__bar-spacer" />
        {onNavigate === undefined ? null : (
          <div className="reader__nav" role="group" aria-label={`${t('mail.older')} / ${t('mail.newer')}`}>
            <button
              type="button"
              className="icon-btn reader__nav-btn"
              disabled={prevId === null}
              onClick={() => {
                if (prevId !== null) {
                  onNavigate(prevId);
                }
              }}
              aria-label={`${t('mail.older')} (K / ←)`}
              title={`${t('mail.older')} (K / ←)`}
            >
              <ArrowLeft size={17} />
            </button>
            <button
              type="button"
              className="icon-btn reader__nav-btn"
              disabled={nextId === null}
              onClick={() => {
                if (nextId !== null) {
                  onNavigate(nextId);
                }
              }}
              aria-label={`${t('mail.newer')} (J / →)`}
              title={`${t('mail.newer')} (J / →)`}
            >
              <ArrowRight size={17} />
            </button>
          </div>
        )}
        <div className="reader__bar-actions">
          {!isSent ? (
            <>
              <button
                type="button"
                className="btn btn--quiet"
                onClick={() => {
                  if (message !== null) {
                    onReply(message);
                  }
                }}
                disabled={message === null}
                aria-label={t('mail.reply')}
              >
                <Reply size={15} aria-hidden="true" />
                <span>{t('mail.reply')}</span>
              </button>
              <button
                type="button"
                className="btn btn--quiet"
                onClick={() => {
                  if (message !== null) {
                    onReplyAll(message);
                  }
                }}
                disabled={message === null}
                aria-label={t('mail.replyAll')}
              >
                <ReplyAll size={15} aria-hidden="true" />
                <span>{t('mail.replyAll')}</span>
              </button>
            </>
          ) : null}
          <button
            type="button"
            className="btn btn--quiet"
            onClick={() => {
              if (message !== null) {
                onForward(message);
              }
            }}
            disabled={message === null}
            aria-label={t('mail.forward')}
          >
            <Forward size={15} aria-hidden="true" />
            <span>{t('mail.forward')}</span>
          </button>
          {/* Overflow menu (Gitea #188): every destructive or rare action lives
              behind this one disclosure. The bar keeps only Reply/Reply all/
              Forward, which is what leaves the message header its room. */}
          {hasMenuActions ? (
            <div
              className="reader__menu-wrap"
              onBlur={(event) => {
                // Focus leaving the wrapper closes the menu without pulling it
                // back: the control the user tabbed to keeps the focus.
                if (event.currentTarget.contains(event.relatedTarget as Node | null)) {
                  return;
                }
                setMenuOpen(false);
              }}
            >
              <button
                ref={menuButtonRef}
                type="button"
                className="btn btn--quiet reader__menu-trigger"
                aria-haspopup="menu"
                aria-expanded={menuOpen}
                aria-controls={menuId}
                aria-label={t('mail.moreActions')}
                title={t('mail.moreActions')}
                onClick={() => setMenuOpen((value) => !value)}
              >
                <MoreHorizontal size={15} aria-hidden="true" />
                <span className="reader__bar-label">{t('mail.moreActions')}</span>
              </button>
              {menuOpen ? (
                <div
                  id={menuId}
                  ref={menuRef}
                  className="reader__menu"
                  role="menu"
                  aria-label={t('mail.moreActions')}
                  onKeyDown={onMenuKeyDown}
                >
                  {!isSent && onMarkRead !== undefined && effectiveMessage !== null ? (
                    <button
                      type="button"
                      role="menuitem"
                      className="reader__menu-item"
                      onClick={() => {
                        onMarkRead(effectiveMessage.id, !effectiveMessage.read);
                        setReadOverride((current) => ({
                          ...current,
                          [effectiveMessage.id]: !effectiveMessage.read,
                        }));
                        closeMenu(true);
                      }}
                    >
                      {effectiveMessage.read ? (
                        <MailOpen size={15} aria-hidden="true" />
                      ) : (
                        <Mail size={15} aria-hidden="true" />
                      )}
                      <span className="reader__bar-label">
                        {effectiveMessage.read ? t('mail.markUnread') : t('mail.markRead')}
                      </span>
                    </button>
                  ) : null}
                  {!isSent && onMove !== undefined && message !== null ? (
                    <button
                      type="button"
                      role="menuitem"
                      className="reader__menu-item"
                      onClick={() => {
                        onMove(message.id, folder === 'spam' ? 'inbox' : 'spam');
                        closeMenu(true);
                      }}
                    >
                      <ShieldAlert size={15} aria-hidden="true" />
                      <span className="reader__bar-label">
                        {folder === 'spam' ? t('mail.notSpam') : t('mail.toSpam')}
                      </span>
                    </button>
                  ) : null}
                  {(menuHasRead || menuHasSpam) && (menuHasTrash || menuHasDelete) ? (
                    <span className="reader__menu-sep" role="separator" />
                  ) : null}                  {!isSent && onMove !== undefined && message !== null ? (
                    <button
                      type="button"
                      role="menuitem"
                      className="reader__menu-item"
                      onClick={() => {
                        onMove(message.id, 'trash');
                        closeMenu(true);
                      }}
                    >
                      <Trash2 size={15} aria-hidden="true" />
                      <span className="reader__bar-label">{t('mail.toTrash')}</span>
                    </button>
                  ) : null}
                  {onDelete !== undefined && message !== null ? (
                    <button
                      type="button"
                      role="menuitem"
                      className={`reader__menu-item reader__menu-item--danger reader__bar-delete${isSent && confirmDelete ? ' is-armed' : ''}`}
                      onClick={() => {
                        // Sent rows arm the confirmation first: the delete is
                        // permanent (no trash for outbound copies), so the menu
                        // stays open with the label flipped to Confirm.
                        if (isSent && !confirmDelete) {
                          setConfirmDelete(true);
                          return;
                        }
                        setConfirmDelete(false);
                        closeMenu(true);
                        onDelete(message.id);
                      }}
                    >
                      {/* X = permanent delete (Trash2 is the trash folder). */}
                      <X size={15} aria-hidden="true" />
                      <span className="reader__bar-label">
                        {isSent && confirmDelete ? t('mail.confirmDelete') : t('mail.deleteForever')}
                      </span>
                    </button>
                  ) : null}
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      </header>
      <div className="reader__scroll" ref={scrollRef}>{renderContent()}</div>
    </section>
  );
}
