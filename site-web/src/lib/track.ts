export const TRACK_EVENTS = [
  'page_view',
  'cta_click',
  'visit_step',
  'join_step',
  'form_error',
] as const;

export type TrackEventName = (typeof TRACK_EVENTS)[number];
export type VisitStep = '1' | '2' | 'submit';
export type JoinStep = '1' | '2' | '3' | 'submit';
export type FormField =
  | 'name'
  | 'company'
  | 'phone'
  | 'email'
  | 'industry'
  | 'budget'
  | 'intent'
  | 'slot'
  | 'message';
export type DeviceType = 'desktop' | 'mobile' | 'tablet' | 'other';

export interface EventPropsMap {
  page_view: { path?: string };
  cta_click: { cta?: string };
  visit_step: { step: VisitStep };
  join_step: { step: JoinStep };
  form_error: { field: FormField };
}

export interface CollectPayload {
  event: TrackEventName;
  props: Record<string, string>;
  path: string;
  referrer: string;
  utm: Record<string, string>;
  device: DeviceType;
}

const COLLECT_URL = '/api/site/collect';
const CSRF_COOKIE = 'site_csrf';
const VISIT_STEPS: readonly string[] = ['1', '2', 'submit'];
const JOIN_STEPS: readonly string[] = ['1', '2', '3', 'submit'];
const FORM_FIELDS: readonly string[] = [
  'name',
  'company',
  'phone',
  'email',
  'industry',
  'budget',
  'intent',
  'slot',
  'message',
];
const UTM_KEYS = ['source', 'medium', 'campaign', 'content', 'term'] as const;
const MAX_REFERRER = 2048;
const OPT_OUT_KEY = 'site_analytics_optout';

const isTrackEvent = (value: string): value is TrackEventName =>
  (TRACK_EVENTS as readonly string[]).includes(value);

export function privacyOptOut(): boolean {
  if (typeof navigator === 'undefined' || typeof window === 'undefined') return true;
  const nav = navigator as Navigator & { globalPrivacyControl?: boolean; msDoNotTrack?: string };
  const win = window as Window & { doNotTrack?: string };
  return (
    nav.doNotTrack === '1' ||
    win.doNotTrack === '1' ||
    nav.msDoNotTrack === '1' ||
    nav.globalPrivacyControl === true
  );
}

export function shouldCollect(): boolean {
  if (privacyOptOut()) return false;
  try {
    return window.localStorage.getItem(OPT_OUT_KEY) !== '1';
  } catch {
    return false;
  }
}

function detectDevice(): DeviceType {
  const ua = navigator.userAgent;
  if (/iPad|Tablet/i.test(ua)) return 'tablet';
  if (/Mobi|Android|iPhone/i.test(ua)) return 'mobile';
  if (typeof window.matchMedia === 'function' && window.matchMedia('(pointer: coarse)').matches) {
    return 'mobile';
  }
  return 'desktop';
}

function collectUtm(): Record<string, string> {
  const params = new URLSearchParams(window.location.search);
  const utm: Record<string, string> = {};
  for (const key of UTM_KEYS) {
    const value = params.get('utm_' + key);
    if (value) utm[key] = value.slice(0, 128);
  }
  return utm;
}

function cleanProps<E extends TrackEventName>(
  event: E,
  props?: EventPropsMap[E],
): Record<string, string> {
  const values = (props || {}) as Record<string, unknown>;
  if (event === 'cta_click') {
    const cta = String(values.cta ?? '').trim().slice(0, 64);
    return cta ? { cta } : {};
  }
  if (event === 'visit_step') return { step: String(values.step) };
  if (event === 'join_step') return { step: String(values.step) };
  if (event === 'form_error') return { field: String(values.field) };
  return {};
}

function validProps<E extends TrackEventName>(event: E, props?: EventPropsMap[E]): boolean {
  const values = (props || {}) as Record<string, unknown>;
  if (event === 'visit_step') return VISIT_STEPS.includes(String(values.step));
  if (event === 'join_step') return JOIN_STEPS.includes(String(values.step));
  if (event === 'form_error') return FORM_FIELDS.includes(String(values.field));
  return true;
}

function send(payload: CollectPayload): boolean {
  if (!shouldCollect()) return false;
  const body = JSON.stringify(payload);
  const token = csrfToken();
  try {
    void fetch(COLLECT_URL, {
      method: 'POST',
      body,
      headers: { 'Content-Type': 'text/plain', 'X-CSRF-Token': token },
      keepalive: true,
      credentials: 'same-origin',
    });
    return true;
  } catch {
    // Fall through to the beacon fallback; same-origin fetch normally succeeds.
  }
  try {
    const blob = new Blob([body], { type: 'text/plain' });
    if (typeof navigator.sendBeacon === 'function' && navigator.sendBeacon(COLLECT_URL, blob)) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

function csrfToken(): string {
  const existing = document.cookie
    .split('; ')
    .find((row) => row.startsWith(CSRF_COOKIE + '='));
  const value = existing ? existing.slice(CSRF_COOKIE.length + 1) : '';
  if (/^[0-9a-f]{64}$/.test(value)) return value;
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const token = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const secure = window.location.protocol === 'https:' ? '; Secure' : '';
  document.cookie = `${CSRF_COOKIE}=${token}; Path=/; SameSite=Strict; Max-Age=86400${secure}`;
  return token;
}

export function track<E extends TrackEventName>(event: E, props?: EventPropsMap[E]): boolean {
  if (!isTrackEvent(event)) return false;
  if (!shouldCollect()) return false;
  if (!validProps(event, props)) return false;
  const payload: CollectPayload = {
    event,
    props: cleanProps(event, props),
    path: window.location.pathname.slice(0, 512) || '/',
    referrer: document.referrer.slice(0, MAX_REFERRER),
    utm: collectUtm(),
    device: detectDevice(),
  };
  return send(payload);
}
