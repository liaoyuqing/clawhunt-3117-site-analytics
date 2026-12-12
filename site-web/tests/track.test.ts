import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { privacyOptOut, shouldCollect, track } from '../src/lib/track';

const beacon = vi.fn((_url: string, _data: Blob) => true);
const fetchMock = vi.fn();
const memory = new Map<string, string>();
const storage = {
  getItem: (key: string) => memory.get(key) ?? null,
  setItem: (key: string, value: string) => { memory.set(key, String(value)); },
  removeItem: (key: string) => { memory.delete(key); },
  clear: () => { memory.clear(); },
};

function readBlob(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

function define(name: string, value: unknown): void {
  Object.defineProperty(navigator, name, { value, configurable: true, writable: true });
}

beforeEach(() => {
  beacon.mockReset();
  beacon.mockReturnValue(true);
  fetchMock.mockReset();
  define('sendBeacon', beacon);
  define('doNotTrack', undefined);
  define('msDoNotTrack', undefined);
  define('globalPrivacyControl', false);
  Object.defineProperty(window, 'doNotTrack', { value: undefined, configurable: true });
  vi.stubGlobal('fetch', fetchMock);
  window.history.replaceState({}, '', '/');
  document.cookie = 'site_csrf=; Max-Age=0; Path=/';
  Object.defineProperty(window, 'localStorage', { value: storage, configurable: true });
  window.localStorage.clear();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('privacy signals', () => {
  it('sends nothing when navigator.doNotTrack is 1', () => {
    define('doNotTrack', '1');
    expect(privacyOptOut()).toBe(true);
    expect(track('page_view')).toBe(false);
    expect(beacon).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('sends nothing when window.doNotTrack is 1', () => {
    Object.defineProperty(window, 'doNotTrack', { value: '1', configurable: true });
    expect(privacyOptOut()).toBe(true);
    expect(track('page_view')).toBe(false);
    expect(beacon).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('sends nothing when navigator.msDoNotTrack is 1', () => {
    define('msDoNotTrack', '1');
    expect(privacyOptOut()).toBe(true);
    expect(track('page_view')).toBe(false);
    expect(beacon).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('does not collect when Global Privacy Control is on', () => {
    define('globalPrivacyControl', true);
    expect(privacyOptOut()).toBe(true);
    expect(shouldCollect()).toBe(false);
    expect(track('visit_step', { step: '1' })).toBe(false);
    expect(beacon).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('sends nothing when the site opt-out flag is set', () => {
    window.localStorage.setItem('site_analytics_optout', '1');
    expect(shouldCollect()).toBe(false);
    expect(track('page_view')).toBe(false);
    expect(beacon).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('whitelist', () => {
  it('drops events outside the whitelist before any network call', () => {
    expect(track('purchase' as never, {} as never)).toBe(false);
    expect(beacon).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('drops an invalid step value', () => {
    expect(track('visit_step', { step: '9' as never })).toBe(false);
    expect(track('join_step', { step: '4' as never })).toBe(false);
    expect(beacon).not.toHaveBeenCalled();
  });
});

describe('payload', () => {
  it('uses navigator.sendBeacon as primary transport', () => {
    expect(track('page_view')).toBe(true);
    expect(beacon).toHaveBeenCalledTimes(1);
    expect(fetchMock).not.toHaveBeenCalled();
    const [url, blob] = beacon.mock.calls[0] as [string, Blob];
    expect(url).toBe('/api/site/collect');
    expect(blob.type.toLowerCase()).toBe('text/plain;charset=utf-8');
  });

  it('posts the documented payload through sendBeacon', async () => {
    window.history.replaceState({}, '', '/join?utm_source=news&utm_medium=cta');
    expect(track('visit_step', { step: '2' })).toBe(true);
    const [, blob] = beacon.mock.calls[0] as [string, Blob];
    const body = JSON.parse(await readBlob(blob));
    expect(body.event).toBe('visit_step');
    expect(body.props).toEqual({ step: '2' });
    expect(body.path).toBe('/join');
    expect(body.utm).toEqual({ source: 'news', medium: 'cta' });
    expect(body).not.toHaveProperty('ip');
    expect(body).not.toHaveProperty('ua');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('keeps only the field name for form_error', async () => {
    track('form_error', { field: 'phone', value: '13800000000' } as never);
    const [, blob] = beacon.mock.calls[0] as [string, Blob];
    const body = JSON.parse(await readBlob(blob));
    expect(body.props).toEqual({ field: 'phone' });
    expect(JSON.stringify(body)).not.toContain('13800000000');
  });

  it('falls back to fetch when sendBeacon returns false', () => {
    beacon.mockReturnValue(false);
    expect(track('page_view')).toBe(true);
    expect(beacon).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/site/collect');
    expect(init.keepalive).toBe(true);
    expect(init.headers).toMatchObject({ 'Content-Type': 'text/plain;charset=UTF-8' });
    expect(JSON.parse(String(init.body)).event).toBe('page_view');
  });

  it('sends nothing when shouldCollect is false', () => {
    window.localStorage.setItem('site_analytics_optout', '1');
    expect(track('page_view')).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(beacon).not.toHaveBeenCalled();
  });

  it('checks shouldCollect before any network call', () => {
    define('doNotTrack', '1');
    let networkTouched = false;
    fetchMock.mockImplementation(() => { networkTouched = true; return Promise.resolve(); });
    beacon.mockImplementation(() => { networkTouched = true; return true; });
    expect(track('page_view')).toBe(false);
    expect(networkTouched).toBe(false);
  });

  it('sends nothing when DNT is on and sendBeacon is unavailable', () => {
    define('doNotTrack', '1');
    define('sendBeacon', undefined);
    expect(track('page_view')).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('sends nothing when GPC is on and sendBeacon is unavailable', () => {
    define('globalPrivacyControl', true);
    define('sendBeacon', undefined);
    expect(track('page_view')).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('writes no cookie at all', () => {
    expect(document.cookie).toBe('');
    track('cta_click', { cta: 'book-visit' });
    expect(document.cookie).toBe('');
  });
});
