import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { privacyOptOut, track } from '../src/lib/track';

const beacon = vi.fn((_url: string, _data: Blob) => true);
const fetchMock = vi.fn();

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
  document.cookie = '';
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

  it('sends nothing when Global Privacy Control is enabled', () => {
    define('globalPrivacyControl', true);
    expect(privacyOptOut()).toBe(true);
    expect(track('visit_step', { step: '1' })).toBe(false);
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
  it('posts the documented payload with sendBeacon', async () => {
    window.history.replaceState({}, '', '/join?utm_source=news&utm_medium=cta');
    expect(track('visit_step', { step: '2' })).toBe(true);
    expect(beacon).toHaveBeenCalledTimes(1);
    const [url, blob] = beacon.mock.calls[0] as [string, Blob];
    expect(url).toBe('/api/site/collect');
    const body = JSON.parse(await readBlob(blob));
    expect(blob.type).toBe('application/json');
    expect(body.event).toBe('visit_step');
    expect(body.props).toEqual({ step: '2' });
    expect(body.path).toBe('/join');
    expect(body.utm).toEqual({ source: 'news', medium: 'cta' });
    expect(body).not.toHaveProperty('ip');
    expect(body).not.toHaveProperty('ua');
  });

  it('keeps only the field name for form_error', async () => {
    track('form_error', { field: 'phone', value: '13800000000' } as never);
    const blob = beacon.mock.calls[0][1] as Blob;
    const body = JSON.parse(await readBlob(blob));
    expect(body.props).toEqual({ field: 'phone' });
    expect(JSON.stringify(body)).not.toContain('13800000000');
  });

  it('falls back to fetch with keepalive when sendBeacon returns false', () => {
    beacon.mockReturnValue(false);
    expect(track('page_view')).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/site/collect');
    expect(init.keepalive).toBe(true);
    expect(init.credentials).toBe('omit');
  });

  it('never writes a cookie', () => {
    expect(document.cookie).toBe('');
    track('cta_click', { cta: 'book-visit' });
    expect(document.cookie).toBe('');
  });
});