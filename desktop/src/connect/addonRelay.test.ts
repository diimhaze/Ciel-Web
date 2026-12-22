import { expect, it, vi } from 'vitest';
import type { ConnectSnapshot, SessionMessage } from '@ciel/shared/connect';
import { AddonRelay, matchesAddonRelayUrl } from './addonRelay';

it('limits relays to HTTPS addon endpoints and preserves source query credentials', () => {
  const base = 'https://example.com/addon?token=secret';
  expect(matchesAddonRelayUrl('https://example.com/addon/stream/a%2Fb?token=secret&quality=high', base)).toBe(true);
  for (const url of ['https://evil.example/addon/search?token=secret', 'https://example.com/addon/admin?token=secret',
    'https://example.com/addon/search', 'http://example.com/addon/search?token=secret']) {
    expect(matchesAddonRelayUrl(url, base)).toBe(false);
  }
  expect(matchesAddonRelayUrl('https://signature.ciel.party/v1/signatures?artist=A', 'https://signature.ciel.party')).toBe(true);
});

it('accepts responses only from the connected phone selected for the request', async () => {
  const send = vi.fn((_id: string, _message: SessionMessage) => true);
  const snapshot = () => ({ devices: [{ id: 'phone', connected: true, addonRelayVersion: 1,
    addons: [{ url: 'https://example.com', name: 'Example', relayEnabled: true }] }] }) as ConnectSnapshot;
  const relay = new AddonRelay({ snapshot, send });
  const result = relay.request('https://example.com/search?q=test');
  const request = send.mock.calls[0]![1];
  if (request.t !== 'addonRelayRequest') throw new Error('Missing request');
  const response = { t: 'addonRelayResponse' as const, id: request.id, status: 200, body: '{}' };
  relay.receive('other', response);
  relay.receive('phone', response);
  await expect(result).resolves.toEqual(response);
  await expect(relay.request('https://other.example/search')).resolves.toBeNull();
});

it('does not relay disabled sources or to older phones', async () => {
  const send = vi.fn();
  const snapshot = () => ({ devices: [{ id: 'phone', connected: true, addonRelayVersion: 1,
    addons: [{ url: 'https://example.com', name: 'Example', relayEnabled: false }] },
    { id: 'old', connected: true, addons: [{ url: 'https://example.com', name: 'Example', relayEnabled: true }] }] }) as ConnectSnapshot;
  await expect(new AddonRelay({ snapshot, send }).request('https://example.com/search?q=test')).resolves.toBeNull();
  expect(send).not.toHaveBeenCalled();
});

it('tries another authorized phone when the first relay cannot serve a search', async () => {
  const send = vi.fn((peer: string, message: SessionMessage) => {
    if (message.t !== 'addonRelayRequest') return false;
    queueMicrotask(() => relay.receive(peer, {
      t: 'addonRelayResponse', id: message.id, status: peer === 'first' ? 503 : 200,
      body: peer === 'first' ? '' : '{"tracks":[{"id":"1","title":"Yellow"}]}',
    }));
    return true;
  });
  const addon = { url: 'https://example.com', name: 'Example', relayEnabled: true };
  const snapshot = () => ({ devices: ['first', 'second'].map((id) => ({
    id, connected: true, addonRelayVersion: 1, addons: [addon],
  })) }) as ConnectSnapshot;
  const relay = new AddonRelay({ snapshot, send });
  await expect(relay.request('https://example.com/search?q=Yellow')).resolves.toMatchObject({
    status: 200, body: '{"tracks":[{"id":"1","title":"Yellow"}]}',
  });
});


it('cancels an in-flight phone relay when the addon request is aborted', async () => {
  const send = vi.fn((_peer: string, _message: SessionMessage) => true);
  const snapshot = () => ({ devices: [{ id: 'phone', connected: true, addonRelayVersion: 1,
    addons: [{ url: 'https://example.com', name: 'Example', relayEnabled: true }] }] }) as ConnectSnapshot;
  const relay = new AddonRelay({ snapshot, send });
  const controller = new AbortController();
  const pending = relay.request('https://example.com/search?q=test', controller.signal);
  expect(send).toHaveBeenCalledOnce();
  controller.abort();
  await expect(pending).resolves.toBeNull();
  const request = send.mock.calls[0]![1];
  if (request.t !== 'addonRelayRequest') throw new Error('Missing request');
  relay.receive('phone', { t: 'addonRelayResponse', id: request.id, status: 200, body: '{}' });
  expect(relay['pending'].size).toBe(0);
});
