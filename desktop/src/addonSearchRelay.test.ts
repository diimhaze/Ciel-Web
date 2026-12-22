import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it, vi } from 'vitest';
import type { BridgeRequest } from '@ciel/shared/bridge';

const mocks = vi.hoisted(() => ({ dir: '', fetch: vi.fn(), relay: vi.fn() }));
vi.mock('electron', () => ({
  app: { getPath: () => mocks.dir, getVersion: () => 'test' },
  net: { fetch: mocks.fetch }, protocol: { handle: vi.fn() },
  safeStorage: { isEncryptionAvailable: () => true, getSelectedStorageBackend: () => 'keychain',
    encryptString: (s: string) => Buffer.from(s), decryptString: (b: Buffer) => b.toString() },
}));
vi.mock('./connect/addonRelay', () => ({ requestPhoneAddon: mocks.relay }));

it('uses the connected phone when the desktop verification service is unavailable', async () => {
  mocks.dir = mkdtempSync(join(tmpdir(), 'ciel-search-relay-'));
  vi.stubGlobal('__PAIR_AUTH_URL__', 'https://addon-auth.ciel.party');
  vi.stubEnv('CIEL_ADDON_PAIR_CODE', 'A'.repeat(25));
  mocks.fetch.mockRejectedValue(new Error('verification offline'));
  mocks.relay.mockResolvedValue({ status: 200, body: '{"tracks":[{"id":"1","title":"Song"}]}', contentType: 'application/json' });
  try {
    const { handleAddonRequest } = await import('./addons');
    const response = await handleAddonRequest({ id: 'test', method: 'addon.fetch',
      params: { url: 'https://hires.ciel.party/search?q=music', auth: true } } as BridgeRequest);
    expect(response).toMatchObject({ ok: true, result: { status: 200, authed: true } });
    expect(mocks.relay).toHaveBeenCalledWith('https://hires.ciel.party/search?q=music', expect.any(AbortSignal));
    const health = await handleAddonRequest({ id: 'health', method: 'addon.checkAuth',
      params: { url: 'https://hires.ciel.party' } } as BridgeRequest);
    expect(health).toMatchObject({ ok: true, result: { verified: true } });
    expect(mocks.relay).toHaveBeenCalledWith('https://hires.ciel.party/manifest.json');
  } finally { vi.unstubAllGlobals(); vi.unstubAllEnvs(); rmSync(mocks.dir, { recursive: true, force: true }); }
});
