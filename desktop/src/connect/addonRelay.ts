import { randomUUID } from 'node:crypto';
import type { AddonRelayResponse, AddonEnrollRequest, AddonEnrollResponse, ConnectSnapshot, SessionMessage } from '@ciel/shared/connect';

/** Only ask a connected phone for endpoints belonging to an addon it advertised. */
export function matchesAddonRelayUrl(raw: string, base: string): boolean {
  try {
    const url = new URL(raw), root = new URL(base);
    if (url.protocol !== 'https:' || url.origin !== root.origin || url.username || url.password) return false;
    for (const [key, value] of root.searchParams) if (url.searchParams.getAll(key).filter((v) => v === value).length === 0) return false;
    const prefix = root.pathname.replace(/\/+$/, '');
    if (url.hostname === 'signature.ciel.party' && !prefix) return ['/v1/health', '/v1/signatures'].includes(url.pathname);
    if (!url.pathname.startsWith(`${prefix}/`)) return false;
    return /^(?:manifest\.json|search|stream\/[^/]+)$/.test(url.pathname.slice(prefix.length + 1));
  } catch { return false; }
}

type Transport = { snapshot(): ConnectSnapshot; send(id: string, message: SessionMessage): boolean };

export class AddonRelay {
  private pending = new Map<string, { peer: string; finish: (response: AddonRelayResponse | null) => void }>();
  constructor(private readonly transport: Transport) {}

  async request(url: string, signal?: AbortSignal): Promise<AddonRelayResponse | null> {
    const peers = this.transport.snapshot().devices.filter((device) => device.connected && (device.addonRelayVersion ?? 0) >= 1 && (
      device.addons?.some((addon) => addon.kind !== 'module' && addon.relayEnabled === true && matchesAddonRelayUrl(url, addon.url)) ||
      matchesAddonRelayUrl(url, 'https://signature.ciel.party')
    ));
    const deadline = Date.now() + 45000;
    let last: AddonRelayResponse | null = null;
    for (const peer of peers) {
      if (signal?.aborted) return null;
      const remaining = deadline - Date.now();
      if (remaining <= 0 || this.pending.size >= 32) break;
      const answer = await this.requestPeer(peer.id, url, Math.min(remaining, peers.length > 1 ? 20000 : 45000), signal);
      if (answer) {
        last = answer;
        if (answer.status < 400 || (answer.status !== 401 && answer.status !== 403 && answer.status !== 429 && answer.status < 500)) return answer;
      }
    }
    return last;
  }

  private requestPeer(peer: string, url: string, timeout: number, signal?: AbortSignal): Promise<AddonRelayResponse | null> {
    const id = randomUUID();
    return new Promise((resolve) => {
      const finish = (response: AddonRelayResponse | null) => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', aborted);
        this.pending.delete(id);
        resolve(response);
      };
      const aborted = () => finish(null);
      const timer = setTimeout(() => finish(null), timeout);
      signal?.addEventListener('abort', aborted, { once: true });
      if (signal?.aborted) { finish(null); return; }
      this.pending.set(id, { peer, finish });
      if (!this.transport.send(peer, { t: 'addonRelayRequest', id, url })) finish(null);
    });
  }

  receive(peer: string, response: AddonRelayResponse): void {
    const pending = this.pending.get(response.id);
    if (!pending || pending.peer !== peer) return;
    if (!Number.isInteger(response.status) || response.status < 100 || response.status > 599 ||
      typeof response.body !== 'string' || response.body.length > 4_000_000) return pending.finish(null);
    pending.finish(response);
  }

  cancelDisconnected(): void {
    const connected = new Set(this.transport.snapshot().devices.filter((d) => d.connected).map((d) => d.id));
    for (const pending of this.pending.values()) if (!connected.has(pending.peer)) pending.finish(null);
  }

  private enrollments = new Map<string, { peer: string; finish: (response: AddonEnrollResponse | null) => void }>();

  enroll(peer: string, request: AddonEnrollRequest): Promise<AddonEnrollResponse | null> {
    const device = this.transport.snapshot().devices.find(d => d.id === peer);
    if (!device?.paired || !device.connected || (device.addonRelayVersion ?? 0) < 2) return Promise.resolve(null);
    return new Promise(resolve => {
      const finish = (response: AddonEnrollResponse | null) => {
        clearTimeout(timer);
        this.enrollments.delete(request.id);
        resolve(response);
      };
      const timer = setTimeout(() => finish(null), 30000);
      this.enrollments.set(request.id, { peer, finish });
      if (!this.transport.send(peer, request)) finish(null);
    });
  }

  receiveEnrollment(peer: string, response: AddonEnrollResponse): void {
    const pending = this.enrollments.get(response.id);
    if (pending?.peer === peer) pending.finish(response);
  }
}

let relay: AddonRelay | null = null;
export function setAddonRelay(value: AddonRelay): void { relay = value; }
export function requestPhoneAddon(url: string, signal?: AbortSignal): Promise<AddonRelayResponse | null> {
  return relay?.request(url, signal) ?? Promise.resolve(null);
}
export function receivePhoneAddon(peer: string, response: AddonRelayResponse): void { relay?.receive(peer, response); }
export function cancelDisconnectedAddons(): void { relay?.cancelDisconnected(); }
export function enrollPhoneAddon(peer: string, request: AddonEnrollRequest): Promise<AddonEnrollResponse | null> {
  return relay?.enroll(peer, request) ?? Promise.resolve(null);
}
export function receivePhoneEnrollment(peer: string, response: AddonEnrollResponse): void { relay?.receiveEnrollment(peer, response); }
