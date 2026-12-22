import { app, net, protocol, safeStorage, type CustomScheme } from 'electron';
import crypto, { type KeyObject } from 'node:crypto';
import { enrollPhoneAddon, requestPhoneAddon } from './connect/addonRelay';
import { searchSaavn, streamSaavn } from './jiosaavn';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import {
  errorResponse,
  okResponse,
  type AddonAuthState,
  type AddonFetchParams,
  type AddonFetchResult,
  type BridgeErrorCode,
  type BridgeRequest,
  type BridgeResponse,
} from '@ciel/shared/bridge';

/**
 * Addons on the desktop app (AddonClient.kt and AddonAuth.kt on Android).
 *
 * The page decides what to ask an addon; the requests themselves are made
 * here, for three reasons:
 *
 * - **CORS.** Addons answer the Android app, which sends no Origin. Many don't
 *   allow cross-site requests at all, and none allows the auth headers.
 * - **Credentials stay here.** Addon auth's token and its key never reach the
 *   page, as the extension keeps cookies (bridge protocol).
 * - **Media hosts refuse an Origin.** Tidal's CDN answers 403 to any request
 *   carrying one, so audio is fetched through `ciel-media://`, below.
 */

// ---- Auth service ----------------------------------------------------------------

/** The pairing service, overridable for staging deployments. */
declare const __PAIR_AUTH_URL__: string;
const AUTH_URL = (process.env.CIEL_PAIR_AUTH_URL || __PAIR_AUTH_URL__).trim().replace(/\/+$/, '');

const TOKEN_HEADER = 'X-Ciel-Token';
const PROOF_HEADER = 'X-Ciel-Proof';
const PROOF_CONTEXT = 'ciel-addon-proof/v1';

/** Refreshed this long before expiry, so a request never carries a token about to lapse. */
const REFRESH_BEFORE_MS = 5 * 60_000;
/** One proof covers a burst of requests to the same host; addons accept one for 120 s. */
const PROOF_REUSE_MS = 30_000;
/** After the service says no. Asking sooner gets the same answer. */
const REFUSED_BACKOFF_MS = 15 * 60_000;
/** After a network failure or a busy service. */
const TRANSIENT_BACKOFF_MS = 30_000;

/** A refusal the page shows as a broken addon (`unauthenticated`) or an outage (`network`). */
class AddonError extends Error {
  constructor(
    message: string,
    readonly code: BridgeErrorCode,
  ) {
    super(message);
  }
}

class AttestRefused extends Error {
  constructor(
    message: string,
    readonly backoffMs = REFUSED_BACKOFF_MS,
  ) {
    super(message);
  }
}

interface Session {
  token: string;
  expiresAtMs: number;
  key: KeyObject;
  tokenHash: string;
}

interface Refusal {
  message: string;
  untilMs: number;
  transient: boolean;
}

const b64url = (bytes: Buffer | Uint8Array) => Buffer.from(bytes).toString('base64url');
const sha256 = (text: string) => crypto.createHash('sha256').update(text).digest();

// ---- What's kept on disk ------------------------------------------------------------

/** A string encrypted with the OS keychain when it has one (DPAPI, Keychain, libsecret), else as is. */
interface Sealed {
  sealed: boolean;
  data: string;
}

interface Stored {
  sources?: Sealed;
  presetsMigrated?: boolean;
  presetsMigratedV2?: boolean;
  pairedKey?: Sealed;
  session?: { token: string; expiresAt: number; key: Sealed };
  clockOffset?: number;
}

function seal(text: string): Sealed {
  if (safeStorage.isEncryptionAvailable()) return { sealed: true, data: safeStorage.encryptString(text).toString('base64') };
  return { sealed: false, data: text };
}

function unseal(value: Sealed | undefined): string | null {
  if (!value) return null;
  try {
    return value.sealed ? safeStorage.decryptString(Buffer.from(value.data, 'base64')) : value.data;
  } catch {
    return null;
  }
}

let stored: Stored | null = null;
const storeFile = () => join(app.getPath('userData'), 'ciel-addons.json');

function readStore(): Stored {
  if (stored) return stored;
  try {
    stored = JSON.parse(readFileSync(storeFile(), 'utf8')) as Stored;
  } catch {
    stored = {};
  }
  return stored;
}

function writeStore(change: Partial<Stored>): void {
  stored = { ...readStore(), ...change };
  for (const key of Object.keys(change) as (keyof Stored)[]) if (change[key] === undefined) delete stored[key];
  const file = storeFile();
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(`${file}.tmp`, JSON.stringify(stored), { mode: 0o600 });
  renameSync(`${file}.tmp`, file);
}

// ---- Addon auth ------------------------------------------------------------------

let session: Session | null = null;
let refusal: Refusal | null = null;
let clockOffsetMs = 0;
let attesting: Promise<Session> | null = null;
let pendingPairCode: string | null = null;
let enrolling: Promise<void> | null = null;
const enrollmentAttempts = new Map<string, number>();
const proofs = new Map<string, { madeAt: number; header: string }>();

/** A paired phone approves a separate desktop key. Its hardware key never leaves Android. */
export function enrollFromPhone(peer: string): Promise<void> {
  if (readStore().pairedKey?.sealed || !safeStorage.isEncryptionAvailable() ||
    (process.platform === 'linux' && safeStorage.getSelectedStorageBackend() === 'basic_text')) return Promise.resolve();
  if (enrolling) return enrolling;
  if (Date.now() - (enrollmentAttempts.get(peer) ?? 0) < 30000) return Promise.resolve();
  enrollmentAttempts.set(peer, Date.now());
  enrolling = (async () => {
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const { kty, crv, x, y } = crypto.createPublicKey(privateKey).export({ format: 'jwk' });
    if (!kty || !crv || !x || !y) return;
    const publicKey = { kty, crv, x, y };
    const started = Date.now();
    const challenge = await service('/v1/challenge') as { challenge: string; serverTime: number };
    const offset = challenge.serverTime - (started + Date.now()) / 2;
    const signature = b64url(crypto.sign('sha256', Buffer.from('ciel-pair-session/v1\n' + challenge.challenge),
      { key: privateKey, dsaEncoding: 'ieee-p1363' }));
    const childId = b64url(sha256(JSON.stringify(publicKey)));
    const answer = await enrollPhoneAddon(peer, { t: 'addonEnrollRequest', id: crypto.randomUUID(),
      challenge: challenge.challenge, publicKey, signature, childId });
    if (!answer?.token || !answer.expiresAt || answer.expiresAt <= Date.now() || readStore().pairedKey?.sealed || pendingPairCode) return;
    const claims = JSON.parse(Buffer.from(answer.token.split('.')[1] ?? '', 'base64url').toString('utf8')) as
      { sub?: string; cnf?: { jwk?: typeof publicKey } };
    if (claims.sub !== childId || JSON.stringify(claims.cnf?.jwk) !== JSON.stringify(publicKey)) return;
    clockOffsetMs = offset;
    session = { token: answer.token, expiresAtMs: answer.expiresAt, key: privateKey, tokenHash: b64url(sha256(answer.token)) };
    refusal = null;
    proofs.clear();
    writeStore({ pairedKey: seal(privateKey.export({ type: 'pkcs8', format: 'pem' }) as string),
      session: { token: session.token, expiresAt: session.expiresAtMs, key: seal(privateKey.export({ type: 'pkcs8', format: 'pem' }) as string) },
      clockOffset: clockOffsetMs });
  })().catch(() => { /* A later connection can retry enrollment. */ }).finally(() => { enrolling = null; });
  return enrolling;
}

/** Restores the last token, so a restart doesn't cost a fresh check-in. */
function restoreSession(): void {
  const saved = readStore();
  clockOffsetMs = saved.clockOffset ?? 0;
  const pem = unseal(saved.session?.key);
  if (!saved.session || !pem || saved.session.expiresAt <= Date.now()) return;
  try {
    session = {
      token: saved.session.token,
      expiresAtMs: saved.session.expiresAt,
      key: crypto.createPrivateKey(pem),
      tokenHash: b64url(sha256(saved.session.token)),
    };
  } catch {
    session = null;
  }
}

function usable(s: Session | null, rejectedToken: string | null): Session | null {
  return s && s.token !== rejectedToken && s.expiresAtMs - REFRESH_BEFORE_MS > Date.now() ? s : null;
}

function standingRefusal(): Refusal | null {
  return refusal && refusal.untilMs > Date.now() ? refusal : null;
}

function raise(r: Refusal): never {
  throw new AddonError(r.message, r.transient ? 'network' : 'unauthenticated');
}

async function currentSession(rejectedToken: string | null): Promise<Session> {
  const held = usable(session, rejectedToken);
  if (held) return held;
  // One check-in at a time: a burst of requests waits for the same one.
  attesting ??= (async () => {
    try {
      const again = usable(session, rejectedToken);
      if (again) return again;
      const standing = standingRefusal();
      if (standing) raise(standing);
      let fresh: Session;
      try {
        fresh = await attest();
      } catch (error) {
        if (error instanceof AttestRefused) {
          console.warn(`Ciel: addon auth: ${error.message}`);
          refusal = { message: error.message, untilMs: Date.now() + error.backoffMs, transient: false };
        } else {
          console.warn('Ciel: addon auth: the verification service didn’t answer', error);
          refusal = {
            message: 'Couldn’t reach Ciel’s addon verification service',
            untilMs: Date.now() + TRANSIENT_BACKOFF_MS,
            transient: true,
          };
        }
        raise(refusal);
      }
      refusal = null;
      session = fresh;
      proofs.clear();
      writeStore({
        session: { token: fresh.token, expiresAt: fresh.expiresAtMs, key: seal(fresh.key.export({ type: 'pkcs8', format: 'pem' }) as string) },
        clockOffset: clockOffsetMs,
      });
      return fresh;
    } finally {
      attesting = null;
    }
  })();
  return attesting;
}

/** One call to the auth service. Its refusals are AttestRefused; anything else is transient. */
async function service(path: string, init?: RequestInit): Promise<unknown> {
  if (!AUTH_URL) throw new AttestRefused('This build of Ciel has no addon verification service configured');
  const response = await net.fetch(`${AUTH_URL}${path}`, {
    ...init,
    headers: { Accept: 'application/json', ...(init?.body ? { 'Content-Type': 'application/json' } : {}) },
    credentials: 'omit',
    signal: AbortSignal.timeout(20_000),
  });
  const text = await response.text();
  if (response.ok) return JSON.parse(text) as unknown;
  if (response.status === 429 || response.status >= 500) throw new Error(`auth service HTTP ${response.status}`);
  let error: { error?: string; message?: string } = {};
  try {
    error = JSON.parse(text) as typeof error;
  } catch {
    // Not JSON: the status says enough.
  }
  if (response.status === 404) {
    throw new AttestRefused('Ciel’s addon verification service doesn’t support the desktop app yet');
  }
  throw new AttestRefused(
    `Ciel couldn’t verify this computer: ${error.message || `HTTP ${response.status}`}`,
    error.error === 'outdated_app' ? TRANSIENT_BACKOFF_MS : REFUSED_BACKOFF_MS,
  );
}

/** Pair once with a code, then refresh using the key held in the OS keychain. */
async function attest(): Promise<Session> {
  const saved = readStore().pairedKey;
  let pem = unseal(saved);
  const paired = !!(saved?.sealed && pem && !pendingPairCode);
  if (!paired) {
    if (!safeStorage.isEncryptionAvailable() || (process.platform === 'linux' && safeStorage.getSelectedStorageBackend() === 'basic_text')) {
      throw new AttestRefused('Connect an authorized Ciel phone to use protected addons');
    }
    const code = (pendingPairCode || process.env.CIEL_ADDON_PAIR_CODE || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (code.length !== 25) throw new AttestRefused('Connect an authorized Ciel phone to use protected addons');
    pem = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({type:'pkcs8',format:'pem'}) as string;
  }
  const key = crypto.createPrivateKey(pem!);
  const {kty,crv,x,y} = crypto.createPublicKey(key).export({format:'jwk'});
  const started = Date.now();
  const challenge = await service('/v1/challenge') as {challenge:string;serverTime:number};
  clockOffsetMs = challenge.serverTime - (started + Date.now()) / 2;
  const signature = crypto.sign('sha256', Buffer.from('ciel-pair-session/v1\n'+challenge.challenge),
    {key,dsaEncoding:'ieee-p1363'});
  let answer: {token:string;expiresAt:number};
  try {
    answer = await service(paired ? '/v1/session' : '/v1/pair', {
      method:'POST',
      body:JSON.stringify({challenge:challenge.challenge,publicKey:{kty,crv,x,y},signature:b64url(signature),
        ...(!paired ? {code:(pendingPairCode || process.env.CIEL_ADDON_PAIR_CODE || '').toUpperCase().replace(/[^A-Z0-9]/g, '')} : {})}),
    }) as typeof answer;
  } catch (error) {
    if (paired && error instanceof AttestRefused) {
      writeStore({pairedKey:undefined});
      throw new AttestRefused('This device’s addon authorization is no longer valid');
    }
    throw error;
  }
  if (!paired) writeStore({pairedKey:seal(pem!)});
  return {token:answer.token,expiresAtMs:answer.expiresAt,key,tokenHash:b64url(sha256(answer.token))};
}

/** Lowercase, no port, no brackets, no trailing dot: what the addon-side verifiers compare. */
function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function proof(s: Session, host: string): string {
  const cacheKey = `${host}|${s.tokenHash}`;
  const now = Date.now();
  const cached = proofs.get(cacheKey);
  if (cached && now - cached.madeAt < PROOF_REUSE_MS) return cached.header;
  const timestamp = Math.round(now + clockOffsetMs);
  const message = `${PROOF_CONTEXT}\n${host}\n${timestamp}\n${s.tokenHash}`;
  const signature = crypto.sign('sha256', Buffer.from(message), { key: s.key, dsaEncoding: 'ieee-p1363' });
  const header = `v1.${timestamp}.${b64url(signature)}`;
  if (proofs.size > 64) proofs.clear();
  proofs.set(cacheKey, { madeAt: now, header });
  return header;
}

/**
 * The two headers for one request to [url]'s host. HTTPS only: over plain HTTP
 * anyone on the network could lift the token and a proof and replay them
 * within the proof's lifetime. Loopback is the exception, for addon developers.
 */
async function authHeaders(url: URL, rejectedToken: string | null): Promise<Record<string, string>> {
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !loopback) {
    throw new AddonError('This addon asks for Ciel verification but isn’t using HTTPS', 'unauthenticated');
  }
  const s = await currentSession(rejectedToken);
  return { [TOKEN_HEADER]: s.token, [PROOF_HEADER]: proof(s, normalizeHost(url.hostname)) };
}

function rejectionMessage(code: string | null): string {
  if (code === 'stale_proof') return 'This addon rejected the request because its clock, or this computer’s, is wrong';
  if (code === 'unavailable') return 'This addon couldn’t check Ciel’s verification right now';
  return `This addon didn’t accept Ciel’s verification${code ? ` (${code})` : ''}`;
}

function authState(): AddonAuthState {
  const held = usable(session, null);
  return {
    verified: !!held,
    expiresAt: held?.expiresAtMs ?? null,
    problem: standingRefusal()?.message ?? null,
  };
}

// ---- Addon requests --------------------------------------------------------------

const USER_AGENT = () => `Ciel/v${app.getVersion()} (desktop; ${process.platform})`;

/**
 * One addon GET. A `401` carrying `WWW-Authenticate: Ciel` is the addon
 * asking for auth: sent again at once with credentials. `expired` or
 * `invalid_token` gets one fresh token and one more try; any other refusal is
 * final and says why. Everything else (404, 429, 5xx) goes back to the page,
 * whose client reads them (addons/client.ts).
 */
const addonRequests = new Map<string, AbortController>();

async function addonFetch(params: AddonFetchParams, signal: AbortSignal): Promise<AddonFetchResult> {
  let url: URL;
  try {
    url = new URL(params.url);
  } catch {
    throw new AddonError('That is not a usable address', 'forbidden');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new AddonError('Addons are reached over HTTP(S)', 'forbidden');

  let auth = params.auth === true;
  let authRetries = 0;
  let rejected: string | null = null;
  const fromPhone = async (): Promise<AddonFetchResult | null> => {
    const remote = await requestPhoneAddon(url.toString(), signal);
    return remote ? { status: remote.status, headers: remote.contentType ? { 'content-type': remote.contentType } : {},
      body: remote.body, bodyEncoding: 'text', url: url.toString(), authed: true } : null;
  };
  for (;;) {
    const headers: Record<string, string> = { Accept: 'application/json', 'User-Agent': USER_AGENT(), ...(params.headers ?? {}) };
    let sentToken: string | null = null;
    signal.throwIfAborted();
    if (auth) {
      try { Object.assign(headers, await authHeaders(url, rejected)); }
      catch (error) {
        if (!(error instanceof AddonError) || !['unauthenticated', 'network'].includes(error.code)) throw error;
        const remote = await fromPhone();
        if (!remote) throw error;
        return remote;
      }
      sentToken = headers[TOKEN_HEADER] ?? null;
    }
    let response: Response;
    try {
      response = await net.fetch(url.toString(), {
        method: params.method ?? 'GET',
        headers,
        credentials: 'omit',
        redirect: auth ? 'error' : 'follow',
        // A cold-caching addon can take half a minute before it answers at all (AddonClient.kt).
        signal: AbortSignal.any([signal, AbortSignal.timeout(45_000)]),
      });
    } catch (error) {
      signal.throwIfAborted();
      // The manifest may also be unreachable here. The phone independently checks
      // the advertised source and supplies its own authorization when needed.
      const remote = await fromPhone();
      if (remote && remote.status >= 200 && remote.status < 300) return remote;
      const timedOut = error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError');
      throw new AddonError(timedOut ? 'The addon didn’t answer in time' : `Couldn’t reach the addon: ${String(error)}`, 'network');
    }
    const challenge = response.status === 401 ? response.headers.get('www-authenticate') : null;
    if (challenge && /^\s*Ciel/i.test(challenge)) {
      const code = /error="([^"]*)"/.exec(challenge)?.[1] ?? null;
      await response.body?.cancel().catch(() => {});
      if (authRetries >= 2 || (auth && !['expired', 'invalid_token', 'stale_proof'].includes(code ?? ''))) {
        const remote = await fromPhone();
        if (remote) return remote;
        throw new AddonError(rejectionMessage(code), 'unauthenticated');
      }
      if (!auth) auth = true;
      else if (code === 'expired' || code === 'invalid_token' || code === 'stale_proof') rejected = sentToken;
      else throw new AddonError(rejectionMessage(code), 'unauthenticated');
      authRetries++;
      continue;
    }
    if (response.status >= 500) {
      const remote = await fromPhone();
      if (remote && remote.status >= 200 && remote.status < 300) {
        await response.body?.cancel().catch(() => {});
        return remote;
      }
    }
    const out: Record<string, string> = {};
    response.headers.forEach((value, key) => (out[key] = value));
    return { status: response.status, headers: out, body: await response.text(), bodyEncoding: 'text', url: response.url || url.toString(), authed: auth };
  }
}

// ---- The bridge's addon.* methods ------------------------------------------------------

export function isAddonRequest(request: BridgeRequest): boolean {
  return request.method.startsWith('addon.');
}

export async function handleAddonRequest(request: BridgeRequest): Promise<BridgeResponse> {
  try {
    switch (request.method) {
      case 'addon.jiosaavnSearch':
        return okResponse<'addon.jiosaavnSearch'>(request.id, { tracks: await searchSaavn((request as BridgeRequest<'addon.jiosaavnSearch'>).params.query) });
      case 'addon.jiosaavnStream':
        return okResponse<'addon.jiosaavnStream'>(request.id, await streamSaavn((request as BridgeRequest<'addon.jiosaavnStream'>).params.id));
      case 'addon.fetch': {
        const params = (request as BridgeRequest<'addon.fetch'>).params;
        const controller = new AbortController();
        const id = params.requestId;
        if (id) addonRequests.set(id, controller);
        try {
          return okResponse<'addon.fetch'>(request.id, await addonFetch(params, controller.signal));
        } finally {
          if (id && addonRequests.get(id) === controller) addonRequests.delete(id);
        }
      }
      case 'addon.cancel': {
        const { requestId } = (request as BridgeRequest<'addon.cancel'>).params;
        addonRequests.get(requestId)?.abort();
        return okResponse<'addon.cancel'>(request.id, {});
      }
      case 'addon.pair': {
        const code = (request as BridgeRequest<'addon.pair'>).params.code.toUpperCase().replace(/[^A-Z0-9]/g, '');
        if (code.length !== 25) throw new AddonError('Enter a 25-character pairing code', 'unauthenticated');
        if (attesting) await attesting.catch(() => {});
        const previousSession = session, previousRefusal = refusal;
        session = null; refusal = null; pendingPairCode = code;
        try { await currentSession(null); }
        catch (error) { session = previousSession; refusal = previousRefusal; throw error; }
        finally { pendingPairCode = null; }
        return okResponse<'addon.pair'>(request.id, authState());
      }
      case 'addon.checkAuth':
        {
          const url = new URL((request as BridgeRequest<'addon.checkAuth'>).params.url);
          let remoteVerified = false;
          try { await authHeaders(url, null); }
          catch (error) {
            if (!(error instanceof AddonError) || !['unauthenticated', 'network'].includes(error.code)) throw error;
            url.pathname = `${url.pathname.replace(/\/+$/, '')}/manifest.json`;
            const remote = await requestPhoneAddon(url.toString());
            if (!remote) throw error;
            if (remote.status < 200 || remote.status >= 300) {
              throw new AddonError('The connected phone couldn’t authorize this addon', remote.status >= 500 ? 'network' : 'unauthenticated');
            }
            remoteVerified = true;
          }
          if (remoteVerified) return okResponse<'addon.checkAuth'>(request.id, { verified: true, expiresAt: null, problem: null });
        }
        return okResponse<'addon.checkAuth'>(request.id, authState());
      case 'addon.loadSources': {
        const text = unseal(readStore().sources);
        let sources: unknown[] | null = null;
        try {
          sources = text ? (JSON.parse(text) as unknown[]) : null;
        } catch {
          sources = null;
        }
        return okResponse<'addon.loadSources'>(request.id, { sources, presetsMigrated: readStore().presetsMigrated === true,
          presetsMigratedV2: readStore().presetsMigratedV2 === true });
      }
      case 'addon.saveSources': {
        const { sources, presetsMigrated, presetsMigratedV2 } = (request as BridgeRequest<'addon.saveSources'>).params;
        if (!Array.isArray(sources)) return errorResponse(request.id, 'internal', 'sources must be a list');
        writeStore({ sources: seal(JSON.stringify(sources)), ...(presetsMigrated === true ? { presetsMigrated: true } : {}),
          ...(presetsMigratedV2 === true ? { presetsMigratedV2: true } : {}) });
        return okResponse<'addon.saveSources'>(request.id, {});
      }
      default:
        return errorResponse(request.id, 'unsupported', `${request.method} isn't available in this version of the app.`);
    }
  } catch (error) {
    const code: BridgeErrorCode = error instanceof AddonError ? error.code : 'internal';
    return errorResponse(request.id, code, error instanceof Error ? error.message : String(error));
  }
}

// ---- Addon audio: ciel-media:// ---------------------------------------------------

/**
 * `ciel-media://host/path?query` is `https://host/path?query`, fetched by
 * the main process and handed to the page with CORS headers. The page asks
 * for addon audio this way (addons/media.ts): media CDNs see no Origin, which
 * Tidal's refuses with a 403, and the answer can be read by Web Audio. The
 * URL keeps the original's shape, so a DASH manifest's relative segment URLs
 * resolve to the same scheme.
 */
export const MEDIA_SCHEME = 'ciel-media';

export const mediaScheme: CustomScheme = {
  scheme: MEDIA_SCHEME,
  privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true, stream: true },
};

/** Request headers worth passing on to the media host; nothing that identifies the page. */
const FORWARDED = ['range', 'if-range', 'accept'];
const EXPOSED = 'Content-Length, Content-Range, Content-Type, Accept-Ranges';

export function serveAddonMedia(pageOrigin: string): void {
  restoreSession();
  protocol.handle(MEDIA_SCHEME, async (request) => {
    // Only the player's own page: a sign-in window shares this session.
    const origin = request.headers.get('origin');
    if (origin && origin !== pageOrigin) return new Response(null, { status: 403 });
    const cors = { 'Access-Control-Allow-Origin': origin ?? pageOrigin, 'Access-Control-Expose-Headers': EXPOSED, Vary: 'Origin' };
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: { ...cors, 'Access-Control-Allow-Methods': 'GET, HEAD', 'Access-Control-Allow-Headers': 'Range' },
      });
    }
    if (request.method !== 'GET' && request.method !== 'HEAD') return new Response(null, { status: 405, headers: cors });
    const source = new URL(request.url);
    const target = `https://${source.host}${source.pathname}${source.search}`;
    const headers: Record<string, string> = { 'User-Agent': USER_AGENT() };
    for (const name of FORWARDED) {
      const value = request.headers.get(name);
      if (value) headers[name] = value;
    }
    try {
      const upstream = await net.fetch(target, { method: request.method, headers, credentials: 'omit', bypassCustomProtocolHandlers: true });
      const out = new Headers();
      // net.fetch hands back the body decoded, so a compressed answer's length no longer applies.
      const decoded = upstream.headers.has('content-encoding');
      upstream.headers.forEach((value, key) => {
        if (/^(set-cookie|access-control-|content-encoding$|transfer-encoding$)/i.test(key)) return;
        if (decoded && /^content-length$/i.test(key)) return;
        out.set(key, value);
      });
      for (const [key, value] of Object.entries(cors)) out.set(key, value);
      return new Response(request.method === 'HEAD' ? null : upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: out });
    } catch (error) {
      console.warn(`Ciel: addon media fetch failed for ${source.host}`, error);
      return new Response(null, { status: 502, headers: cors });
    }
  });
}
