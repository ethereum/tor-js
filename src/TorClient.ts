import {
  ensureWasmInitialized,
  WasmTorClient,
  WasmTorClientOptions,
  addLogListener,
  setListenerLevel,
} from './wasm.js';
import type { TorClientOptions, FetchInit, LogLevel } from './types.js';
import { Log, levelEnabled } from './Log.js';
import { createAutoStorage } from './storage/index.js';
import { ArtiSocketProvider } from './socketProvider.js';
import { abortError, abortRace } from './abort.js';

function isBrowser(): boolean {
  const g = globalThis as any;
  const hasNode = typeof g.process?.versions?.node !== 'undefined';
  const hasDeno = typeof g.Deno !== 'undefined';
  return !hasNode && !hasDeno && typeof g.window !== 'undefined';
}

export class TorClient {
  private log: Log;
  // This client's level, as given to its log listener (whose default is
  // 'debug'). Also applied to the JS-side console output below.
  private logLevel: LogLevel;
  private clientPromise: Promise<WasmTorClient>;
  private removeLogListener: (() => void) | null = null;
  private wasmCallback: ((level: string, target: string, message: string) => void) | null = null;
  private closed = false;
  private readyPromise: Promise<void> | null = null;
  private socketProvider: ArtiSocketProvider | null = null;

  constructor(options: TorClientOptions = {}) {
    const hasGateway = Array.isArray(options.gateway)
      ? options.gateway.length > 0
      : !!options.gateway;
    if (isBrowser() && !hasGateway && !options.socketProvider && !options.snowflake) {
      throw new Error(
        'TorClient: in the browser, you must configure a gateway (KPS address "ip:port:certhash"), ' +
        'a snowflake dialer, or a custom socketProvider ' +
        'because browsers can\'t open regular TCP sockets.',
      );
    }
    // Default to a discarding sink so a library never spams a host page's
    // console — but not when the caller has explicitly asked for a log level.
    // `logLevel` only sets the wasm-side tracing filter, so pairing it with the
    // discarding default made arti generate every line and then throw them all
    // away, which reads as "logging is broken".
    //
    // One-time warnings (Log.warnOnce, e.g. a demo gateway) are meant for a
    // person, so the silent default still sends those to the console. A custom
    // `log` gets them like any other line.
    this.logLevel = options.logLevel ?? 'debug';
    const toConsole = (level: LogLevel, ...args: unknown[]) => {
      if (levelEnabled(level, this.logLevel)) console[level](...args);
    };
    this.log = options.log
      ?? (options.logLevel
        ? new Log({ rawLog: toConsole })
        : new Log({ rawLog: () => {}, rawLogOnce: toConsole }));
    this.clientPromise = this.bootstrap(options);
    // Bootstrap starts immediately, so a failure has no awaiter until the first
    // fetch()/ready(). Attach a sink to keep that from surfacing as an unhandled
    // rejection (fatal in Node); the error still reaches every real awaiter.
    this.clientPromise.catch(() => {});
  }

  private async bootstrap(options: TorClientOptions): Promise<WasmTorClient> {
    await ensureWasmInitialized();

    // Register log listener with per-client level filtering.
    // The WASM subscriber auto-widens to the broadest level across all listeners.
    this.wasmCallback = this.log._makeWasmCallback();
    this.removeLogListener = addLogListener(this.wasmCallback, options.logLevel);

    // ArtiSocketProvider handles relay connections. In browsers it needs a
    // gateway KPS address ("ip:port:certhash") for tunneling; in Node.js/Deno
    // it connects via direct TCP.
    this.socketProvider = options.socketProvider
      ?? new ArtiSocketProvider({ gateway: options.gateway, snowflake: options.snowflake, log: this.log });
    const sp = this.socketProvider;

    let wasmOptions = new WasmTorClientOptions(
      (addr: string) => sp.connect(addr),
    );

    const storage = options.storage ?? createAutoStorage();
    wasmOptions = wasmOptions.withStorage(storage);

    if (options.bridges && options.bridges.length > 0) {
      wasmOptions = wasmOptions.withBridges(options.bridges);
    }

    // Fast bootstrap from a snapshot the caller supplies, else from the
    // gateway when one is configured. The archive is zstd-compressed; the
    // WASM side decompresses it.
    // Go through the provider rather than capturing a gateway: it picks per
    // attempt (one gateway on the happy path) and falls over if that one is
    // down, instead of silently degrading to slow bootstrap.
    const supplied = options.bootstrap;
    if (supplied) {
      wasmOptions = wasmOptions.withFastBootstrap(async (): Promise<Uint8Array> => {
        this.log.info(`Fast bootstrap: using the supplied ${supplied.byteLength} bytes (compressed)`);
        return supplied;
      });
    } else if (sp.gateway) {
      wasmOptions = wasmOptions.withFastBootstrap(async (): Promise<Uint8Array> => {
        this.log.info('Fast bootstrap: fetching bootstrap.zip.zst...');
        const res = await sp.gatewayFetch('/bootstrap.zip.zst');
        if (res.status !== 200) {
          throw new Error(`Fast bootstrap fetch failed: ${res.status} ${res.statusText}`);
        }
        this.log.info(`Fast bootstrap: received ${res.body.byteLength} bytes (compressed)`);
        return res.body;
      });
    }

    // Create client (WASM constructor returns a Promise)
    this.log.info('Bootstrapping...');
    const client = await WasmTorClient.create(wasmOptions);
    this.log.info('Bootstrap complete');
    return client;
  }

  /**
   * Make an HTTP fetch request through Tor.
   * Returns a standard browser Response object.
   */
  async fetch(url: string, init?: FetchInit): Promise<Response> {
    if (this.closed) throw new Error('TorClient is closed');
    // Bootstrap is shared, so an abort only ends this caller's wait on it;
    // bootstrap itself carries on for everyone else.
    const signal = init?.signal;
    if (signal?.aborted) throw abortError();
    await abortRace(this.ready(), signal, abortError);
    const client = await this.clientPromise;
    // Log only the origin: the full URL can carry credentials or API keys.
    let origin: string;
    try {
      origin = new URL(url).origin;
    } catch {
      origin = '(invalid URL)';
    }
    this.log.info(`Fetching ${origin}`);
    return client.fetch(url, init);
  }

  /**
   * Wait for the Tor client to be ready for traffic
   * (guard connected, usable consensus, and sufficient microdescs).
   *
   * Parallel callers share the same underlying promise — a single WS
   * connection failure rejects all waiters. The cached promise is cleared
   * on settle so the next call creates a fresh attempt.
   */
  async ready(): Promise<void> {
    if (this.closed) throw new Error('TorClient is closed');
    if (this.readyPromise) return this.readyPromise;

    const p = (async () => {
      const startTime = Date.now();
      this.log.info('Waiting for client');
      const client = await this.clientPromise;
      this.log.info('Waiting for client to be ready');
      await client.ready();
      this.log.info(`Client ready in ${Date.now() - startTime}ms`);
    })();

    this.readyPromise = p;
    // Clear the cache on settle via `then` with both handlers rather than
    // `finally`: `finally` returns a derived promise that would also reject, and
    // nothing awaits *that*, so a failed bootstrap became an unhandled rejection
    // on top of the error the caller already received.
    const clear = () => { this.readyPromise = null; };
    p.then(clear, clear);
    return p;
  }

  /**
   * Change the log level for this client's listener.
   * Also re-syncs the global WASM filter to the broadest level across all clients.
   */
  setLogLevel(level: LogLevel): void {
    this.logLevel = level;
    if (this.wasmCallback) {
      setListenerLevel(this.wasmCallback, level);
    }
  }

  /**
   * Close the TorClient and release resources.
   */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.removeLogListener?.();
    this.removeLogListener = null;
    this.wasmCallback = null;
    this.socketProvider?.close();
    this.socketProvider = null;
    this.clientPromise.then(client => client.close()).catch(() => {});
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
