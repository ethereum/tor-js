import type { Log } from './Log.js';
import type { TorStorage } from '#wasm';
import type { ArtiSocketProvider, SnowflakeDialerLike } from './socketProvider.js';

export type LogLevel = 'trace' | 'debug' | 'info' | 'warn' | 'error';

/**
 * Options for creating a TorClient.
 *
 * In browsers, provide a gateway KPS address for relay tunneling and fast
 * bootstrap. In Node.js/Deno, the client connects via direct TCP without a
 * gateway; providing one enables fast bootstrap and gateway fallback (which
 * additionally requires the optional `@kpstreams/quic-client` package).
 */
export type TorClientOptions = {
  /**
   * Gateway KPS address(es) (`ip:port:certhash`, e.g.
   * `"198.51.100.7:12298:uEiAxk...9Qw"` — printed by tor-js-gateway at
   * startup). Pass several redundant gateways to fail over and spread load
   * between them; the list is an unordered set, so position implies no
   * priority. Required in browsers for relay connections; optional in
   * Node.js/Deno.
   */
  gateway?: string | string[];

  /**
   * Optional logger instance.
   * Note: WASM logging is global, so all TorClient instances receive all WASM
   * log events, not just their own. This is because wasm-bindgen generates a
   * single module-level instance (`let wasm;`), so all Rust global state
   * (including the tracing subscriber) is shared.
   */
  log?: Log;

  /** Optional storage for persistent state (implements TorStorage). */
  storage?: TorStorage;

  /**
   * Minimum log level for this client's log listener. Defaults to 'debug'.
   * Can be changed at runtime via `TorClient.setLogLevel()`.
   * The WASM subscriber auto-widens to the broadest level across all clients.
   */
  logLevel?: LogLevel;

  /** Optional custom socket provider. When set, overrides the default ArtiSocketProvider created from the gateway address. */
  socketProvider?: ArtiSocketProvider;

  /**
   * A directory snapshot in the format a gateway serves at
   * `/bootstrap.zip.zst`, used for fast bootstrap in place of fetching one
   * from the gateway. Lets an app serve the snapshot from a mirror it already
   * talks to, such as the app's origin. The snapshot is checked as one from a
   * gateway is, and only used while storage holds no consensus.
   */
  bootstrap?: Uint8Array;

  /**
   * Snowflake dialer (from the `tor-js-snowflake` package). When set in a
   * browser, the client reaches Tor through the Snowflake bridge via volunteer
   * proxies and needs no gateway. Configure `bridges` with the Snowflake
   * bridge line so Arti dials the bridge.
   */
  snowflake?: SnowflakeDialerLike;

  /**
   * Tor bridge lines (e.g. `"Bridge 192.0.2.3:80 <fingerprint>"`). When set,
   * Arti uses these bridges as its entry guards and dials them through the
   * socket provider. Pair with a `socketProvider` that maps the bridge address
   * to a pluggable transport (e.g. Snowflake).
   */
  bridges?: string[];
};

export type { TorStorage } from '#wasm';

export interface FetchInit {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Uint8Array | ArrayBuffer | ReadableStream<Uint8Array>;
  signal?: AbortSignal;
  /** Per-call options, as anon-rpc spec 0.4.0 (§9.3) defines them. */
  anonOptions?: {
    /**
     * Requests with different keys never share a Tor circuit; requests with the
     * same key may share one. Use one key per identity a caller must keep apart
     * (an account, say) or a fresh random key per request. Omitted: the
     * default, all requests may share circuits. An opaque label, at most 256
     * bytes; never logged or sent.
     */
    isolationKey?: string;
  };
}
