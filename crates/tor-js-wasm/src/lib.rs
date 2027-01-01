//! tor-js: WebAssembly bindings for arti-client
//!
//! This crate provides JavaScript bindings for making HTTP requests through Tor
//! using arti-client (the official Tor Project client library).
//!
//! # Example
//!
//! ```javascript
//! import { init, TorClient, TorClientOptions } from 'tor-js';
//!
//! // Initialize the WASM module
//! init();
//!
//! // Create client options with gateway URL
//! const options = new TorClientOptions(
//!   'https://tor-js-gateway.pse.dev'
//! );
//!
//! // Create the Tor client (async)
//! const client = await TorClient.create(options);
//!
//! // Make a fetch request through Tor
//! const response = await client.fetch('https://check.torproject.org/api/ip');
//! console.log(await response.text());
//!
//! // Clean up
//! await client.close();
//! ```

// The crate only *runs* on wasm32, but it also compiles for the host under
// `cfg(test)` so the pure logic — the bootstrap zip parser and the HTTP codec —
// is covered by a plain `cargo test` instead of needing a browser/Node harness.
#![cfg(any(target_arch = "wasm32", test))]

mod error;
mod fast_bootstrap;
mod fetch;
mod isolation;
mod runtime;
mod storage;
mod tls;

pub use storage::{JsStorage, JsStorageInterface, CachedJsStorage};

use error::JsTorError;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use arti_client::config::{BridgeConfigBuilder, CfgPath};
use arti_client::{IsolationToken, StreamPrefs, TorClient as ArtiTorClient, TorClientConfig};
use isolation::{IsolationGroups, KeyError, MAX_KEY_LEN};
use serde::Deserialize;
use crate::runtime::WasmRuntime;
use tracing::{debug, info, error};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use wasm_bindgen::prelude::*;

// Global log callback (WASM is single-threaded, so thread_local is fine)
thread_local! {
    static LOG_CALLBACK: RefCell<Option<js_sys::Function>> = const { RefCell::new(None) };
    static LOG_LEVEL_HANDLE: RefCell<Option<tracing_subscriber::reload::Handle<
        tracing_subscriber::filter::LevelFilter,
        tracing_subscriber::Registry,
    >>> = const { RefCell::new(None) };
}

/// Parse a log level string into a `LevelFilter`.
fn parse_level(level: &str) -> Result<tracing_subscriber::filter::LevelFilter, JsValue> {
    match level {
        "trace" => Ok(tracing_subscriber::filter::LevelFilter::TRACE),
        "debug" => Ok(tracing_subscriber::filter::LevelFilter::DEBUG),
        "info" => Ok(tracing_subscriber::filter::LevelFilter::INFO),
        "warn" => Ok(tracing_subscriber::filter::LevelFilter::WARN),
        "error" => Ok(tracing_subscriber::filter::LevelFilter::ERROR),
        other => Err(JsValue::from_str(&format!(
            "Invalid log level: {:?}. Must be trace, debug, info, warn, or error.",
            other
        ))),
    }
}

// ============================================================================
// Initialization
// ============================================================================

/// Initialize the tor-js WASM module
///
/// This must be called before creating any TorClient instances.
/// Sets up panic hooks and logging infrastructure.
///
/// The optional `log_level` parameter sets the initial log level:
/// "trace", "debug", "info", "warn", or "error". Defaults to "debug".
/// The level can be changed later with `setLogLevel()`.
#[wasm_bindgen]
pub fn init(log_level: Option<String>) -> Result<(), JsValue> {
    // Set up panic handler for better error messages
    console_error_panic_hook::set_once();

    let initial_filter = match log_level.as_deref() {
        Some(level) => parse_level(level)?,
        None => tracing_subscriber::filter::LevelFilter::DEBUG,
    };

    // Create a reloadable filter so the level can be changed dynamically
    let (filter, reload_handle) = tracing_subscriber::reload::Layer::new(initial_filter);

    // Use try_init() to avoid panicking if init() is called more than once
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(JsLogLayer)
        .try_init();

    LOG_LEVEL_HANDLE.with(|h| {
        *h.borrow_mut() = Some(reload_handle);
    });

    Ok(())
}

/// Dynamically update the minimum log level.
///
/// Called from JS when the broadest requested level across all clients changes.
#[wasm_bindgen(js_name = setLogLevel)]
pub fn set_log_level(level: String) -> Result<(), JsValue> {
    let new_filter = parse_level(&level)?;
    LOG_LEVEL_HANDLE.with(|h| {
        if let Some(handle) = h.borrow().as_ref() {
            handle.modify(|filter| *filter = new_filter)
                .map_err(|e| JsValue::from_str(&format!("Failed to update log level: {}", e)))
        } else {
            Err(JsValue::from_str("init() must be called before setLogLevel()"))
        }
    })
}

/// Set a callback function to receive log messages
///
/// The callback receives three arguments: (level: string, target: string, message: string)
#[wasm_bindgen(js_name = setLogCallback)]
pub fn set_log_callback(callback: js_sys::Function) {
    LOG_CALLBACK.with(|cb| {
        *cb.borrow_mut() = Some(callback);
    });
}

/// Custom tracing layer that forwards logs to JavaScript
struct JsLogLayer;

impl<S> tracing_subscriber::Layer<S> for JsLogLayer
where
    S: tracing::Subscriber,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        // Extract event data
        let level = match *event.metadata().level() {
            tracing::Level::TRACE => "trace",
            tracing::Level::DEBUG => "debug",
            tracing::Level::INFO => "info",
            tracing::Level::WARN => "warn",
            tracing::Level::ERROR => "error",
        };
        let target = event.metadata().target();
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);

        // Try to call the JavaScript callback
        LOG_CALLBACK.with(|cb| {
            if let Some(callback) = cb.borrow().as_ref() {
                let _ = callback.call3(
                    &JsValue::NULL,
                    &JsValue::from_str(level),
                    &JsValue::from_str(target),
                    &JsValue::from_str(&visitor.message),
                );
            } else {
                // Fall back to console.log if no callback set
                web_sys::console::log_1(&format!("[{}] {}: {}", level, target, visitor.message).into());
            }
        });
    }
}

/// Visitor to extract message from tracing events
#[derive(Default)]
struct MessageVisitor {
    message: String,
}

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{:?}", value);
            // Remove surrounding quotes if present
            self.message = self.message.trim_matches('"').to_string();
        } else if self.message.is_empty() {
            self.message = format!("{} = {:?}", field.name(), value);
        } else {
            self.message.push_str(&format!(", {} = {:?}", field.name(), value));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else if self.message.is_empty() {
            self.message = format!("{} = {}", field.name(), value);
        } else {
            self.message.push_str(&format!(", {} = {}", field.name(), value));
        }
    }
}

// ============================================================================
// TorClientOptions
// ============================================================================

/// Options for creating a TorClient
#[wasm_bindgen]
pub struct TorClientOptions {
    /// JS callback: `(addr: string) => Promise<RelaySocket>`
    /// The socket must have: send(Uint8Array), onmessage, onclose, close()
    connect: js_sys::Function,
    /// Custom storage implementation (optional)
    storage: Option<JsStorageInterface>,
    /// Optional callback returning bootstrap.zip bytes for fast directory pre-population
    fast_bootstrap: Option<js_sys::Function>,
    /// Optional list of Tor bridge lines (e.g. a Snowflake bridge). When set,
    /// Arti uses these bridges as its entry guards and dials them through the
    /// JS connect callback instead of regular relays.
    bridges: Option<js_sys::Array>,
}

#[wasm_bindgen]
impl TorClientOptions {
    /// Create options with a connect function.
    ///
    /// The connect function receives a target address string (e.g. "198.51.100.1:9001")
    /// and must return a Promise resolving to a socket object with:
    /// - `send(data: Uint8Array)` — send binary data
    /// - `onmessage: ((data: Uint8Array) => void) | null` — receive callback
    /// - `onclose: (() => void) | null` — close notification
    /// - `close()` — close the socket
    ///
    /// The TS wrapper provides this automatically via the Gateway class.
    #[wasm_bindgen(constructor)]
    pub fn new(connect: js_sys::Function) -> Self {
        Self {
            connect,
            storage: None,
            fast_bootstrap: None,
            bridges: None,
        }
    }

    /// Set a custom storage implementation for persistent state.
    ///
    /// When set, the Tor client will persist guard selection and other state
    /// to this storage, allowing faster reconnection across page reloads.
    ///
    /// If not set, in-memory storage is used (state lost on page reload).
    ///
    /// # Arguments
    /// * `storage` - A JavaScript object implementing the TorStorage interface
    #[wasm_bindgen(js_name = withStorage)]
    pub fn with_storage(mut self, storage: JsStorageInterface) -> Self {
        self.storage = Some(storage);
        self
    }

    /// Set a callback that provides bootstrap.zip bytes for fast directory pre-population.
    ///
    /// The callback should be `() => Promise<Uint8Array>` returning the
    /// bootstrap archive from a tor-js-gateway server — either raw zip bytes
    /// or zstd-compressed (`bootstrap.zip.zst`); compression is auto-detected.
    ///
    /// When set and storage has no cached consensus, the zip is parsed and the
    /// directory cache is pre-populated before bootstrap begins.
    #[wasm_bindgen(js_name = withFastBootstrap)]
    pub fn with_fast_bootstrap(mut self, callback: js_sys::Function) -> Self {
        self.fast_bootstrap = Some(callback);
        self
    }

    /// Configure Tor bridge lines (e.g. `"Bridge 192.0.2.3:80 <fingerprint>"`).
    ///
    /// When set, Arti uses the bridges as its entry guards and downloads the
    /// directory through them. The JS connect callback still receives every
    /// dial target; a custom `socketProvider` can map the bridge address to a
    /// pluggable transport such as Snowflake.
    #[wasm_bindgen(js_name = withBridges)]
    pub fn with_bridges(mut self, bridges: js_sys::Array) -> Self {
        self.bridges = Some(bridges);
        self
    }
}

// ============================================================================
// TorClient
// ============================================================================

/// Tor client for making HTTP requests through the Tor network
#[wasm_bindgen]
pub struct TorClient {
    inner: Option<Arc<ArtiTorClient<WasmRuntime>>>,
    tls: tls::TlsConfigs,
    /// `anonOptions.isolationKey` → Arti isolation group, with the key's own TLS
    /// session cache (see isolation.rs, tls.rs).
    isolation: RefCell<IsolationGroups<Arc<futures_rustls::rustls::ClientConfig>>>,
    /// Idle keep-alive connections (see `ConnPool`).
    pool: Rc<RefCell<ConnPool>>,
}

/// Where a connection may be reused: same isolation key (None = unkeyed),
/// scheme, host and port. Never across keys: that would put two keys'
/// requests on one circuit and one TLS session.
type PoolKey = (Option<String>, String, String, u16);
type PooledConn = Rc<RefCell<fetch::BoxedConn>>;

/// Longest an unkeyed connection waits idle in the pool; servers close idle
/// connections after anywhere from a few seconds to minutes, and a
/// `Keep-Alive: timeout=N` header shortens this to just under N.
const POOL_IDLE_MS: f64 = 30_000.0;
/// Longest a connection made for an isolation key waits idle.
///
/// OPEN DECISION (Andrew, to revisit): idle connections under different keys
/// to one host coexist while pooled, and when the client goes away (tab
/// closed, gateway lost) they all end at once, which a server can correlate.
/// Before keep-alive nothing outlived its response, so there was nothing to
/// end together. A short limit keeps the burst win (back-to-back requests
/// reuse the connection) while shrinking that window. The alternatives were
/// documenting it with the unkeyed limit, or not pooling keyed requests.
/// Also relevant: browsers throttle timers in hidden tabs (to once a second,
/// later once a minute) and fire them together, so in a background tab the
/// expiry timers stretch this bound and connections under different keys can
/// close in the same tick. `take` still checks the deadline, so nothing stale
/// is used; only the close is late.
const POOL_IDLE_MS_KEYED: f64 = 4_000.0;
/// Longest a request that can't be resent (a POST) will take a connection
/// idle. A server's close of an idle connection is a circuit round trip away,
/// so the pre-use check can miss one that just closed; such a request would
/// then fail where a new connection would have worked. Recently used
/// connections are rarely closed, so this keeps most of the reuse.
const POOL_UNRESENDABLE_MAX_IDLE_MS: f64 = 4_000.0;
/// A connection stays on the circuit it was opened on, so it is retired
/// after this long, well before arti would rotate that circuit (~10 min).
const POOL_MAX_AGE_MS: f64 = 120_000.0;
/// Idle connections per pool key, i.e. per (isolation key, origin).
const POOL_PER_ORIGIN_KEY: usize = 4;
/// Idle connections across all keys (each holds a Tor stream and, for a
/// keyed request, keeps its circuit alive). When full, a new connection is
/// not pooled: evicting another key's connection would close it at the
/// moment of this key's activity, linking the two.
const POOL_MAX_IDLE: usize = 32;

/// Milliseconds on a monotonic clock.
fn now_ms() -> f64 {
    thread_local!(static START: web_time_compat::Instant = web_time_compat::Instant::now());
    START.with(|s| s.elapsed().as_secs_f64() * 1000.0)
}

/// How long the pool may keep a connection idle, given what the response
/// said and whether it serves an isolation key; `None` if it must not be
/// pooled.
fn idle_limit_ms(keep_alive: &fetch::KeepAlive, keyed: bool) -> Option<f64> {
    let ours = if keyed { POOL_IDLE_MS_KEYED } else { POOL_IDLE_MS };
    match keep_alive {
        fetch::KeepAlive::No => None,
        fetch::KeepAlive::Yes(None) => Some(ours),
        // One second short of the server's limit, so we don't race its close.
        fetch::KeepAlive::Yes(Some(ms)) => (*ms > 1000).then(|| ours.min(*ms as f64 - 1000.0)),
    }
}

/// Whether a failed request may be sent again on a new connection: only a
/// request on a reused connection that got no answer at all, wasn't aborted,
/// and whose method is safe to repeat. A connection closing before any reply
/// doesn't prove the server didn't act on the request (over Tor, a circuit
/// can die after the exit forwarded it), so non-idempotent requests (POST
/// above all) are never resent; the caller sees the error and can retry
/// knowing what the request does. This follows Go's net/http, which retries
/// only GET, HEAD, OPTIONS and TRACE (absent an idempotency key).
fn may_resend(method: &http::Method, reused: bool, closed_unanswered: bool, aborted: bool) -> bool {
    use http::Method;
    let safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE);
    safe && reused && closed_unanswered && !aborted
}

/// Whether an idle connection still looks usable: one read poll that would
/// have to wait. A server that closed it (EOF, reset, TLS close) or wrote to
/// it unprompted (an idle-connection 408, say) makes it unusable. Checked
/// before a pooled connection is used, so a stale one is replaced before
/// anything is sent on it.
fn idle_conn_is_open(conn: &PooledConn) -> bool {
    let waker = futures::task::noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut byte = [0u8; 1];
    let mut c = conn.borrow_mut();
    matches!(
        futures::io::AsyncRead::poll_read(std::pin::Pin::new(&mut **c), &mut cx, &mut byte),
        std::task::Poll::Pending
    )
}

struct Idle {
    id: u64,
    conn: PooledConn,
    created: f64,
    since: f64,
    limit: f64,
}

impl Idle {
    fn usable(&self, now: f64) -> bool {
        now < self.deadline()
    }

    /// When this connection leaves the pool, idle or not.
    fn deadline(&self) -> f64 {
        (self.since + self.limit).min(self.created + POOL_MAX_AGE_MS)
    }
}

/// HTTP/1.1 keep-alive connections, kept per `PoolKey` after their response
/// body has been read to its exact end.
///
/// Nothing done for one key touches another key's connections: each
/// connection is closed at its own deadline by its own timer (see
/// `arm_expiry`), not swept when some other request happens to use the
/// pool, and a full pool refuses new connections instead of evicting.
/// Otherwise a server would see one key's connection close at the moment
/// another key's request arrived.
#[derive(Default)]
struct ConnPool {
    idle: HashMap<PoolKey, Vec<Idle>>,
    next_id: u64,
    /// Set by `clear` (the client closed): nothing is pooled after that, not
    /// even a connection whose response was still being read.
    closed: bool,
}

impl ConnPool {
    /// The most recently idle connection for `key` that is within its limits,
    /// has been idle less than `max_idle`, and is still open. Connections of
    /// this key that are expired or closed are dropped; other keys are not
    /// looked at.
    fn take(&mut self, key: &PoolKey, now: f64, max_idle: f64) -> Option<(PooledConn, f64)> {
        let list = self.idle.get_mut(key)?;
        let mut found = None;
        // Most recent last: anything past it in the list is idler still.
        while let Some(e) = list.pop() {
            if now - e.since >= max_idle {
                list.push(e);
                break;
            }
            if e.usable(now) && idle_conn_is_open(&e.conn) {
                found = Some((e.conn, e.created));
                break;
            }
        }
        if list.is_empty() {
            self.idle.remove(key);
        }
        found
    }

    /// Pool a connection. Returns its id and deadline, for `arm_expiry`, or
    /// `None` if it wasn't pooled (expired already, or the key or the pool is
    /// full), in which case it closes as it drops.
    fn put(&mut self, key: PoolKey, conn: PooledConn, created: f64, now: f64, limit: f64) -> Option<(u64, f64)> {
        let id = self.next_id;
        let e = Idle { id, conn, created, since: now, limit };
        if self.closed
            || !e.usable(now)
            || self.idle.get(&key).is_some_and(|l| l.len() >= POOL_PER_ORIGIN_KEY)
            || self.len() >= POOL_MAX_IDLE
        {
            return None;
        }
        self.next_id += 1;
        let deadline = e.deadline();
        self.idle.entry(key).or_default().push(e);
        Some((id, deadline))
    }

    /// Drop connection `id` of `key` if it is still idle (its timer fired).
    fn expire(&mut self, key: &PoolKey, id: u64) {
        if let Some(list) = self.idle.get_mut(key) {
            list.retain(|e| e.id != id);
            if list.is_empty() {
                self.idle.remove(key);
            }
        }
    }

    /// Drop every idle connection and stop pooling (the client is closing).
    fn clear(&mut self) {
        self.closed = true;
        self.idle.clear();
    }

    fn len(&self) -> usize {
        self.idle.values().map(Vec::len).sum()
    }
}

/// Close pooled connection `id` at `deadline` if it is still idle then. The
/// timer holds only a weak reference, so it doesn't keep a closed client's
/// pool alive.
fn arm_expiry(pool: &Rc<RefCell<ConnPool>>, key: PoolKey, id: u64, deadline: f64) {
    let pool = Rc::downgrade(pool);
    let delay = (deadline - now_ms()).max(0.0).ceil() as u32;
    wasm_bindgen_futures::spawn_local(async move {
        gloo_timers::future::TimeoutFuture::new(delay).await;
        if let Some(pool) = pool.upgrade() {
            pool.borrow_mut().expire(&key, id);
        }
    });
}

/// Handed to a response body: puts the connection back if the body ends
/// exactly at its framed end.
struct Release {
    pool: Rc<RefCell<ConnPool>>,
    key: PoolKey,
    conn: PooledConn,
    created: f64,
    limit: f64,
}

#[wasm_bindgen]
impl TorClient {
    /// Create a new TorClient with the given options.
    ///
    /// This is an async operation that returns a Promise.
    /// The client will bootstrap and establish a connection to the Tor network.
    ///
    /// Usage from JS: `const client = await TorClient.create(options);`
    pub fn create(options: TorClientOptions) -> js_sys::Promise {
        wasm_bindgen_futures::future_to_promise(async move {
            let client = create_client(options).await?;
            Ok(JsValue::from(client))
        })
    }

    /// Make an HTTP fetch request through Tor
    ///
    /// Returns a Promise that resolves to a standard browser `Response` object
    /// as soon as response headers are received. The body is a `ReadableStream`
    /// that reads from the Tor circuit on demand.
    #[wasm_bindgen(js_name = fetch, skip_typescript)]
    pub fn fetch(&self, url: String, init: JsValue) -> js_sys::Promise {
        let client = match &self.inner {
            Some(c) => Arc::clone(c),
            None => {
                return wasm_bindgen_futures::future_to_promise(async {
                    Err(JsTorError::not_initialized().into_js_value())
                });
            }
        };

        // Resolve the isolation group now: the map lives on this client, and the
        // future below must not borrow `self`.
        let iso_key = match isolation_key_from_init(&init) {
            Ok(k) => k,
            Err(e) => return wasm_bindgen_futures::future_to_promise(async move { Err(e) }),
        };
        let (isolation, tls_config) = match &iso_key {
            Some(key) => match self.isolation.borrow_mut().group_for(key, || self.tls.for_new_key()) {
                Ok(group) => (Some(group.token), group.state),
                Err(e) => {
                    let message = match e {
                        KeyError::Empty => "anonOptions.isolationKey must not be empty".to_string(),
                        KeyError::TooLong => format!("anonOptions.isolationKey is longer than {} bytes", MAX_KEY_LEN),
                    };
                    return wasm_bindgen_futures::future_to_promise(async move {
                        Err(JsTorError::new("INVALID_OPTIONS", "validation", message, false).into_js_value())
                    });
                }
            },
            None => (None, self.tls.unkeyed()),
        };
        let pool = Rc::clone(&self.pool);

        wasm_bindgen_futures::future_to_promise(async move {
            fetch_impl(&client, &url, init, tls_config, isolation, pool, iso_key).await
        })
    }

    /// Wait until the client is ready for traffic (connection usable + valid directory).
    #[wasm_bindgen(js_name = ready)]
    pub fn ready(&self) -> js_sys::Promise {
        let client = match &self.inner {
            Some(c) => Arc::clone(c),
            None => {
                return wasm_bindgen_futures::future_to_promise(async {
                    Err(JsTorError::not_initialized().into_js_value())
                });
            }
        };

        wasm_bindgen_futures::future_to_promise(async move {
            use futures::StreamExt;

            // Fast path: already ready
            if client.bootstrap_status().ready_for_traffic() {
                return Ok(JsValue::undefined());
            }

            // Poll bootstrap events until ready
            let mut events = client.bootstrap_events();
            while let Some(status) = events.next().await {
                if status.ready_for_traffic() {
                    return Ok(JsValue::undefined());
                }
            }

            Err(JsTorError::bootstrap(
                "Client failed to become ready for traffic"
            ).into_js_value())
        })
    }

    /// Close the TorClient and release resources
    #[wasm_bindgen(js_name = close)]
    pub fn close(&mut self) -> js_sys::Promise {
        // Idle keep-alive connections hold Tor streams (and keyed circuits);
        // they go with the client.
        self.pool.borrow_mut().clear();
        self.inner = None;
        wasm_bindgen_futures::future_to_promise(async {
            info!("TorClient closed");
            Ok(JsValue::undefined())
        })
    }
}

/// Create a TorClient with the given options
async fn create_client(options: TorClientOptions) -> Result<TorClient, JsValue> {
    debug!("tor-js {} (git: {})", env!("TOR_JS_VERSION"), env!("TOR_JS_GIT_INFO"));
    info!("Creating TorClient");

    // 1. Configure arti-client (no bridge — connects to regular relays via JS connect callback)
    let mut config_builder = TorClientConfig::builder();

    // Storage paths (required by config validation, but not used on WASM)
    config_builder
        .storage()
        .cache_dir(CfgPath::new("/wasm/cache".to_owned()))
        .state_dir(CfgPath::new("/wasm/state".to_owned()));

    // 1b. Optional bridges: Arti will use them as entry guards and dial them
    // through the JS connect callback (e.g. a Snowflake transport).
    if let Some(bridges) = options.bridges {
        let list = config_builder.bridges().bridges();
        for i in 0..bridges.length() {
            let line = bridges
                .get(i)
                .as_string()
                .ok_or_else(|| {
                    JsTorError::config(format!("bridges[{i}] must be a string")).into_js_value()
                })?;
            let parsed: BridgeConfigBuilder = line.parse().map_err(|e| {
                JsTorError::config(format!("Invalid bridge line {i:?}: {e}")).into_js_value()
            })?;
            list.push(parsed);
        }
        info!("Configured {} bridge(s)", bridges.length());
        // Bridges (e.g. Snowflake) are slow: allow more time for a circuit
        // request to succeed (default is 60 s), and for the channel connect
        // (transport dial + TLS + Tor link handshake; default is 5 s for
        // direct connections, which is how a bridge without a pluggable
        // transport is classified).
        config_builder
            .circuit_timing()
            .request_timeout(std::time::Duration::from_secs(300));
        config_builder
            .channel()
            .connect_timeout(std::time::Duration::from_secs(120));
    }

    let config = config_builder
        .build()
        .map_err(|e| JsTorError::config(format!("Failed to build config: {}", e)).into_js_value())?;

    // 2. Create WASM runtime with JS connect function
    let mut runtime = WasmRuntime::default();
    runtime.set_connect_fn(options.connect);

    // 3. Build the client with optional custom storage
    let mut builder = ArtiTorClient::with_runtime(runtime).config(config);

    if let Some(js_storage_interface) = options.storage {
        info!("Initializing JS storage...");
        let js_storage = JsStorage::new(js_storage_interface);

        let cached_storage = CachedJsStorage::new(js_storage)
            .await
            .map_err(|e| {
                JsTorError::internal(format!("Failed to initialize storage: {:?}", e)).into_js_value()
            })?;

        // Pre-populate directory cache from fast bootstrap if available and storage is empty
        if let Some(callback) = options.fast_bootstrap {
            if let Err(e) = fast_bootstrap::maybe_fast_bootstrap(&cached_storage, callback).await {
                tracing::warn!("Fast bootstrap failed (continuing normally): {:?}", e);
            }
        }

        builder = builder.storage(cached_storage);
        info!("Storage configured (state + directory cache)");
    } else {
        error!("Storage not configured");
    }

    let tor_client = builder
        .create_unbootstrapped()
        .map_err(|e| JsTorError::internal(format!("Failed to create client: {}", e)).into_js_value())?;

    info!("TorClient created (unbootstrapped)");

    // 4. Bootstrap the client (connects to directory authorities via WS proxy)
    info!("Bootstrapping Tor client...");
    tor_client
        .bootstrap()
        .await
        .map_err(|e| JsTorError::bootstrap(format!("Bootstrap failed: {}", e)).into_js_value())?;
    info!("Bootstrap complete!");

    Ok(TorClient {
        inner: Some(tor_client),
        tls: tls::TlsConfigs::new(make_tls_config()),
        isolation: RefCell::new(IsolationGroups::default()),
        pool: Rc::new(RefCell::new(ConnPool::default())),
    })
}

/// Build a rustls ClientConfig with the Mozilla CA bundle (compiled in via webpki-roots)
/// and the pure-Rust crypto provider (rustls-rustcrypto) for WASM compatibility.
fn make_tls_config() -> futures_rustls::rustls::ClientConfig {
    use futures_rustls::rustls;

    let provider = rustls_rustcrypto::provider();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

// ============================================================================
// Fetch Implementation
// ============================================================================

/// Fetch init options from JavaScript
#[derive(Debug, Default, Deserialize)]
struct FetchInit {
    method: Option<String>,
    headers: Option<HashMap<String, String>>,
    // `body` is a JS object (bytes or a ReadableStream), not serde-decodable —
    // extracted separately via extract_body_from_js.
}

/// Perform a fetch request, returning a real browser `Response` object.
///
/// The Response is created as soon as headers arrive. Its body is a
/// `ReadableStream` that reads decoded body bytes from the Tor circuit
/// on demand (handling Content-Length, chunked, and EOF framing).
async fn fetch_impl(
    client: &ArtiTorClient<WasmRuntime>,
    url_str: &str,
    init: JsValue,
    tls_config: Arc<futures_rustls::rustls::ClientConfig>,
    isolation: Option<IsolationToken>,
    pool: Rc<RefCell<ConnPool>>,
    iso_key: Option<String>,
) -> Result<JsValue, JsValue> {
    // Parse URL
    let url = url::Url::parse(url_str)
        .map_err(|e| JsTorError::new("INVALID_URL", "validation", e.to_string(), false).into_js_value())?;

    // Parse fetch options
    let fetch_init: FetchInit = if init.is_undefined() || init.is_null() {
        FetchInit::default()
    } else {
        serde_wasm_bindgen::from_value(init.clone())
            .map_err(|e| JsTorError::new("INVALID_OPTIONS", "validation", e.to_string(), false).into_js_value())?
    };

    // Extract body and signal separately (JS objects; not handled by serde).
    let request_body = if init.is_undefined() || init.is_null() {
        fetch::RequestBody::None
    } else {
        extract_body_from_js(&init)?
    };
    let signal = extract_signal_from_js(&init)?;

    // Parse method (normalize to uppercase per Fetch spec)
    let method_upper = fetch_init.method.as_deref().map(str::to_ascii_uppercase);
    let method = match method_upper.as_deref() {
        Some("GET") | None => http::Method::GET,
        Some("POST") => http::Method::POST,
        Some("PUT") => http::Method::PUT,
        Some("DELETE") => http::Method::DELETE,
        Some("HEAD") => http::Method::HEAD,
        Some("OPTIONS") => http::Method::OPTIONS,
        Some("PATCH") => http::Method::PATCH,
        Some(other) => {
            return Err(JsTorError::new(
                "INVALID_METHOD",
                "validation",
                format!("Unsupported HTTP method: {}", other),
                false,
            )
            .into_js_value());
        }
    };

    let headers = fetch_init.headers.unwrap_or_default();

    // Get host and port
    let host = url
        .host_str()
        .ok_or_else(|| JsTorError::new("INVALID_URL", "validation", "No host in URL", false).into_js_value())?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| JsTorError::new("INVALID_URL", "validation", "No port in URL", false).into_js_value())?;
    let is_https = url.scheme() == "https";

    // Log only the origin: the full URL can carry credentials or API keys.
    info!("Fetching {}://{}:{} via Tor", url.scheme(), host, port);

    // A body we can send again (none, or bytes) may go on a pooled keep-alive
    // connection. If the server had closed it while idle (the connection was
    // found closed before any response byte), the request is sent once more
    // on a new connection: the server never read it (RFC 9112 §9.3.1), the
    // same retry browsers make. A streamed body always gets a new connection.
    let replay: Option<Option<Vec<u8>>> = match &request_body {
        fetch::RequestBody::None => Some(None),
        fetch::RequestBody::Bytes(b) => Some(Some(b.clone())),
        fetch::RequestBody::Stream(_) => None,
    };
    let pool_key: PoolKey = (iso_key, url.scheme().to_string(), host.to_string(), port);
    // A request that can't be resent only takes a recently used connection.
    let max_idle = if may_resend(&method, true, true, false) { f64::INFINITY } else { POOL_UNRESENDABLE_MAX_IDLE_MS };
    let pooled = if replay.is_some() { pool.borrow_mut().take(&pool_key, now_ms(), max_idle) } else { None };
    let reused = pooled.is_some();

    let (mut conn, mut created) = match pooled {
        Some(p) => {
            debug!("Reusing a keep-alive connection to {}:{}", host, port);
            p
        }
        None => (
            open_conn(client, host, port, isolation, is_https, Arc::clone(&tls_config), signal.as_ref()).await?,
            now_ms(),
        ),
    };

    // Perform the HTTP request — resolves as soon as headers arrive
    let shared = fetch::SharedConn::new(Rc::clone(&conn));
    let first = abortable(signal.as_ref(), async {
        fetch::exchange(shared.clone(), &url, method.clone(), headers.clone(), request_body)
            .await
            .map_err(|e| e.into_js_value())
    })
    .await;
    let aborted = signal.as_ref().is_some_and(|s| s.aborted());
    let result = match first {
        Ok(r) => r,
        // Only a request that got no answer at all is sent again.
        Err(_) if may_resend(&method, reused, shared.closed_unanswered(), aborted) => {
            debug!("Keep-alive connection to {}:{} was closed; sending on a new one", host, port);
            conn = open_conn(client, host, port, isolation, is_https, Arc::clone(&tls_config), signal.as_ref()).await?;
            created = now_ms();
            let body = match replay.clone().flatten() {
                Some(b) => fetch::RequestBody::Bytes(b),
                None => fetch::RequestBody::None,
            };
            let again = fetch::SharedConn::new(Rc::clone(&conn));
            abortable(signal.as_ref(), async {
                fetch::exchange(again, &url, method.clone(), headers.clone(), body)
                    .await
                    .map_err(|e| e.into_js_value())
            })
            .await?
        }
        // Closed with no reply but not resent: say so, rather than a generic
        // HTTP error, so a caller can tell this case apart.
        Err(_) if reused && shared.closed_unanswered() && !aborted => {
            return Err(JsTorError::closed_unanswered().into_js_value());
        }
        Err(e) => return Err(e),
    };

    let keyed = pool_key.0.is_some();
    let release = idle_limit_ms(&result.keep_alive, keyed).map(|limit| Release { pool, key: pool_key, conn, created, limit });

    // Build web_sys::Headers from the parsed headers
    let js_headers = web_sys::Headers::new()
        .map_err(|e| JsTorError::internal(format!("Failed to create Headers: {:?}", e)).into_js_value())?;
    for (key, value) in &result.headers {
        js_headers.append(key, value)
            .map_err(|e| JsTorError::internal(format!("Failed to set header {}: {:?}", key, e)).into_js_value())?;
    }

    // Convert BodyReader → futures::Stream → JS ReadableStream
    // The signal is threaded through the unfold state so abort interrupts each chunk read.
    // If the body ends exactly at its framed end, the connection goes back to the pool.
    let body_stream = futures::stream::unfold((result.body_reader, signal, release), |(mut reader, sig, release)| async move {
        let chunk = abortable(sig.as_ref(), async { reader.read_chunk().await.map_err(|e| e.into_js_value()) }).await;
        match chunk {
            Ok(Some(chunk)) => {
                let arr = js_sys::Uint8Array::from(&chunk[..]);
                Some((Ok(arr.into()), (reader, sig, release)))
            }
            Ok(None) => {
                if let Some(r) = release.filter(|_| reader.reusable()) {
                    let pooled = r.pool.borrow_mut().put(r.key.clone(), r.conn, r.created, now_ms(), r.limit);
                    if let Some((id, deadline)) = pooled {
                        arm_expiry(&r.pool, r.key, id, deadline);
                    }
                }
                None
            }
            Err(e) => Some((Err(e), (reader, sig, None))),
        }
    });
    let readable = wasm_streams::ReadableStream::from_stream(body_stream);
    let raw_readable: web_sys::ReadableStream = readable.into_raw();

    // Create ResponseInit with status + headers
    let response_init = web_sys::ResponseInit::new();
    response_init.set_status(result.status);
    response_init.set_headers(&js_headers.into());

    // Create the real browser Response
    let response = web_sys::Response::new_with_opt_readable_stream_and_init(
        Some(&raw_readable),
        &response_init,
    )
    .map_err(|e| JsTorError::internal(format!("Failed to create Response: {:?}", e)).into_js_value())?;

    Ok(response.into())
}

/// A new Tor stream to `host:port` (on the key's circuit), with TLS for https.
async fn open_conn(
    client: &ArtiTorClient<WasmRuntime>,
    host: &str,
    port: u16,
    isolation: Option<IsolationToken>,
    is_https: bool,
    tls_config: Arc<futures_rustls::rustls::ClientConfig>,
    signal: Option<&web_sys::AbortSignal>,
) -> Result<PooledConn, JsValue> {
    // Connect through Tor (circuit building can take several seconds)
    debug!("Connecting to {}:{}...", host, port);
    let stream = abortable(signal, async {
        match isolation {
            Some(token) => {
                let mut prefs = StreamPrefs::new();
                prefs.set_isolation(token);
                client.connect_with_prefs((host, port), &prefs).await
            }
            None => client.connect((host, port)).await,
        }
        .map_err(|e| JsTorError::connect_failed(&e).into_js_value())
    })
    .await?;
    debug!("Connected, making HTTP request...");
    let conn = abortable(signal, async {
        fetch::establish(stream, is_https, host, Some(tls_config)).await.map_err(|e| e.into_js_value())
    })
    .await?;
    Ok(Rc::new(RefCell::new(conn)))
}

/// Extract body from JavaScript FetchInit object
fn extract_body_from_js(init: &JsValue) -> Result<fetch::RequestBody, JsValue> {
    let body = js_sys::Reflect::get(init, &JsValue::from_str("body"))
        .map_err(|e| JsTorError::new("INVALID_OPTIONS", "validation", format!("Failed to get body: {:?}", e), false).into_js_value())?;

    if body.is_undefined() || body.is_null() {
        return Ok(fetch::RequestBody::None);
    }

    // Handle string body
    if let Some(s) = body.as_string() {
        return Ok(fetch::RequestBody::Bytes(s.into_bytes()));
    }

    // Handle Uint8Array
    if let Ok(arr) = body.clone().dyn_into::<js_sys::Uint8Array>() {
        return Ok(fetch::RequestBody::Bytes(arr.to_vec()));
    }

    // Handle ArrayBuffer
    if let Ok(buf) = body.clone().dyn_into::<js_sys::ArrayBuffer>() {
        let arr = js_sys::Uint8Array::new(&buf);
        return Ok(fetch::RequestBody::Bytes(arr.to_vec()));
    }

    // Handle a ReadableStream<Uint8Array> — streamed with chunked encoding, so
    // a large upload isn't buffered. Backpressure rides the underlying stream.
    if let Ok(rs) = body.clone().dyn_into::<web_sys::ReadableStream>() {
        use futures::StreamExt;
        let chunks = wasm_streams::ReadableStream::from_raw(rs)
            .into_stream()
            .map(|item| match item {
                Ok(chunk) => chunk
                    .dyn_into::<js_sys::Uint8Array>()
                    .map(|a| a.to_vec())
                    .map_err(|_| JsTorError::http_request(
                        "request body stream must yield Uint8Array chunks",
                    )),
                Err(e) => Err(JsTorError::http_request(format!(
                    "request body stream error: {:?}",
                    e
                ))),
            });
        return Ok(fetch::RequestBody::Stream(Box::pin(chunks)));
    }

    Err(JsTorError::new(
        "INVALID_BODY",
        "validation",
        "Body must be a string, Uint8Array, ArrayBuffer, or ReadableStream",
        false,
    )
    .into_js_value())
}

/// Read `anonOptions.isolationKey` from a JavaScript FetchInit object, if present.
///
/// Read with Reflect rather than serde so a bad type is a clear validation
/// error instead of a generic deserialization failure.
fn isolation_key_from_init(init: &JsValue) -> Result<Option<String>, JsValue> {
    let invalid = |message: &str| JsTorError::new("INVALID_OPTIONS", "validation", message, false).into_js_value();
    if init.is_undefined() || init.is_null() {
        return Ok(None);
    }
    let options = js_sys::Reflect::get(init, &JsValue::from_str("anonOptions"))
        .map_err(|_| invalid("unreadable anonOptions"))?;
    if options.is_undefined() {
        return Ok(None);
    }
    let value = js_sys::Reflect::get(&options, &JsValue::from_str("isolationKey"))
        .map_err(|_| invalid("anonOptions must be an object"))?;
    if value.is_undefined() {
        return Ok(None);
    }
    // Ill-formed UTF-16 is refused: conversion to UTF-8 would map distinct
    // keys (a lone surrogate, U+FFFD) to one group.
    value
        .dyn_ref::<js_sys::JsString>()
        .filter(|key| key.is_valid_utf16())
        .map(|key| Some(String::from(key)))
        .ok_or_else(|| invalid("anonOptions.isolationKey must be a well-formed string"))
}

/// Extract an AbortSignal from a JavaScript FetchInit object.
fn extract_signal_from_js(init: &JsValue) -> Result<Option<web_sys::AbortSignal>, JsValue> {
    if init.is_undefined() || init.is_null() {
        return Ok(None);
    }
    let signal = js_sys::Reflect::get(init, &JsValue::from_str("signal"))
        .map_err(|e| JsTorError::new("INVALID_OPTIONS", "validation", format!("Failed to get signal: {:?}", e), false).into_js_value())?;
    if signal.is_undefined() || signal.is_null() {
        return Ok(None);
    }
    signal
        .dyn_into::<web_sys::AbortSignal>()
        .map(Some)
        .map_err(|_| JsTorError::new("INVALID_OPTIONS", "validation", "signal must be an AbortSignal", false).into_js_value())
}

/// Return an abort error if the signal has already been triggered.
fn check_aborted(signal: Option<&web_sys::AbortSignal>) -> Result<(), JsValue> {
    if let Some(s) = signal {
        if s.aborted() {
            return Err(JsTorError::aborted().into_js_value());
        }
    }
    Ok(())
}

/// Run `fut` unless `signal` aborts first, in which case `fut` is dropped
/// (closing whatever stream it owns) and an abort error is returned.
async fn abortable<T>(
    signal: Option<&web_sys::AbortSignal>,
    fut: impl std::future::Future<Output = Result<T, JsValue>>,
) -> Result<T, JsValue> {
    let Some(signal) = signal else {
        return fut.await;
    };
    check_aborted(Some(signal))?;

    let (tx, rx) = futures::channel::oneshot::channel::<()>();
    let _listener = AbortListener::new(signal, Closure::once(move || {
        let _ = tx.send(());
    }))?;

    unless_aborted(rx, fut)
        .await
        .unwrap_or_else(|| Err(JsTorError::aborted().into_js_value()))
}

/// Run `fut` unless `abort` resolves first, in which case `fut` is dropped and
/// `None` is returned. `abort` is polled first, so an abort wins over I/O that
/// completes in the same wakeup.
async fn unless_aborted<F: std::future::Future>(
    abort: impl std::future::Future,
    fut: F,
) -> Option<F::Output> {
    futures::pin_mut!(abort, fut);
    match futures::future::select(abort, fut).await {
        futures::future::Either::Left(_) => None,
        futures::future::Either::Right((output, _)) => Some(output),
    }
}

/// An `abort` listener that unregisters itself before its closure is freed,
/// including when the future holding it is dropped mid-await.
struct AbortListener<'a> {
    signal: &'a web_sys::AbortSignal,
    callback: Closure<dyn FnMut()>,
}

impl<'a> AbortListener<'a> {
    fn new(signal: &'a web_sys::AbortSignal, callback: Closure<dyn FnMut()>) -> Result<Self, JsValue> {
        signal.add_event_listener_with_callback("abort", callback.as_ref().unchecked_ref())?;
        Ok(Self { signal, callback })
    }
}

impl Drop for AbortListener<'_> {
    fn drop(&mut self) {
        let _ = self
            .signal
            .remove_event_listener_with_callback("abort", self.callback.as_ref().unchecked_ref());
    }
}

// ============================================================================
// TypeScript definitions
// ============================================================================

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/**
 * Storage interface for persisting Tor client state.
 *
 * Implement this interface to provide custom storage (IndexedDB, filesystem, etc.).
 * All methods must return Promises.
 *
 * When storage is provided, the Tor client will persist guard selection and other
 * state, allowing faster reconnection across page reloads.
 *
 * @example
 * ```typescript
 * class IndexedDBStorage implements TorStorage {
 *   async get(key: string): Promise<string | null> {
 *     // Load from IndexedDB
 *   }
 *   async set(key: string, value: string): Promise<void> {
 *     // Save to IndexedDB
 *   }
 *   async delete(key: string): Promise<void> {
 *     // Delete from IndexedDB
 *   }
 *   async keys(prefix: string): Promise<string[]> {
 *     // List keys matching prefix
 *   }
 *   async tryLock(): Promise<boolean> {
 *     // addLocking is available in tor-js to solve locking with in-memory
 *     // overlay
 *     // true:   newly acquired
 *     // false:  already held
 *     // reject: couldn't lock
 *   }
 *   async unlock(): Promise<void> {
 *   }
 * }
 *
 * const options = new TorClientOptions(gatewayUrl)
 *   .withStorage(new IndexedDBStorage());
 * const client = await TorClient.create(options);
 * ```
 */
export interface TorStorage {
    /**
     * Get a value by key.
     * @param key - The storage key
     * @returns The stored value as a string, or null if not found
     */
    get(key: string): Promise<string | null>;

    /**
     * Get all key-value pairs matching a prefix.
     * @param prefix - The key prefix to match
     * @returns Array of [key, value] pairs
     */
    getAll(prefix: string): Promise<[string, string][]>;

    /**
     * Set a value by key.
     * @param key - The storage key
     * @param value - The value to store (JSON string)
     */
    set(key: string, value: string): Promise<void>;

    /**
     * Delete a value by key.
     * @param key - The storage key
     */
    delete(key: string): Promise<void>;

    /**
     * List all keys with a given prefix.
     * @param prefix - The key prefix to match
     * @returns Array of matching keys
     */
    keys(prefix: string): Promise<string[]>;

    /**
     * Try to acquire an exclusive write lock.
     * @returns true if newly acquired, false if already held.
     * Implement using Web Locks API (browser) or lock files (Node.js).
     */
    tryLock(): Promise<boolean>;

    /**
     * Release the write lock.
     */
    unlock(): Promise<void>;
}

export interface FetchInit {
    method?: string;
    headers?: Record<string, string>;
    body?: string | Uint8Array | ArrayBuffer | ReadableStream<Uint8Array>;
    signal?: AbortSignal;
    /** Per-call options, as anon-rpc spec 0.4.0 (§9.3) defines them (see FetchInit in types.ts). */
    anonOptions?: { isolationKey?: string };
}

export interface TorClient {
    /** Make an HTTP fetch request through Tor. Returns a standard Response. */
    fetch(url: string, init?: FetchInit): Promise<Response>;
    close(): Promise<void>;
}

export interface TorClientOptions {
    /**
     * Set a custom storage implementation for persistent state.
     * If not provided, in-memory storage is used (state lost on page reload).
     */
    withStorage(storage: TorStorage): TorClientOptions;
}
"#;

#[cfg(test)]
mod tests {
    use super::unless_aborted;
    use futures::channel::oneshot;
    use futures::executor::block_on;
    use futures::future::{pending, ready};
    use std::cell::Cell;
    use std::rc::Rc;

    /// A future that never completes and records when it is dropped.
    fn pending_until_dropped(dropped: Rc<Cell<bool>>) -> impl std::future::Future<Output = u8> {
        struct OnDrop(Rc<Cell<bool>>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let guard = OnDrop(dropped);
        async move {
            let _guard = guard;
            pending().await
        }
    }

    #[test]
    fn the_operation_completes_when_no_abort_comes() {
        assert_eq!(block_on(unless_aborted(pending::<()>(), ready(7))), Some(7));
    }

    #[test]
    fn an_abort_ends_the_wait_and_drops_the_operation() {
        let dropped = Rc::new(Cell::new(false));
        let (tx, rx) = oneshot::channel::<()>();
        tx.send(()).unwrap();
        let output = block_on(unless_aborted(rx, pending_until_dropped(dropped.clone())));
        assert_eq!(output, None);
        assert!(
            dropped.get(),
            "the interrupted operation, and the stream it owns, is dropped"
        );
    }

    #[test]
    fn an_abort_wins_over_an_operation_ready_in_the_same_wakeup() {
        assert_eq!(block_on(unless_aborted(ready(()), ready(7))), None);
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;
    use std::pin::Pin;

    /// An open connection: reads stay pending.
    struct Open;
    impl futures::io::AsyncRead for Open {
        fn poll_read(self: Pin<&mut Self>, _: &mut std::task::Context<'_>, _: &mut [u8]) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }
    }
    impl futures::io::AsyncWrite for Open {
        fn poll_write(self: Pin<&mut Self>, _: &mut std::task::Context<'_>, b: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn conn() -> PooledConn {
        Rc::new(RefCell::new(Box::new(Open) as fetch::BoxedConn))
    }
    fn key(k: Option<&str>) -> PoolKey {
        (k.map(String::from), "https".into(), "rpc.example".into(), 443)
    }
    fn put(p: &mut ConnPool, k: PoolKey, c: PooledConn, created: f64, now: f64) -> Option<(u64, f64)> {
        p.put(k, c, created, now, POOL_IDLE_MS)
    }

    /// A connection the server has closed: reads return EOF.
    struct Closed;
    impl futures::io::AsyncRead for Closed {
        fn poll_read(self: Pin<&mut Self>, _: &mut std::task::Context<'_>, _: &mut [u8]) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(0))
        }
    }
    impl futures::io::AsyncWrite for Closed {
        fn poll_write(self: Pin<&mut Self>, _: &mut std::task::Context<'_>, b: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn a_connection_is_reused_only_under_its_own_key() {
        let mut p = ConnPool::default();
        put(&mut p, key(Some("addr:a")), conn(), 0.0, 0.0);
        assert!(p.take(&key(Some("addr:b")), 1.0, f64::INFINITY).is_none());
        assert!(p.take(&key(None), 1.0, f64::INFINITY).is_none());
        assert!(p.take(&key(Some("addr:a")), 1.0, f64::INFINITY).is_some());
        assert!(p.take(&key(Some("addr:a")), 1.0, f64::INFINITY).is_none(), "taken once");
    }

    #[test]
    fn idle_and_old_connections_are_not_taken() {
        let mut p = ConnPool::default();
        put(&mut p, key(None), conn(), 0.0, 0.0);
        assert!(p.take(&key(None), POOL_IDLE_MS, f64::INFINITY).is_none(), "idle too long");
        put(&mut p, key(None), conn(), 0.0, POOL_MAX_AGE_MS - 1.0);
        assert!(p.take(&key(None), POOL_MAX_AGE_MS + 1.0, f64::INFINITY).is_none(), "too old");
        assert!(put(&mut p, key(None), conn(), 0.0, POOL_MAX_AGE_MS).is_none(), "not pooled past max age");
    }

    #[test]
    fn the_deadline_is_the_earlier_of_idle_and_age_limits() {
        let mut p = ConnPool::default();
        assert_eq!(put(&mut p, key(None), conn(), 0.0, 10.0).map(|(_, d)| d), Some(10.0 + POOL_IDLE_MS));
        let late = POOL_MAX_AGE_MS - 1000.0;
        assert_eq!(put(&mut p, key(None), conn(), 0.0, late).map(|(_, d)| d), Some(POOL_MAX_AGE_MS));
    }

    #[test]
    fn the_server_idle_timeout_and_the_key_set_the_idle_limit() {
        assert_eq!(idle_limit_ms(&fetch::KeepAlive::No, false), None);
        assert_eq!(idle_limit_ms(&fetch::KeepAlive::Yes(None), false), Some(POOL_IDLE_MS));
        assert_eq!(idle_limit_ms(&fetch::KeepAlive::Yes(None), true), Some(POOL_IDLE_MS_KEYED));
        assert_eq!(idle_limit_ms(&fetch::KeepAlive::Yes(Some(5000)), false), Some(4000.0));
        assert_eq!(idle_limit_ms(&fetch::KeepAlive::Yes(Some(60_000)), true), Some(POOL_IDLE_MS_KEYED));
        assert_eq!(idle_limit_ms(&fetch::KeepAlive::Yes(Some(1000)), false), None);
    }

    #[test]
    fn at_most_a_few_idle_connections_per_origin_and_key() {
        let mut p = ConnPool::default();
        for _ in 0..10 {
            put(&mut p, key(None), conn(), 0.0, 0.0);
        }
        assert_eq!(p.idle[&key(None)].len(), POOL_PER_ORIGIN_KEY);
    }

    /// One key's activity must never close another key's connection: a server
    /// would see the close at the moment of the other key's request.
    #[test]
    fn another_keys_activity_leaves_this_keys_connections_alone() {
        let mut p = ConnPool::default();
        put(&mut p, key(Some("addr:a")), conn(), 0.0, 0.0);
        // a's connection is past its deadline, but only its own timer removes it.
        let late = POOL_IDLE_MS + 1.0;
        assert!(p.take(&key(Some("addr:b")), late, f64::INFINITY).is_none());
        put(&mut p, key(Some("addr:b")), conn(), late, late);
        assert_eq!(p.idle[&key(Some("addr:a"))].len(), 1, "b's take and put left a alone");
    }

    #[test]
    fn a_full_pool_refuses_instead_of_evicting() {
        let mut p = ConnPool::default();
        for i in 0..100 {
            put(&mut p, key(Some(&format!("fresh:{i}"))), conn(), i as f64, i as f64);
        }
        assert_eq!(p.len(), POOL_MAX_IDLE);
        assert!(p.idle.contains_key(&key(Some("fresh:0"))), "earlier keys keep their connections");
        assert!(!p.idle.contains_key(&key(Some("fresh:99"))), "the new one wasn't pooled");
    }

    #[test]
    fn expiry_removes_only_its_own_connection() {
        let mut p = ConnPool::default();
        let (a, _) = put(&mut p, key(None), conn(), 0.0, 0.0).unwrap();
        let (_b, _) = put(&mut p, key(None), conn(), 0.0, 1.0).unwrap();
        p.expire(&key(None), a);
        assert_eq!(p.len(), 1);
        p.expire(&key(None), a);
        assert_eq!(p.len(), 1, "expiring twice is harmless");
        p.clear();
        assert_eq!(p.len(), 0);
        assert!(p.idle.is_empty());
    }

    #[test]
    fn a_connection_the_server_closed_is_not_taken() {
        let mut p = ConnPool::default();
        let open = conn();
        put(&mut p, key(None), Rc::clone(&open), 0.0, 0.0);
        put(&mut p, key(None), Rc::new(RefCell::new(Box::new(Closed) as fetch::BoxedConn)), 0.0, 1.0);
        let (got, _) = p.take(&key(None), 2.0, f64::INFINITY).expect("the open one is still there");
        assert!(Rc::ptr_eq(&got, &open), "the closed one (most recent) was skipped");
        assert!(p.take(&key(None), 2.0, f64::INFINITY).is_none());
    }

    #[test]
    fn a_request_that_cannot_be_resent_only_takes_a_recently_used_connection() {
        let mut p = ConnPool::default();
        put(&mut p, key(None), conn(), 0.0, 0.0);
        let limit = POOL_UNRESENDABLE_MAX_IDLE_MS;
        assert!(p.take(&key(None), limit, limit).is_none(), "idle too long for a POST");
        assert!(p.take(&key(None), limit, f64::INFINITY).is_some(), "but still there for a GET");
        put(&mut p, key(None), conn(), 0.0, 10.0);
        assert!(p.take(&key(None), 10.0 + limit - 1.0, limit).is_some());
    }

    #[test]
    fn nothing_is_pooled_after_close() {
        let mut p = ConnPool::default();
        put(&mut p, key(None), conn(), 0.0, 0.0);
        p.clear();
        assert!(put(&mut p, key(None), conn(), 1.0, 1.0).is_none(), "a response finishing after close() isn't pooled");
        assert_eq!(p.len(), 0);
    }

    #[test]
    fn only_safe_methods_are_resent() {
        use http::Method;
        for m in [Method::GET, Method::HEAD, Method::OPTIONS, Method::TRACE] {
            assert!(may_resend(&m, true, true, false), "{m}");
        }
        for m in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
            assert!(!may_resend(&m, true, true, false), "{m} is never resent");
        }
        assert!(!may_resend(&Method::GET, false, true, false), "not on a fresh connection");
        assert!(!may_resend(&Method::GET, true, false, false), "not after any answer");
        assert!(!may_resend(&Method::GET, true, true, true), "not after an abort");
    }
}

// Run with `npm run test:wasm`: the expiry timer needs a JS event loop.
#[cfg(all(test, target_arch = "wasm32"))]
mod pool_timer_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    struct Open;
    impl futures::io::AsyncRead for Open {
        fn poll_read(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, _: &mut [u8]) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }
    }
    impl futures::io::AsyncWrite for Open {
        fn poll_write(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, b: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_close(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn key(k: &str) -> PoolKey {
        (Some(k.to_string()), "https".into(), "rpc.example".into(), 443)
    }

    #[wasm_bindgen_test]
    async fn an_idle_connection_closes_at_its_own_deadline() {
        let pool = Rc::new(RefCell::new(ConnPool::default()));
        let conn: PooledConn = Rc::new(RefCell::new(Box::new(Open) as fetch::BoxedConn));
        let weak_conn = Rc::downgrade(&conn);
        let now = now_ms();
        let (id, deadline) = pool.borrow_mut().put(key("a"), conn, now, now, 30.0).unwrap();
        let other = pool.borrow_mut().put(key("b"), Rc::new(RefCell::new(Box::new(Open) as fetch::BoxedConn)), now, now, 10_000.0);
        arm_expiry(&pool, key("a"), id, deadline);
        assert!(weak_conn.upgrade().is_some(), "still pooled before the deadline");
        gloo_timers::future::TimeoutFuture::new(80).await;
        assert!(weak_conn.upgrade().is_none(), "dropped (closed) at its deadline, with no other pool activity");
        assert!(other.is_some() && pool.borrow().len() == 1, "the other key's connection is untouched");
    }

    #[wasm_bindgen_test]
    async fn a_timer_outliving_its_pool_is_harmless() {
        let pool = Rc::new(RefCell::new(ConnPool::default()));
        let now = now_ms();
        let (id, deadline) = pool
            .borrow_mut()
            .put(key("a"), Rc::new(RefCell::new(Box::new(Open) as fetch::BoxedConn)), now, now, 20.0)
            .unwrap();
        arm_expiry(&pool, key("a"), id, deadline);
        drop(pool);
        gloo_timers::future::TimeoutFuture::new(50).await;
    }
}
