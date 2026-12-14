use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener as StdListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use serde::Serialize;
use serde_json::json;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};

use crate::jail;
use crate::pool::Pool;
use crate::snapshot::Workspace;
use crate::types::*;

const MAX_RUNNING: usize = 4; // each may use 256 MB
const MAX_WAITING: usize = 32;
const MAX_SESSIONS: usize = 16; // each may hold 64 MB of files
const SESSION_IDLE: Duration = Duration::from_secs(10 * 60);

struct Session {
    workspace: Arc<AsyncMutex<Workspace>>, // locked during a run: one at a time
    last_used: Instant,
}

struct App {
    pool: Pool,
    sessions: Mutex<HashMap<String, Session>>,
    running: Arc<Semaphore>,
    admitted: Arc<Semaphore>, // running + waiting
}

impl App {
    fn sessions(&self) -> MutexGuard<'_, HashMap<String, Session>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    // Full queue: say no at once, don't let work pile up.
    fn admit(&self) -> Result<OwnedSemaphorePermit, ApiError> {
        self.admitted.clone().try_acquire_owned().map_err(|_| ApiError::busy("queue is full"))
    }

    async fn slot(&self) -> OwnedSemaphorePermit {
        self.running.clone().acquire_owned().await.expect("never closed")
    }
}

// ---- Errors ----

struct ApiError(StatusCode, String);

impl ApiError {
    fn busy(message: &str) -> Self {
        ApiError(StatusCode::SERVICE_UNAVAILABLE, message.into())
    }
    fn no_session() -> Self {
        ApiError(StatusCode::NOT_FOUND, "no such session".into())
    }
}

impl From<io::Error> for ApiError {
    fn from(e: io::Error) -> Self {
        let status = match e.kind() {
            io::ErrorKind::InvalidInput | io::ErrorKind::ArgumentListTooLong => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(status, e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

// ---- Handlers ----

// What goes over the wire. Output is base64, because it can be any bytes.
#[derive(Serialize)]
struct Reply {
    reason: ExitReason,
    stdout: String,
    stderr: String,
    stdout_total: u64,
    stderr_total: u64,
    duration_ms: f64,
    cpu_ms: f64,
    memory_peak: u64,
}

impl From<ExecReceipt> for Reply {
    fn from(r: ExecReceipt) -> Self {
        Reply {
            reason: r.reason,
            stdout: BASE64.encode(&r.stdout),
            stderr: BASE64.encode(&r.stderr),
            stdout_total: r.stdout_total,
            stderr_total: r.stderr_total,
            duration_ms: r.duration.as_secs_f64() * 1000.0,
            cpu_ms: r.usage.cpu_time.as_secs_f64() * 1000.0,
            memory_peak: r.usage.memory_peak,
        }
    }
}

// Run blocking code on a thread where blocking is allowed.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, ApiError> {
    let result = tokio::task::spawn_blocking(work).await;
    Ok(result.map_err(io::Error::other)??)
}

// One command in a fresh workspace, which is thrown away afterwards.
async fn exec_once(
    State(app): State<Arc<App>>,
    Json(req): Json<ExecRequest>,
) -> Result<Json<Reply>, ApiError> {
    let admitted = app.admit()?;
    let slot = app.slot().await;
    let receipt = blocking(move || {
        // Permits live in here: if the client hangs up, the run still counts until it ends
        let _permits = (admitted, slot);
        let workspace = app.pool.take()?;
        jail::run(&req, &workspace.path())
    })
    .await?;
    Ok(Json(receipt.into()))
}

async fn create_session(State(app): State<Arc<App>>) -> Result<Json<serde_json::Value>, ApiError> {
    let id = blocking(move || {
        let workspace = app.pool.take()?;
        let id = fs::read_to_string("/proc/sys/kernel/random/uuid")?.trim().to_string();
        let mut sessions = app.sessions();
        if sessions.len() >= MAX_SESSIONS {
            return Ok(None);
        }
        let workspace = Arc::new(AsyncMutex::new(workspace));
        sessions.insert(id.clone(), Session { workspace, last_used: Instant::now() });
        Ok(Some(id))
    })
    .await?
    .ok_or_else(|| ApiError::busy("too many sessions"))?;
    Ok(Json(json!({ "id": id })))
}

async fn exec_in_session(
    State(app): State<Arc<App>>,
    UrlPath(id): UrlPath<String>,
    Json(req): Json<ExecRequest>,
) -> Result<Json<Reply>, ApiError> {
    let admitted = app.admit()?;
    let workspace = {
        let mut sessions = app.sessions();
        let session = sessions.get_mut(&id).ok_or_else(ApiError::no_session)?;
        session.last_used = Instant::now();
        session.workspace.clone()
    };
    // First our turn in this session, then a running slot
    let workspace = workspace.lock_owned().await;
    let slot = app.slot().await;
    let receipt = blocking(move || {
        let _permits = (admitted, slot);
        jail::run(&req, &workspace.path())
    })
    .await?;
    Ok(Json(receipt.into()))
}

async fn delete_session(
    State(app): State<Arc<App>>,
    UrlPath(id): UrlPath<String>,
) -> Result<StatusCode, ApiError> {
    let session = app.sessions().remove(&id).ok_or_else(ApiError::no_session)?;
    // If a command is still running, it holds the workspace until it ends
    blocking(move || Ok(drop(session))).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- Start and stop ----

async fn remove_idle_sessions(app: Arc<App>) {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let idle: Vec<Session> = app
            .sessions()
            .extract_if(|_, s| {
                // count 1 = only the map holds it, so nothing is running in it
                s.last_used.elapsed() > SESSION_IDLE && Arc::strong_count(&s.workspace) == 1
            })
            .map(|(_, session)| session)
            .collect();
        let _ = blocking(move || Ok(drop(idle))).await;
    }
}

fn bind(socket: &Path) -> io::Result<StdListener> {
    if UnixStream::connect(socket).is_ok() {
        return Err(io::Error::new(io::ErrorKind::AddrInUse, "a server is already running here"));
    }
    // Nobody answers: if it is a socket, a crashed server left it behind
    if fs::symlink_metadata(socket).is_ok_and(|m| m.file_type().is_socket()) {
        fs::remove_file(socket)?;
    }
    // SAFETY: plain syscalls. Only our user may connect, from the first moment.
    let old = unsafe { libc::umask(0o177) };
    let listener = StdListener::bind(socket);
    unsafe { libc::umask(old) };
    let listener = listener?;
    listener.set_nonblocking(true)?; // tokio needs this
    Ok(listener)
}

pub fn serve(socket: &Path, base: PathBuf) -> io::Result<()> {
    // Broken setup? Find out now, not at the first request
    let test = ExecRequest { argv: vec!["true".into()] };
    let receipt = jail::run(&test, &Workspace::create(&base)?.path())?;
    if receipt.reason != ExitReason::Exited(0) {
        return Err(io::Error::other(format!("self-test failed: {receipt:?}")));
    }

    let listener = bind(socket)?;
    let app = Arc::new(App {
        pool: Pool::new(base, MAX_RUNNING),
        sessions: Mutex::default(),
        running: Arc::new(Semaphore::new(MAX_RUNNING)),
        admitted: Arc::new(Semaphore::new(MAX_RUNNING + MAX_WAITING)),
    });
    let result = tokio::runtime::Runtime::new()?.block_on(serve_until_signal(listener, app));
    let _ = fs::remove_file(socket);
    result
}

async fn serve_until_signal(listener: StdListener, app: Arc<App>) -> io::Result<()> {
    let listener = tokio::net::UnixListener::from_std(listener)?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let stop = async move {
        tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
        eprintln!("stopping: finishing the commands that are running");
    };

    tokio::spawn(remove_idle_sessions(app.clone()));
    let router = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/exec", post(exec_once))
        .route("/sessions", post(create_session))
        .route("/sessions/{id}", delete(delete_session))
        .route("/sessions/{id}/exec", post(exec_in_session))
        .with_state(app);
    eprintln!("ready");
    axum::serve(listener, router).with_graceful_shutdown(stop).await
}