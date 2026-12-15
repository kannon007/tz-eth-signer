//! Hardened HTTP/1.1 + HTTP/2 + mTLS listener with pre-auth TLS handshake isolation,
//! HTTP/1 header/idle timeouts, HTTP/2 stream limits, and deterministic graceful shutdown drain.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::Router;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify, Semaphore};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

#[derive(Debug, Clone, Copy)]
pub struct ServerLimits {
    pub max_conns: usize,
    pub max_tls_handshakes: usize,
    pub tls_handshake_timeout: Duration,
    pub http1_header_read_timeout: Duration,
    pub http_idle_timeout: Duration,
    pub http2_max_concurrent_streams: u32,
    pub http2_keep_alive_interval: Duration,
    pub http2_keep_alive_timeout: Duration,
    pub graceful_drain_timeout: Duration,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_conns: 256,
            max_tls_handshakes: 128,
            tls_handshake_timeout: Duration::from_secs(3),
            http1_header_read_timeout: Duration::from_secs(10),
            http_idle_timeout: Duration::from_secs(120),
            http2_max_concurrent_streams: 64,
            http2_keep_alive_interval: Duration::from_secs(30),
            http2_keep_alive_timeout: Duration::from_secs(10),
            graceful_drain_timeout: Duration::from_secs(15),
        }
    }
}

struct ActiveDrain {
    active: AtomicUsize,
    zero: Notify,
}

impl ActiveDrain {
    fn new() -> Self { Self { active: AtomicUsize::new(0), zero: Notify::new() } }
    fn enter(self: &Arc<Self>) -> ActiveDrainGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        ActiveDrainGuard { drain: Arc::clone(self) }
    }
    async fn wait_zero(&self) {
        loop {
            let notified = self.zero.notified();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct ActiveDrainGuard {
    drain: Arc<ActiveDrain>,
}

impl Drop for ActiveDrainGuard {
    fn drop(&mut self) {
        if self.drain.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drain.zero.notify_waiters();
        }
    }
}

struct IdleTimeoutIo<T> {
    inner: T,
    timeout: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl<T> IdleTimeoutIo<T> {
    fn new(inner: T, timeout: Duration) -> Self {
        Self { inner, timeout, sleep: Box::pin(tokio::time::sleep(timeout)) }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for IdleTimeoutIo<T> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(res) => {
                this.sleep.as_mut().reset(tokio::time::Instant::now() + this.timeout);
                Poll::Ready(res)
            }
            Poll::Pending => {
                if this.sleep.as_mut().poll(cx).is_ready() {
                    Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "connection idle timeout")))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for IdleTimeoutIo<T> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(res) => {
                this.sleep.as_mut().reset(tokio::time::Instant::now() + this.timeout);
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn build_conn_builder(limits: &ServerLimits) -> AutoConnBuilder<TokioExecutor> {
    let mut builder = AutoConnBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.http1_header_read_timeout)
        .max_headers(100);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(limits.http2_max_concurrent_streams)
        .keep_alive_interval(Some(limits.http2_keep_alive_interval))
        .keep_alive_timeout(limits.http2_keep_alive_timeout);
    builder
}

fn is_transient_accept_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Serves `router` over `listener` with default hardened DoS limits and graceful drain.
pub async fn serve_listener(
    listener: TcpListener,
    router: Router,
    tls_config: Option<Arc<ServerConfig>>,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    serve_listener_with_limits(listener, router, tls_config, shutdown, ServerLimits::default()).await
}

/// Serves `router` with isolated pre-auth TLS handshake semaphore, active connection cap,
/// HTTP/1 header & idle timeouts, HTTP/2 `max_concurrent_streams`, and graceful shutdown drain.
pub async fn serve_listener_with_limits(
    listener: TcpListener,
    router: Router,
    tls_config: Option<Arc<ServerConfig>>,
    mut shutdown: watch::Receiver<bool>,
    limits: ServerLimits,
) -> io::Result<()> {
    let acceptor = tls_config.map(TlsAcceptor::from);
    let handshake_sem = Arc::new(Semaphore::new(limits.max_tls_handshakes));
    let conn_sem = Arc::new(Semaphore::new(limits.max_conns));
    let drain = Arc::new(ActiveDrain::new());

    loop {
        if *shutdown.borrow() {
            break;
        }
        let (stream, _) = tokio::select! {
            res = listener.accept() => match res {
                Ok(conn) => conn,
                Err(e) if is_transient_accept_error(&e) => continue,
                Err(e) => {
                    eprintln!("tz-signer-http accept error (backing off 50ms): {e}");
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                        _ = wait_for_shutdown(&mut shutdown) => break,
                    }
                }
            },
            _ = wait_for_shutdown(&mut shutdown) => break,
        };
        let _ = stream.set_nodelay(true);

        if let Some(acceptor) = acceptor.clone() {
            let Ok(hs_permit) = Arc::clone(&handshake_sem).try_acquire_owned() else { continue; };
            let (app, conn_sem, drain, mut shutdown_rx) =
                (router.clone(), Arc::clone(&conn_sem), Arc::clone(&drain), shutdown.clone());
            tokio::spawn(async move {
                let tls_res = tokio::select! {
                    r = tokio::time::timeout(limits.tls_handshake_timeout, acceptor.accept(stream)) => r,
                    _ = wait_for_shutdown(&mut shutdown_rx) => return,
                };
                drop(hs_permit);
                let Ok(Ok(tls_stream)) = tls_res else { return; };
                let _drain_guard = drain.enter();
                if *shutdown_rx.borrow() { return; }
                let Ok(_conn_permit) = conn_sem.try_acquire_owned() else { return; };
                serve_authenticated_io(
                    IdleTimeoutIo::new(tls_stream, limits.http_idle_timeout),
                    app,
                    &limits,
                    shutdown_rx,
                )
                .await;
            });
        } else {
            let Ok(conn_permit) = Arc::clone(&conn_sem).try_acquire_owned() else { continue; };
            let (app, drain, shutdown_rx) = (router.clone(), Arc::clone(&drain), shutdown.clone());
            tokio::spawn(async move {
                let _conn_permit = conn_permit;
                let _drain_guard = drain.enter();
                if *shutdown_rx.borrow() { return; }
                serve_authenticated_io(
                    IdleTimeoutIo::new(stream, limits.http_idle_timeout),
                    app,
                    &limits,
                    shutdown_rx,
                )
                .await;
            });
        }
    }

    let _ = tokio::time::timeout(limits.graceful_drain_timeout, drain.wait_zero()).await;
    Ok(())
}

async fn serve_authenticated_io<I>(
    io: I,
    app: Router,
    limits: &ServerLimits,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
        let app = app.clone();
        async move { app.oneshot(req.map(Body::new)).await }
    });
    let builder = build_conn_builder(limits);
    let mut conn = Box::pin(builder.serve_connection(TokioIo::new(io), svc).into_owned());
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = wait_for_shutdown(&mut shutdown_rx) => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}
