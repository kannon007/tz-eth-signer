use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tz_signer_wire::{
    Encoder, GetPubkeysResponse, SignBatchRequest, SignBatchResponse, SignItemResult,
    SignRequestItem, StatusResponse, TaErrorCode, TaResult, WireDecode, WireEncode, CMD_ADMIN,
    CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT, CMD_SIGN_BATCH, MAX_BATCH_SIZE,
};

use crate::transport::{TeeError, TeeTransport};

/// Hard cap on queued pending signing requests to prevent unbounded memory growth under DoS.
pub const DEFAULT_MAX_QUEUE_DEPTH: usize = 1024;
/// Default upper bound for an HTTP worker waiting on its Group Commit reply channel (RT-07).
/// Sized generously (300s) to accommodate worst-case single-commit emulation baselines while
/// preventing permanent hangs if a TA call ever stalls.
pub const DEFAULT_SIGN_REPLY_TIMEOUT: Duration = Duration::from_secs(300);
/// Hard cap on cumulative canonical wire bytes per `CMD_SIGN_BATCH` (B-02).
/// Kept strictly below TA's `MAX_WIRE_MESSAGE_SIZE` (4 MiB) and `MAX_DECODE_ALLOC_BYTES` (2 MiB)
/// so multiple large payloads never overflow TA decode limits and fail innocent batch peers.
pub const MAX_BATCH_WIRE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub enum ScheduleError {
    QueueFull,
    Shutdown,
    TimedOut,
    InvalidWireItem(String),
    TaCommandError(TaErrorCode),
    Transport(String),
    ProtocolMismatch(String),
}

impl std::fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScheduleError::QueueFull => write!(f, "signing queue full"),
            ScheduleError::Shutdown => write!(f, "scheduler shutting down"),
            ScheduleError::TimedOut => write!(f, "timed out waiting for TA signing reply"),
            ScheduleError::InvalidWireItem(e) => write!(f, "invalid signing request: {e}"),
            ScheduleError::TaCommandError(code) => write!(f, "TA command error: {code:?}"),
            ScheduleError::Transport(e) => write!(f, "TEE transport error: {e}"),
            ScheduleError::ProtocolMismatch(e) => write!(f, "wire protocol error: {e}"),
        }
    }
}

/// Snapshot of Group Commit scheduler and signing outcome metrics (for `/api/v1/tz/stats` & `/metrics`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SchedulerStatsSnapshot {
    pub max_batch_size: usize,
    pub total_batches: u64,
    pub total_signed_items: u64,
    pub single_item_batches: u64,
    pub multi_item_batches: u64,
    pub max_batch_observed: u64,
    pub queue_full_rejects: u64,
    pub ta_error_batches: u64,
    pub sign_succeeded_total: u64,
    pub sign_slashing_rejected_total: u64,
    pub sign_policy_rejected_total: u64,
    pub sign_unknown_pubkey_total: u64,
    pub sign_invalid_request_total: u64,
    pub sign_internal_error_total: u64,
    pub tls_handshake_errors_total: u64,
}

struct PendingSign {
    item: SignRequestItem,
    wire_len: usize,
    reply_tx: mpsc::SyncSender<Result<SignItemResult, ScheduleError>>,
}

struct QueueState {
    pending: VecDeque<PendingSign>,
    shutdown: bool,
}

struct SchedulerInner<T: TeeTransport> {
    transport: T,
    max_batch_size: usize,
    max_queue_depth: usize,
    reply_timeout: Duration,
    queue: Mutex<QueueState>,
    not_empty: Condvar,
    // Atomic metrics
    total_batches: AtomicU64,
    total_signed_items: AtomicU64,
    single_item_batches: AtomicU64,
    multi_item_batches: AtomicU64,
    max_batch_observed: AtomicU64,
    queue_full_rejects: AtomicU64,
    ta_error_batches: AtomicU64,
    sign_succeeded_total: AtomicU64,
    sign_slashing_rejected_total: AtomicU64,
    sign_policy_rejected_total: AtomicU64,
    sign_unknown_pubkey_total: AtomicU64,
    sign_invalid_request_total: AtomicU64,
    sign_internal_error_total: AtomicU64,
    tls_handshake_errors_total: AtomicU64,
    stopped: AtomicBool,
}

impl<T: TeeTransport> SchedulerInner<T> {
    fn mark_stopped_and_drain(&self) {
        self.stopped.store(true, Ordering::Release);
        let mut q = match self.queue.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        q.shutdown = true;
        while let Some(entry) = q.pending.pop_front() {
            let _ = entry.reply_tx.send(Err(ScheduleError::Shutdown));
        }
        self.not_empty.notify_all();
    }
}

/// Self-clocking, zero-added-latency Group Commit scheduler for `tz-signer-ta`.
///
/// Behavior:
/// - When the TA is idle, the first arriving signing request wakes the dispatcher thread
///   immediately (0ms added delay) and dispatches `CMD_SIGN_BATCH` with 1 item.
/// - While that RPMB commit is in-flight inside Secure World, any concurrent signing requests
///   accumulate in the bounded queue and are swept into the very next `CMD_SIGN_BATCH` call
///   (up to `max_batch_size <= 64`) in a single RPMB transaction.
/// - Each queued item is strictly index-paired with its dedicated one-shot reply channel
///   (`batch[i].reply_tx <-> resp.results[i]`), making cross-validator misrouting impossible.
pub struct GroupCommitScheduler<T: TeeTransport + 'static> {
    inner: Arc<SchedulerInner<T>>,
    worker: Option<JoinHandle<()>>,
}

impl<T: TeeTransport + 'static> GroupCommitScheduler<T> {
    pub fn new(transport: T, max_batch_size: usize, max_queue_depth: usize) -> Self {
        Self::with_reply_timeout(
            transport,
            max_batch_size,
            max_queue_depth,
            DEFAULT_SIGN_REPLY_TIMEOUT,
        )
    }

    pub fn with_reply_timeout(
        transport: T,
        max_batch_size: usize,
        max_queue_depth: usize,
        reply_timeout: Duration,
    ) -> Self {
        let clamped_batch = max_batch_size.clamp(1, MAX_BATCH_SIZE);
        let clamped_queue = max_queue_depth.max(clamped_batch);

        let inner = Arc::new(SchedulerInner {
            transport,
            max_batch_size: clamped_batch,
            max_queue_depth: clamped_queue,
            reply_timeout,
            queue: Mutex::new(QueueState {
                pending: VecDeque::with_capacity(clamped_batch),
                shutdown: false,
            }),
            not_empty: Condvar::new(),
            total_batches: AtomicU64::new(0),
            total_signed_items: AtomicU64::new(0),
            single_item_batches: AtomicU64::new(0),
            multi_item_batches: AtomicU64::new(0),
            max_batch_observed: AtomicU64::new(0),
            queue_full_rejects: AtomicU64::new(0),
            ta_error_batches: AtomicU64::new(0),
            sign_succeeded_total: AtomicU64::new(0),
            sign_slashing_rejected_total: AtomicU64::new(0),
            sign_policy_rejected_total: AtomicU64::new(0),
            sign_unknown_pubkey_total: AtomicU64::new(0),
            sign_invalid_request_total: AtomicU64::new(0),
            sign_internal_error_total: AtomicU64::new(0),
            tls_handshake_errors_total: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
        });

        let worker_inner = Arc::clone(&inner);
        let worker = thread::Builder::new()
            .name("tz-group-commit".to_string())
            .spawn(move || dispatcher_loop(worker_inner))
            .expect("failed to spawn group commit dispatcher thread");

        Self {
            inner,
            worker: Some(worker),
        }
    }

    /// Returns `true` if the background Group Commit dispatcher has exited or been shut down.
    pub fn is_stopped(&self) -> bool {
        self.inner.stopped.load(Ordering::Acquire)
    }

    /// Enqueues a single signing request into the self-clocking Group Commit batcher and
    /// blocks until its exact index-correlated result returns from Secure World (or times out).
    ///
    /// Pre-validates canonical wire bounds ONCE before enqueueing (B-02 / RT-07) so a single
    /// malformed or oversized request can NEVER poison concurrent validators batched into
    /// `CMD_SIGN_BATCH`.
    pub fn sign(&self, item: SignRequestItem) -> Result<SignItemResult, ScheduleError> {
        if self.is_stopped() {
            return Err(ScheduleError::Shutdown);
        }

        let wire_bytes = item.to_bytes();
        if wire_bytes.len() > MAX_BATCH_WIRE_BYTES {
            return Err(ScheduleError::InvalidWireItem(format!(
                "encoded signing item ({} bytes) exceeds max batch wire budget ({MAX_BATCH_WIRE_BYTES})",
                wire_bytes.len()
            )));
        }
        SignRequestItem::from_bytes(&wire_bytes)
            .map_err(|e| ScheduleError::InvalidWireItem(format!("wire validation failed: {e}")))?;
        let wire_len = wire_bytes.len();

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        {
            let mut q = self
                .inner
                .queue
                .lock()
                .map_err(|_| ScheduleError::Transport("queue mutex poisoned".to_string()))?;
            if q.shutdown || self.is_stopped() {
                return Err(ScheduleError::Shutdown);
            }
            if q.pending.len() >= self.inner.max_queue_depth {
                self.inner
                    .queue_full_rejects
                    .fetch_add(1, Ordering::Relaxed);
                return Err(ScheduleError::QueueFull);
            }
            q.pending.push_back(PendingSign {
                item,
                wire_len,
                reply_tx,
            });
            self.inner.not_empty.notify_one();
        }
        match reply_rx.recv_timeout(self.inner.reply_timeout) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(ScheduleError::TimedOut),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(ScheduleError::Shutdown),
        }
    }

    /// Calls `CMD_GET_PUBKEYS` directly on the TA transport (serialized by OP-TEE + session mutex).
    pub fn get_pubkeys(&self) -> Result<GetPubkeysResponse, ScheduleError> {
        // Send canonical 5-byte TZS1 header so OP-TEE MemrefInput is always non-empty / non-null.
        let hdr = Encoder::with_header().into_vec();
        let raw = self
            .inner
            .transport
            .invoke(CMD_GET_PUBKEYS, &hdr)
            .map_err(|e| ScheduleError::Transport(e.0))?;
        decode_ta_result::<GetPubkeysResponse>(&raw)
    }

    /// Calls `CMD_GET_STATUS` directly on the TA transport.
    pub fn get_status(&self) -> Result<StatusResponse, ScheduleError> {
        let hdr = Encoder::with_header().into_vec();
        let raw = self
            .inner
            .transport
            .invoke(CMD_GET_STATUS, &hdr)
            .map_err(|e| ScheduleError::Transport(e.0))?;
        decode_ta_result::<StatusResponse>(&raw)
    }

    /// Forwards an opaque framed `CMD_INIT` binary payload untouched to the TA and returns raw response bytes.
    pub fn forward_init_raw(&self, framed_payload: &[u8]) -> Result<Vec<u8>, TeeError> {
        self.inner.transport.invoke(CMD_INIT, framed_payload)
    }

    /// Forwards an opaque signed `CMD_ADMIN` binary payload untouched to the TA and returns raw response bytes.
    pub fn forward_admin_raw(&self, framed_payload: &[u8]) -> Result<Vec<u8>, TeeError> {
        self.inner.transport.invoke(CMD_ADMIN, framed_payload)
    }

    pub fn record_sign_succeeded(&self) {
        self.inner
            .sign_succeeded_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_sign_slashing_rejected(&self) {
        self.inner
            .sign_slashing_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_sign_policy_rejected(&self) {
        self.inner
            .sign_policy_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_sign_unknown_pubkey(&self) {
        self.inner
            .sign_unknown_pubkey_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_sign_invalid_request(&self) {
        self.inner
            .sign_invalid_request_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_sign_internal_error(&self) {
        self.inner
            .sign_internal_error_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tls_handshake_error(&self) {
        self.inner
            .tls_handshake_errors_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn stats(&self) -> SchedulerStatsSnapshot {
        SchedulerStatsSnapshot {
            max_batch_size: self.inner.max_batch_size,
            total_batches: self.inner.total_batches.load(Ordering::Relaxed),
            total_signed_items: self.inner.total_signed_items.load(Ordering::Relaxed),
            single_item_batches: self.inner.single_item_batches.load(Ordering::Relaxed),
            multi_item_batches: self.inner.multi_item_batches.load(Ordering::Relaxed),
            max_batch_observed: self.inner.max_batch_observed.load(Ordering::Relaxed),
            queue_full_rejects: self.inner.queue_full_rejects.load(Ordering::Relaxed),
            ta_error_batches: self.inner.ta_error_batches.load(Ordering::Relaxed),
            sign_succeeded_total: self.inner.sign_succeeded_total.load(Ordering::Relaxed),
            sign_slashing_rejected_total: self
                .inner
                .sign_slashing_rejected_total
                .load(Ordering::Relaxed),
            sign_policy_rejected_total: self
                .inner
                .sign_policy_rejected_total
                .load(Ordering::Relaxed),
            sign_unknown_pubkey_total: self.inner.sign_unknown_pubkey_total.load(Ordering::Relaxed),
            sign_invalid_request_total: self
                .inner
                .sign_invalid_request_total
                .load(Ordering::Relaxed),
            sign_internal_error_total: self.inner.sign_internal_error_total.load(Ordering::Relaxed),
            tls_handshake_errors_total: self
                .inner
                .tls_handshake_errors_total
                .load(Ordering::Relaxed),
        }
    }
}

impl<T: TeeTransport + 'static> Drop for GroupCommitScheduler<T> {
    fn drop(&mut self) {
        self.inner.mark_stopped_and_drain();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn decode_ta_result<R: WireDecode>(raw: &[u8]) -> Result<R, ScheduleError> {
    match TaResult::<R>::from_framed_bytes(raw) {
        Ok(TaResult::Ok(val)) => Ok(val),
        Ok(TaResult::Err(code)) => Err(ScheduleError::TaCommandError(code)),
        Err(e) => Err(ScheduleError::ProtocolMismatch(format!(
            "failed to decode framed TA response: {e}"
        ))),
    }
}

fn dispatcher_loop<T: TeeTransport + 'static>(inner: Arc<SchedulerInner<T>>) {
    // RT-07: Guarantee that ANY exit path (normal shutdown, mutex poison, or panic unwind)
    // marks the dispatcher stopped and immediately unblocks all queued callers.
    struct ExitGuard<T: TeeTransport>(Arc<SchedulerInner<T>>);
    impl<T: TeeTransport> Drop for ExitGuard<T> {
        fn drop(&mut self) {
            self.0.mark_stopped_and_drain();
        }
    }
    // FW-01: Declare `batch` and `reply_channels` strictly BEFORE `_exit_guard` so on any
    // panic unwind Rust's reverse-declaration drop order runs `_exit_guard::drop`
    // (`mark_stopped_and_drain()`, setting `stopped = true`) strictly BEFORE any `SyncSender`
    // drops and wakes blocked `sign()` callers.
    let mut batch: Vec<PendingSign> = Vec::new();
    let mut reply_channels: Vec<mpsc::SyncSender<Result<SignItemResult, ScheduleError>>> =
        Vec::new();
    let _exit_guard = ExitGuard(Arc::clone(&inner));

    loop {
        batch.clear();
        reply_channels.clear();
        {
            let mut q = match inner.queue.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            while q.pending.is_empty() && !q.shutdown {
                q = match inner.not_empty.wait(q) {
                    Ok(g) => g,
                    Err(_) => return,
                };
            }
            if q.pending.is_empty() && q.shutdown {
                return;
            }
            batch.reserve(q.pending.len().min(inner.max_batch_size));
            let mut acc_wire_bytes: usize = 0;
            while batch.len() < inner.max_batch_size {
                let Some(front) = q.pending.front() else {
                    break;
                };
                if !batch.is_empty()
                    && acc_wire_bytes.saturating_add(front.wire_len) > MAX_BATCH_WIRE_BYTES
                {
                    break;
                }
                if let Some(entry) = q.pending.pop_front() {
                    acc_wire_bytes = acc_wire_bytes.saturating_add(entry.wire_len);
                    batch.push(entry);
                }
            }
        }

        let batch_len = batch.len();
        if batch_len == 0 {
            continue;
        }

        // Record batch metrics
        inner.total_batches.fetch_add(1, Ordering::Relaxed);
        inner
            .total_signed_items
            .fetch_add(batch_len as u64, Ordering::Relaxed);
        if batch_len == 1 {
            inner.single_item_batches.fetch_add(1, Ordering::Relaxed);
        } else {
            inner.multi_item_batches.fetch_add(1, Ordering::Relaxed);
        }
        inner
            .max_batch_observed
            .fetch_max(batch_len as u64, Ordering::Relaxed);

        // Separate items and reply channels preserving strict 1:1 index order.
        let mut items = Vec::with_capacity(batch_len);
        reply_channels.reserve(batch_len);
        for entry in batch.drain(..) {
            items.push(entry.item);
            reply_channels.push(entry.reply_tx);
        }

        let req = SignBatchRequest { items };
        let framed_req = req.to_framed_bytes();

        let batch_outcome: Result<SignBatchResponse, ScheduleError> = inner
            .transport
            .invoke(CMD_SIGN_BATCH, &framed_req)
            .map_err(|e| ScheduleError::Transport(e.0))
            .and_then(|raw| decode_ta_result::<SignBatchResponse>(&raw));

        match batch_outcome {
            Ok(resp) => {
                if resp.results.len() != reply_channels.len() {
                    inner.ta_error_batches.fetch_add(1, Ordering::Relaxed);
                    let err = ScheduleError::ProtocolMismatch(format!(
                        "TA batch response count mismatch: expected {}, got {}",
                        reply_channels.len(),
                        resp.results.len()
                    ));
                    for tx in reply_channels.drain(..) {
                        let _ = tx.send(Err(err.clone()));
                    }
                } else {
                    for (tx, item_result) in reply_channels.drain(..).zip(resp.results.into_iter())
                    {
                        let _ = tx.send(Ok(item_result));
                    }
                }
            }
            Err(err) => {
                inner.ta_error_batches.fetch_add(1, Ordering::Relaxed);
                for tx in reply_channels.drain(..) {
                    let _ = tx.send(Err(err.clone()));
                }
            }
        }
    }
}
