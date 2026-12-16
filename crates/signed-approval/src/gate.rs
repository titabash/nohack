//! 待ち合わせ。AI などが操作を求めたとき、端末の署名が届くまで呼び出し元を止める。

use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{DeviceRec, Operation, PendingView, SignedApprovals, SubmitResult, DEFAULT_TTL_MS};

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// 端末名簿は呼び出しのたびに `devices()` から取る（失効を即座に反映するため）。
pub struct Gate<F: Fn() -> Vec<DeviceRec>> {
    inner: Mutex<SignedApprovals>,
    changed: Condvar,
    devices: F,
    on_begin: Box<dyn Fn(&PendingView) + Send + Sync>,
}

impl<F: Fn() -> Vec<DeviceRec>> Gate<F> {
    pub fn new(devices: F) -> Self {
        Self::with_ttl(devices, DEFAULT_TTL_MS)
    }
    pub fn with_ttl(devices: F, ttl_ms: u64) -> Self {
        Self { inner: Mutex::new(SignedApprovals::new(ttl_ms)), changed: Condvar::new(), devices, on_begin: Box::new(|_| {}) }
    }
    /// 要求ができたときの通知（端末へ送るなど）。失敗や panic は承認に影響させない。
    pub fn on_begin(mut self, f: impl Fn(&PendingView) + Send + Sync + 'static) -> Self {
        self.on_begin = Box::new(f);
        self
    }

    fn lock(&self) -> MutexGuard<'_, SignedApprovals> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn strict(&self) -> bool {
        SignedApprovals::strict(&(self.devices)())
    }

    pub fn begin(&self, operation: Operation) -> Option<PendingView> {
        let view = self.lock().begin(now_ms(), operation).ok()?;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.on_begin)(&view)));
        Some(view)
    }
    pub fn list(&self) -> Vec<PendingView> {
        self.lock().list(now_ms())
    }
    pub fn submit(&self, request_id: &str, device_id: &str, signature: &[u8]) -> SubmitResult {
        let r = self.lock().submit(now_ms(), &(self.devices)(), request_id, device_id, signature);
        self.changed.notify_all();
        r
    }
    pub fn deny(&self, request_id: &str) -> bool {
        let r = self.lock().deny(request_id);
        self.changed.notify_all();
        r
    }
    pub fn deny_all(&self) {
        self.lock().deny_all();
        self.changed.notify_all();
    }
    /// 承認済みの要求を 1 度だけ使う（管理操作用。要求 ID は操作の呼び出し側が渡す）。
    pub fn consume(&self, request_id: &str, operation: &Operation) -> Option<String> {
        self.lock().consume(now_ms(), &(self.devices)(), request_id, operation)
    }

    /// 要求を出し、端末の答えを待つ。許可されたときだけ `Some(端末 ID)`。拒否・時間切れ・失効は `None`。
    pub fn request(&self, operation: Operation) -> Option<String> {
        let view = self.begin(operation.clone())?;
        let mut guard = self.lock();
        loop {
            if guard.is_settled(&view.request_id) {
                break;
            }
            let left = view.expires_at.saturating_sub(now_ms());
            if left == 0 {
                break;
            }
            let (g, _) = self.changed.wait_timeout(guard, Duration::from_millis(left + 5)).unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
        let r = guard.consume(now_ms(), &(self.devices)(), &view.request_id, &operation);
        if r.is_none() {
            guard.deny(&view.request_id);
        }
        r
    }
}
