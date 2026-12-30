//! 郵便受けのサーバーとの通信。

use mailbox_protocol::MAX_REPLY_BYTES;
use sync_engine::group::mailbox::Courier;
use sync_engine::SyncError;

/// HTTP で要求を届ける。
///
/// まだ、サーバーに IP アドレスが見える。隠す中継（`docs/central-server.md` の次の段階）ができるまで、
/// 公開するアプリには住所を組み込まないこと。
pub struct HttpCourier(String);

impl HttpCourier {
    /// 住所の形が正しくなければ None。
    pub fn new(origin: &str) -> Option<Self> {
        let origin = origin.trim_end_matches('/');
        cloud_http::valid_origin(origin).then(|| Self(format!("{origin}/v1/mailbox")))
    }
}

impl Courier for HttpCourier {
    fn send(&self, request: Vec<u8>) -> Result<Vec<u8>, SyncError> {
        cloud_http::post(&self.0, request, MAX_REPLY_BYTES).ok_or(SyncError::MailboxUnreachable)
    }
}
