//! 郵便受けのサーバー。端末が暗号化した塊を、届いた順に並べて預かるだけ（`docs/central-server.md`）。
//!
//! 持つのは、郵便受けの番号・通し番号・塊・最後に使われた月だけ。誰のものか、端末が何台あるか、何が入っているかは
//! 分からない。要求ごとの記録も残さない。列を足すときは、先に設計書の表を直すこと（テストが見張っている）。
//!
//! まだ公開しない: IP アドレスを隠す中継と、使いすぎへの備えがない。未監査。

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use mailbox_protocol::{MailboxId, Op, Refusal, Reply, Request, MAX_MAILBOX_BYTES, MAX_PAGE_BYTES, MAX_REQUEST_BYTES};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

/// これだけ使われない郵便受けは消す。
const KEEP_MONTHS: u64 = 24;
const MONTH_SECS: u64 = 30 * 24 * 60 * 60;

// 行番号を持たせない。持たせると、別々の郵便受けに書き込まれた順番が残る。
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mailboxes (id BLOB PRIMARY KEY NOT NULL, bytes INTEGER NOT NULL, month INTEGER NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blobs (mailbox BLOB NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE, seq INTEGER NOT NULL, blob BLOB NOT NULL, PRIMARY KEY (mailbox, seq)) STRICT, WITHOUT ROWID;
";

pub struct Mailroom {
    db: Mutex<Connection>,
    limit: u64,
}

impl Mailroom {
    pub fn open(path: Option<&Path>) -> rusqlite::Result<Self> {
        Self::with_limit(path, MAX_MAILBOX_BYTES)
    }

    pub fn with_limit(path: Option<&Path>, limit: u64) -> rusqlite::Result<Self> {
        let db = match path {
            Some(path) => Connection::open(path)?,
            None => Connection::open_in_memory()?,
        };
        db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON; PRAGMA foreign_keys = ON;")?;
        db.execute_batch(SCHEMA)?;
        Ok(Self { db: Mutex::new(db), limit })
    }

    /// 要求 1 つに応じる。`now` は UNIX 秒（残すのは月だけ）。
    pub fn handle(&self, bytes: &[u8], now: u64) -> Reply {
        match Request::verify(bytes) {
            Err(refusal) => Reply::Refused(refusal),
            Ok(Request { mailbox, op }) => match op {
                Op::Read { after } => self.read(&mailbox, after, now),
                Op::Append { seq, blob } => self.append(&mailbox, seq, &blob, now),
            }
            .unwrap_or(Reply::Refused(Refusal::Internal)),
        }
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read(&self, mailbox: &MailboxId, after: u64, now: u64) -> rusqlite::Result<Reply> {
        let db = self.db();
        // 無い郵便受けは、空と同じに見せる。読むだけでは作らない。
        let head = head(&db, mailbox)?;
        touch(&db, mailbox, now)?;
        let mut blobs = Vec::new();
        let Ok(after) = i64::try_from(after) else { return Ok(Reply::Page { head, blobs }) };
        let mut found = db.prepare_cached("SELECT blob FROM blobs WHERE mailbox = ?1 AND seq > ?2 ORDER BY seq")?;
        let mut rows = found.query(params![mailbox, after])?;
        let mut used = 0;
        while let Some(row) = rows.next()? {
            let blob: Vec<u8> = row.get(0)?;
            if !blobs.is_empty() && used + blob.len() > MAX_PAGE_BYTES {
                break;
            }
            used += blob.len();
            blobs.push(blob);
        }
        Ok(Reply::Page { head, blobs })
    }

    /// 今の最後の次としてだけ足す。同時に来ても、通るのは 1 つだけ。
    fn append(&self, mailbox: &MailboxId, seq: u64, blob: &[u8], now: u64) -> rusqlite::Result<Reply> {
        let mut db = self.db();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head = head(&tx, mailbox)?;
        if seq != head + 1 {
            return Ok(Reply::Conflict { head });
        }
        let bytes: u64 = tx.query_row("SELECT bytes FROM mailboxes WHERE id = ?1", [mailbox], |r| r.get(0)).optional()?.unwrap_or(0);
        if bytes + blob.len() as u64 > self.limit {
            return Ok(Reply::Full);
        }
        tx.execute(
            "INSERT INTO mailboxes (id, bytes, month) VALUES (?1, ?2, ?3) ON CONFLICT (id) DO UPDATE SET bytes = bytes + ?2, month = ?3",
            params![mailbox, blob.len() as u64, now / MONTH_SECS],
        )?;
        tx.execute("INSERT INTO blobs (mailbox, seq, blob) VALUES (?1, ?2, ?3)", params![mailbox, seq, blob])?;
        tx.commit()?;
        Ok(Reply::Accepted)
    }

    /// 長く使われていない郵便受けを消す。
    pub fn sweep(&self, now: u64) -> rusqlite::Result<usize> {
        self.db().execute("DELETE FROM mailboxes WHERE month < ?1", [(now / MONTH_SECS).saturating_sub(KEEP_MONTHS)])
    }
}

fn head(db: &Connection, mailbox: &MailboxId) -> rusqlite::Result<u64> {
    db.prepare_cached("SELECT COALESCE(MAX(seq), 0) FROM blobs WHERE mailbox = ?1")?.query_row([mailbox], |r| r.get(0))
}

fn touch(db: &Connection, mailbox: &MailboxId, now: u64) -> rusqlite::Result<()> {
    db.prepare_cached("UPDATE mailboxes SET month = ?2 WHERE id = ?1 AND month <> ?2")?.execute(params![mailbox, now / MONTH_SECS]).map(|_| ())
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// 接続元の情報（IP アドレスや見出し）は、受け取っても取り出さない。
async fn answer(State(room): State<Arc<Mailroom>>, body: Bytes) -> Response {
    let reply = tokio::task::spawn_blocking(move || room.handle(&body, now())).await.unwrap_or(Reply::Refused(Refusal::Internal));
    ([(header::CONTENT_TYPE, "application/octet-stream"), (header::CACHE_CONTROL, "no-store")], reply.to_bytes()).into_response()
}

pub fn router(room: Arc<Mailroom>) -> Router {
    Router::new()
        .route("/v1/mailbox", post(answer))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(room)
}

/// 受け付けを始める。止めるまで戻らない。
pub async fn serve(listener: tokio::net::TcpListener, room: Arc<Mailroom>) -> std::io::Result<()> {
    axum::serve(listener, router(room)).await
}
