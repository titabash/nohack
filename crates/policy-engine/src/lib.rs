//! 独立ピアによる復号要求の認可（設計書 §4・§11）。
//!
//! 項目ごとに鍵が分かれていても、侵害された 1 台が全項目について順に復号シェアを
//! 要求すれば全部取り出せてしまう。そこで復号シェアを出す側の端末が、要求者ごとに
//! 「どの項目を」「どの頻度で」「累計いくつまで」取り出せるかを自分で判断する。
//!
//! デフォルト拒否。許可（Grant）のない要求者・項目には応じない。
//! 時刻は呼び出し側が渡す（テストしやすくするためと、時計の出どころを明示するため）。
//!
//! 未監査の PoC。許可の永続化、署名付きの配布、ピア間の状態共有は含まない。

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Denial {
    #[error("no grant for this requester")]
    UnknownRequester,
    #[error("grant has expired")]
    Expired,
    #[error("record is outside the granted scope")]
    RecordNotGranted,
    #[error("rate limit exceeded; retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },
    #[error("cumulative limit of distinct records reached; explicit approval required")]
    CumulativeLimit,
}

/// `Grant::records` にこの値を入れると、全ての項目を対象にする（回数と累積の上限は効く）。
pub const ALL_RECORDS: &str = "*";

/// 要求者 1 人に対する許可。
#[derive(Clone, Debug)]
pub struct Grant {
    /// 取り出してよい項目。ここにない項目は常に拒否。
    pub records: BTreeSet<String>,
    /// `window_secs` 秒あたりの要求数の上限。
    pub max_per_window: usize,
    pub window_secs: u64,
    /// 明示的な再承認なしに取り出せる異なる項目の数の上限。
    pub max_distinct_records: usize,
    /// UNIX 秒。これ以降は無効。
    pub expires_at: u64,
}

#[derive(Default)]
struct Usage {
    recent: VecDeque<u64>,
    distinct: BTreeSet<String>,
}

/// 復号シェアを出す側の端末が持つ認可器。
#[derive(Default)]
pub struct PeerAuthorizer {
    grants: BTreeMap<String, Grant>,
    usage: BTreeMap<String, Usage>,
}

impl PeerAuthorizer {
    pub fn new() -> Self {
        Self::default()
    }

    /// 許可を設定する。人間の明示的な承認を経て呼ぶこと。累積の使用量はリセットされる。
    pub fn set_grant(&mut self, requester: &str, grant: Grant) {
        self.grants.insert(requester.to_owned(), grant);
        self.usage.remove(requester);
    }

    /// 許可を取り消す。端末の失効時に呼ぶ。
    pub fn revoke(&mut self, requester: &str) {
        self.grants.remove(requester);
        self.usage.remove(requester);
    }

    /// 復号シェアを出してよいか判断する。許可した場合は使用量に数える。
    pub fn authorize(&mut self, requester: &str, record_id: &str, now: u64) -> Result<(), Denial> {
        let grant = self.grants.get(requester).ok_or(Denial::UnknownRequester)?;
        if now >= grant.expires_at {
            return Err(Denial::Expired);
        }
        if !(grant.records.contains(ALL_RECORDS) || grant.records.contains(record_id)) {
            return Err(Denial::RecordNotGranted);
        }
        let usage = self.usage.entry(requester.to_owned()).or_default();
        while usage.recent.front().is_some_and(|&t| t.saturating_add(grant.window_secs) <= now) {
            usage.recent.pop_front();
        }
        if usage.recent.len() >= grant.max_per_window {
            let oldest = usage.recent.front().copied().unwrap_or(now);
            let retry_after_secs = oldest.saturating_add(grant.window_secs).saturating_sub(now);
            return Err(Denial::RateLimited { retry_after_secs });
        }
        if !usage.distinct.contains(record_id) && usage.distinct.len() >= grant.max_distinct_records {
            return Err(Denial::CumulativeLimit);
        }
        usage.recent.push_back(now);
        usage.distinct.insert(record_id.to_owned());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(records: &[&str]) -> Grant {
        Grant {
            records: records.iter().map(|r| r.to_string()).collect(),
            max_per_window: 3,
            window_secs: 60,
            max_distinct_records: 2,
            expires_at: 10_000,
        }
    }

    #[test]
    fn default_deny() {
        let mut auth = PeerAuthorizer::new();
        assert_eq!(auth.authorize("laptop", "rec-1", 0), Err(Denial::UnknownRequester));
        auth.set_grant("laptop", grant(&["rec-1"]));
        assert_eq!(auth.authorize("laptop", "rec-2", 0), Err(Denial::RecordNotGranted));
        assert_eq!(auth.authorize("agent", "rec-1", 0), Err(Denial::UnknownRequester));
        assert_eq!(auth.authorize("laptop", "rec-1", 0), Ok(()));
    }

    #[test]
    fn wildcard_covers_every_record_but_keeps_the_limits() {
        let mut auth = PeerAuthorizer::new();
        auth.set_grant("laptop", grant(&[ALL_RECORDS]));
        assert_eq!(auth.authorize("laptop", "rec-1", 0), Ok(()));
        assert_eq!(auth.authorize("laptop", "rec-2", 100), Ok(()));
        assert_eq!(auth.authorize("laptop", "rec-3", 200), Err(Denial::CumulativeLimit));
    }

    #[test]
    fn rate_limit_slides() {
        let mut auth = PeerAuthorizer::new();
        auth.set_grant("laptop", grant(&["rec-1"]));
        for t in [0, 10, 20] {
            assert_eq!(auth.authorize("laptop", "rec-1", t), Ok(()));
        }
        assert_eq!(auth.authorize("laptop", "rec-1", 30), Err(Denial::RateLimited { retry_after_secs: 30 }));
        assert_eq!(auth.authorize("laptop", "rec-1", 60), Ok(()));
    }

    #[test]
    fn slow_bulk_extraction_hits_the_cumulative_limit() {
        let mut auth = PeerAuthorizer::new();
        auth.set_grant("laptop", grant(&["rec-1", "rec-2", "rec-3", "rec-4"]));
        // レート制限にかからない間隔で 1 件ずつ取りに来る
        assert_eq!(auth.authorize("laptop", "rec-1", 0), Ok(()));
        assert_eq!(auth.authorize("laptop", "rec-2", 1_000), Ok(()));
        assert_eq!(auth.authorize("laptop", "rec-3", 2_000), Err(Denial::CumulativeLimit));
        // 既に取り出した項目の再取得は数えない
        assert_eq!(auth.authorize("laptop", "rec-1", 3_000), Ok(()));
    }

    #[test]
    fn denied_requests_do_not_consume_quota() {
        let mut auth = PeerAuthorizer::new();
        auth.set_grant("laptop", grant(&["rec-1"]));
        for t in 0..10 {
            assert_eq!(auth.authorize("laptop", "rec-9", t), Err(Denial::RecordNotGranted));
        }
        assert_eq!(auth.authorize("laptop", "rec-1", 10), Ok(()));
    }

    #[test]
    fn expiry_and_revocation() {
        let mut auth = PeerAuthorizer::new();
        auth.set_grant("laptop", grant(&["rec-1"]));
        assert_eq!(auth.authorize("laptop", "rec-1", 10_000), Err(Denial::Expired));
        auth.revoke("laptop");
        assert_eq!(auth.authorize("laptop", "rec-1", 0), Err(Denial::UnknownRequester));
    }
}
