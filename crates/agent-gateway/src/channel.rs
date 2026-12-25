//! 拡張への作業の受け渡し。
//!
//! 拡張は「作業を待つ」要求を出し続ける。アプリは作業をここに置き、拡張が持っていって結果を返す。
//! 作業は同時に 1 つだけ。受け取り手がいないまま時間が過ぎた作業は、パスワードごと捨てる。

use std::collections::HashMap;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use browser_protocol::{PasswordHints, TwoFactorPage};

/// 拡張が最後に「待つ」を出してからこれ以上経っていたら、つながっていないと見なす。
const ALIVE: Duration = Duration::from_secs(45);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Job {
    /// 前面のタブの場所を答える。
    Locate,
    /// タブに入力する。ページが求めているもの（ユーザー名・パスワード・確認コード）だけが入っている。
    Fill { tab: i64, origin: String, username: Option<String>, password: Option<String>, code: Option<String>, submit: bool },
    /// 登録フォームのあるタブを探す。
    LocateNew { username: String },
    /// 登録フォームに新しいパスワードを入れて送信し、欄に残ったものを消す。
    FillNew { tab: i64, origin: String, username: String, password: String },
    /// 2 段階認証の設定画面のあるタブを探す。`coded` なら、確認コードの欄だけのページでもよい。
    LocateSetup { coded: bool },
    /// 設定画面に確認コードを入れて送信する。
    FillSetup { tab: i64, origin: String, code: String },
    /// `tab` と同じログイン画面を、別のタブで開く。結果の `tab` が、開いたタブ。
    Isolate { tab: i64, origin: String },
    /// 送信のあと、`tab` のページが落ち着くのを待って、求めているものを答える。
    Settle { tab: i64 },
    /// エージェントのタブ `tab` に入力したあと、欄に残っている秘密を消す。残っていれば "left"、なければ "cleared"。
    Wipe { tab: i64 },
    /// 別のタブ `tab` を閉じる。`carry` なら、エージェントのタブ `agent` を、別のタブがいた場所へ進める。
    Finish { tab: i64, agent: i64, carry: bool },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobResult {
    pub origin: Option<String>,
    pub tab: Option<i64>,
    pub outcome: Option<String>,
    pub hints: Option<PasswordHints>,
    pub setup: Option<TwoFactorPage>,
}

#[derive(Default)]
struct State {
    next: u64,
    job: Option<(u64, Job)>,
    /// 拡張に渡して、結果を待っている作業。
    waiting: Option<u64>,
    results: HashMap<u64, JobResult>,
    last_wait: Option<Instant>,
}

#[derive(Default)]
pub struct Channel {
    state: Mutex<State>,
    changed: Condvar,
}

impl Channel {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 拡張がつながっているか。
    pub fn connected(&self) -> bool {
        self.state().last_wait.is_some_and(|t| t.elapsed() < ALIVE)
    }

    /// 拡張がつながるのを、少しだけ待つ。ブラウザを開いた直後は、拡張の最初の「待つ」がまだ届いていないことがある。
    pub fn await_connection(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.state();
        loop {
            if state.last_wait.is_some_and(|t| t.elapsed() < ALIVE) {
                return true;
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else { return false };
            state = self.changed.wait_timeout(state, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// 拡張の「待つ」。作業が来たら渡す。
    pub fn wait(&self, timeout: Duration) -> Option<(u64, Job)> {
        let deadline = Instant::now() + timeout;
        let mut state = self.state();
        self.changed.notify_all();
        loop {
            state.last_wait = Some(Instant::now());
            if let Some((id, job)) = state.job.take() {
                state.waiting = Some(id);
                return Some((id, job));
            }
            let left = deadline.checked_duration_since(Instant::now())?;
            state = self.changed.wait_timeout(state, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// 拡張からの結果。頼んでいない作業の結果は捨てる。
    pub fn deliver(&self, id: u64, result: JobResult) {
        let mut state = self.state();
        if state.waiting == Some(id) {
            state.waiting = None;
            state.results.insert(id, result);
            self.changed.notify_all();
        }
    }

    /// 別の依頼の作業が進んでいる最中か。
    pub fn busy(&self) -> bool {
        let state = self.state();
        state.job.is_some() || state.waiting.is_some()
    }

    /// 作業を頼んで、結果を待つ。別の作業が進んでいるとき、拡張が応じないときは None。
    pub fn run(&self, job: Job, timeout: Duration) -> Option<JobResult> {
        let deadline = Instant::now() + timeout;
        let mut state = self.state();
        if state.job.is_some() || state.waiting.is_some() {
            return None;
        }
        state.next += 1;
        let id = state.next;
        state.job = Some((id, job));
        self.changed.notify_all();
        loop {
            if let Some(result) = state.results.remove(&id) {
                return Some(result);
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                // 片付ける。まだ渡していない作業は、ここで消える。
                if state.job.as_ref().is_some_and(|(j, _)| *j == id) {
                    state.job = None;
                }
                if state.waiting == Some(id) {
                    state.waiting = None;
                }
                return None;
            };
            state = self.changed.wait_timeout(state, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_job_reaches_the_extension_and_its_result_comes_back() {
        let channel = Arc::new(Channel::default());
        assert!(!channel.connected());
        let c = Arc::clone(&channel);
        let extension = std::thread::spawn(move || {
            let (id, job) = c.wait(Duration::from_secs(5)).unwrap();
            assert_eq!(job, Job::Locate);
            c.deliver(id + 1, JobResult { outcome: Some("forged".into()), ..Default::default() });
            c.deliver(id, JobResult { origin: Some("https://example.com".into()), tab: Some(7), outcome: None, hints: None, setup: None });
        });
        let result = channel.run(Job::Locate, Duration::from_secs(5)).unwrap();
        extension.join().unwrap();
        assert_eq!((result.origin.as_deref(), result.tab, result.outcome), (Some("https://example.com"), Some(7), None));
        assert!(channel.connected());
    }

    #[test]
    fn an_unclaimed_job_is_dropped() {
        let channel = Channel::default();
        let fill = Job::Fill { tab: 1, origin: "https://example.com".into(), username: Some("u".into()), password: Some("p".into()), code: None, submit: true };
        assert_eq!(channel.run(fill, Duration::from_millis(50)), None);
        // 捨てたあとに拡張が来ても、古い作業（パスワード）は出てこない。
        assert_eq!(channel.wait(Duration::from_millis(50)), None);
    }
}
