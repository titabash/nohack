//! 入力ごとの確認。
//!
//! ブラウザ拡張から認証情報を求められたとき、渡す前に利用者へ「どのサイトに、どの項目を」
//! 入力するのかを示して許可を求める。拡張や中継プログラムになりすました別のプロセスが
//! 要求を送ってきても、利用者がこの画面で許可しない限り認証情報は出ていかない。
//!
//! - 確認待ちは同時に 1 件だけ。待っている間の別の要求は拒否する（確認画面の連打で
//!   押し間違いを誘う手口を避ける）。
//! - 一定時間内に答えがなければ拒否として扱う。
//! - Vault を施錠したら確認待ちも取り消す。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;

/// 画面に出す確認の内容。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApprovalView {
    pub id: u64,
    pub origin: String,
    /// 見出しに出すサイト名（登録ドメイン）。
    pub site: String,
    pub title: String,
    pub username: String,
    /// "fill"（入力）| "passkey_create" | "passkey_get" | "agent_fill"（AI エージェントの依頼による入力）
    pub kind: &'static str,
    /// AI エージェントの依頼のとき、エージェントが名乗った名前。それ以外は空。
    pub agent: String,
    /// AI エージェントが申告した作業の説明。確かめる手段はない。
    pub purpose: String,
}

/// 確認の結果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Allowed,
    /// 利用者が断った（施錠による取り消しを含む）。
    Denied,
    /// 時間内に答えがなかった。
    NoAnswer,
    /// 別の確認が出ている最中で、この確認は出さなかった。
    Busy,
}

struct Pending {
    view: ApprovalView,
    reply: Sender<bool>,
}

#[derive(Default)]
pub struct Approvals {
    next_id: AtomicU64,
    pending: Mutex<Option<Pending>>,
}

impl Approvals {
    fn pending(&self) -> std::sync::MutexGuard<'_, Option<Pending>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// いま確認待ちのもの。
    pub fn view(&self) -> Option<ApprovalView> {
        self.pending().as_ref().map(|p| p.view.clone())
    }

    /// 利用者に確認を求め、答えが出るまで待つ。許可されたときだけ真。
    /// `notify` は確認待ちを登録した直後に呼ぶ（ウィンドウを前面に出すなど）。
    pub fn request(&self, origin: &str, title: &str, username: &str, timeout: Duration, notify: impl FnOnce()) -> bool {
        self.request_kind("fill", origin, title, username, timeout, notify)
    }

    /// 種類（入力・パスキーの作成・パスキーでのログイン）を指定して確認を求める。
    pub fn request_kind(
        &self,
        kind: &'static str,
        origin: &str,
        title: &str,
        username: &str,
        timeout: Duration,
        notify: impl FnOnce(),
    ) -> bool {
        self.request_from(kind, "", "", origin, title, username, timeout, notify)
    }

    /// AI エージェントの依頼による入力の確認を求める。`agent` は、エージェントが名乗った名前。
    #[allow(clippy::too_many_arguments)]
    pub fn request_from(
        &self,
        kind: &'static str,
        agent: &str,
        purpose: &str,
        origin: &str,
        title: &str,
        username: &str,
        timeout: Duration,
        notify: impl FnOnce(),
    ) -> bool {
        self.request_outcome(kind, agent, purpose, origin, title, username, timeout, notify) == Outcome::Allowed
    }

    /// 確認を求め、どう終わったか（許可・拒否・時間切れ・別の確認中）まで返す。
    #[allow(clippy::too_many_arguments)]
    pub fn request_outcome(
        &self,
        kind: &'static str,
        agent: &str,
        purpose: &str,
        origin: &str,
        title: &str,
        username: &str,
        timeout: Duration,
        notify: impl FnOnce(),
    ) -> Outcome {
        let (reply, answer) = mpsc::channel();
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut pending = self.pending();
            if pending.is_some() {
                return Outcome::Busy;
            }
            let view = ApprovalView { id, origin: origin.to_owned(), site: site_icon::site_name(origin), title: title.to_owned(), username: username.to_owned(), kind, agent: agent.to_owned(), purpose: purpose.to_owned() };
            *pending = Some(Pending { view, reply });
        }
        notify();
        let outcome = match answer.recv_timeout(timeout) {
            Ok(true) => Outcome::Allowed,
            Ok(false) | Err(mpsc::RecvTimeoutError::Disconnected) => Outcome::Denied,
            Err(mpsc::RecvTimeoutError::Timeout) => Outcome::NoAnswer,
        };
        // 時間切れのときは、後から届く答えが別の確認に当たらないよう自分の分だけ片付ける。
        let mut pending = self.pending();
        if pending.as_ref().is_some_and(|p| p.view.id == id) {
            *pending = None;
        }
        outcome
    }

    /// 利用者の答えを届ける。`id` が今の確認待ちと一致しなければ何もしない。
    pub fn answer(&self, id: u64, allow: bool) -> bool {
        let mut pending = self.pending();
        if pending.as_ref().is_some_and(|p| p.view.id == id) {
            if let Some(p) = pending.take() {
                let _ = p.reply.send(allow);
            }
            true
        } else {
            false
        }
    }

    /// 確認待ちを拒否として取り消す。施錠時に呼ぶ。
    pub fn cancel(&self) {
        if let Some(p) = self.pending().take() {
            let _ = p.reply.send(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const LONG: Duration = Duration::from_secs(10);

    /// 別スレッドで確認を求め、確認待ちが登録されるまで待つ。
    fn ask(approvals: &Arc<Approvals>, timeout: Duration) -> (std::thread::JoinHandle<bool>, ApprovalView) {
        let (ready, registered) = mpsc::channel();
        let a = Arc::clone(approvals);
        let handle = std::thread::spawn(move || {
            a.request("https://github.com", "GitHub", "tester", timeout, move || ready.send(()).unwrap())
        });
        registered.recv_timeout(LONG).unwrap();
        (handle, approvals.view().unwrap())
    }

    #[test]
    fn allow_and_deny() {
        let approvals = Arc::new(Approvals::default());
        assert_eq!(approvals.view(), None);
        let (handle, view) = ask(&approvals, LONG);
        assert_eq!((view.origin.as_str(), view.title.as_str(), view.username.as_str()), ("https://github.com", "GitHub", "tester"));
        assert!(approvals.answer(view.id, true));
        assert!(handle.join().unwrap());
        assert_eq!(approvals.view(), None);

        let (handle, view) = ask(&approvals, LONG);
        assert!(approvals.answer(view.id, false));
        assert!(!handle.join().unwrap());
    }

    #[test]
    fn stale_or_wrong_answers_do_not_approve_anything() {
        let approvals = Arc::new(Approvals::default());
        let (handle, first) = ask(&approvals, LONG);
        assert!(!approvals.answer(first.id + 1, true));
        assert!(approvals.answer(first.id, false));
        assert!(!handle.join().unwrap());

        // 前の確認への「許可」が遅れて届いても、次の確認は許可されない
        let (handle, second) = ask(&approvals, LONG);
        assert_ne!(first.id, second.id);
        assert!(!approvals.answer(first.id, true));
        assert_eq!(approvals.view(), Some(second.clone()));
        assert!(approvals.answer(second.id, false));
        assert!(!handle.join().unwrap());
    }

    #[test]
    fn only_one_at_a_time_and_timeout_denies() {
        let approvals = Arc::new(Approvals::default());
        let (handle, view) = ask(&approvals, Duration::from_millis(300));
        // 確認待ちの間の別の要求は、画面を出さずに即拒否
        let mut notified = false;
        assert!(!approvals.request("https://evil.example", "x", "y", LONG, || notified = true));
        assert!(!notified);
        // 依頼元には、断られたのではなく、別の確認中だったと分かる。
        assert_eq!(approvals.request_outcome("agent_fill", "a", "", "https://evil.example", "x", "y", LONG, || {}), Outcome::Busy);
        assert_eq!(approvals.view(), Some(view.clone()));
        // 答えがないまま時間切れ
        assert!(!handle.join().unwrap());
        assert_eq!(approvals.view(), None);
        assert_eq!(approvals.request_outcome("agent_fill", "a", "", "https://a.example", "x", "y", Duration::from_millis(50), || {}), Outcome::NoAnswer);
        assert!(!approvals.answer(view.id, true));
    }

    #[test]
    fn cancel_denies_the_pending_request() {
        let approvals = Arc::new(Approvals::default());
        let (handle, _) = ask(&approvals, LONG);
        approvals.cancel();
        assert!(!handle.join().unwrap());
        assert_eq!(approvals.view(), None);
    }
}
