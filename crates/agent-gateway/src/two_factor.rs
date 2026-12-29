//! エージェントの依頼で、2 段階認証（認証アプリの確認コード）を登録する。
//!
//! エージェントは、サイトの設定画面で QR コードか文字のキーを出してから頼む。NoHack はページからキーを読み、
//! 利用者の許可を取り、**先に Vault に保存して**から、確認コードを入れて送信する。
//! キーもコードも、エージェントへの応答には含めない。
//!
//! 守れないこと: キーは、サイトがエージェントのページに表示しているもの。ページを読めるエージェントは、
//! 見ようと思えば読める。

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use browser_protocol::{mask_username, web_origin, AgentBrowser, ErrorCode, MatchedItem, QrImage, Response, TwoFactorPage};
use totp::Totp;
use zeroize::Zeroizing;

use crate::channel::{Job, JobResult};
use crate::{cdp, code_name, via_name, Answer, ExtensionPage, Gateway, Host, Item, Page, Record, VaultState, CONNECT, LOCATE_TIMEOUT};

/// 保存したキーのコードを、許可を取り直さずに入れられる時間（QR の次の画面でコードを聞くサイトのため）。
const PENDING: Duration = Duration::from_secs(600);
/// 1 回の許可で、コードを入れられる回数。
const MAX_TRIES: u32 = 5;
/// ページから読んだ設定の、長さの上限。
const MAX_SETUP: usize = 2048;
const MAX_SIDE: u32 = 400;

/// 登録の途中: キーは保存したが、サイトがコードを受け付けたとは言えないもの。
pub(crate) struct Pending {
    agent: String,
    via: &'static str,
    origin: String,
    item: Item,
    setup: Zeroizing<String>,
    until: Instant,
    tries: u32,
}

impl Pending {
    fn is_for(&self, agent: &str, via: &str, origin: &str, id: Option<&str>, username: Option<&str>, key: Option<&str>) -> bool {
        self.agent == agent
            && self.via == via
            && self.origin == origin
            && self.tries < MAX_TRIES
            && Instant::now() < self.until
            && id.is_none_or(|id| self.item.id == id)
            && username.is_none_or(|name| self.item.username.eq_ignore_ascii_case(name))
            && key.is_none_or(|key| same(key, &self.setup))
    }
}

fn same(a: &str, b: &str) -> bool {
    matches!((Totp::parse(a), Totp::parse(b)), (Ok(a), Ok(b)) if a.same(&b))
}

/// QR コードの画像（1 画素 1 ビット、1 が黒）を読む。ページが渡した、信用できないデータ。
fn decode_qr(image: &QrImage) -> Vec<String> {
    let (width, height) = (image.width, image.height);
    if !(21..=MAX_SIDE).contains(&width) || !(21..=MAX_SIDE).contains(&height) {
        return Vec::new();
    }
    let (width, height) = (width as usize, height as usize);
    let Some(bits) = unhex(&image.bits).filter(|b| b.len() == (width * height).div_ceil(8)) else { return Vec::new() };
    let read = |inverted: bool| {
        // 読み取り部品の中で何が起きても、アプリは止めない。
        std::panic::catch_unwind(|| {
            let black = |x: usize, y: usize| (bits[(y * width + x) / 8] >> (7 - (y * width + x) % 8) & 1 == 1) != inverted;
            let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| if black(x, y) { 0 } else { 255 });
            prepared.detect_grids().iter().filter_map(|grid| grid.decode().ok().map(|(_, text)| text)).collect::<Vec<_>>()
        })
        .unwrap_or_default()
    };
    let found = read(false);
    // 暗い画面では、白黒が逆のことがある。
    if found.is_empty() { read(true) } else { found }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

/// ページに出ているキーを 1 つに決める。リンク・QR の中身（otpauth://）を、画面の文字より先に使う。
/// どれか決められなければ None（違うキーを保存しない）。
pub(crate) fn key_on(page: &TwoFactorPage) -> Option<Zeroizing<String>> {
    let only = |keys: Vec<String>| -> Result<Option<Zeroizing<String>>, ()> {
        let mut keys = keys.into_iter().map(|k| k.trim().to_owned()).filter(|k| k.len() <= MAX_SETUP && Totp::parse(k).is_ok());
        let Some(first) = keys.next() else { return Ok(None) };
        if keys.all(|other| same(&first, &other)) { Ok(Some(Zeroizing::new(first))) } else { Err(()) }
    };
    let is_uri = |k: &String| k.to_ascii_lowercase().starts_with("otpauth://");
    let (mut uris, texts): (Vec<String>, Vec<String>) = page.keys.iter().cloned().partition(is_uri);
    uris.extend(page.images.iter().take(3).flat_map(decode_qr).filter(is_uri));
    match only(uris) {
        Ok(None) => {}
        found => return found.ok().flatten(),
    }
    only(texts).ok().flatten().map(|k| Zeroizing::new(k.chars().filter(|c| !c.is_whitespace() && *c != '-').collect()))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// いまのコード。切り替わる直前なら、次のコードを待つ。
fn fresh_code(setup: &str) -> Option<String> {
    let totp = Totp::parse(setup).ok()?;
    let code = totp.at(now());
    if code.seconds_left > 3 {
        return Some(code.code);
    }
    std::thread::sleep(Duration::from_secs(code.seconds_left));
    Some(totp.at(now()).code)
}

/// 見つけた設定画面: ページ、届き方、ページの場所、読み取ったもの。
type Found<'a> = Result<(Box<dyn Page + 'a>, &'static str, String, TwoFactorPage), cdp::OpenError>;

impl Gateway {
    pub(crate) fn two_factor(&self, host: &dyn Host, agent: &str, purpose: &str, via: &AgentBrowser, id: Option<&str>, username: Option<&str>) -> Response {
        let mut record = Record {
            agent: agent.to_owned(),
            purpose: purpose.to_owned(),
            via: via_name(via),
            origin: None,
            title: None,
            username: None,
            step: Some("two_factor"),
            outcome: String::new(),
        };
        let response = self.two_factor_inner(host, agent, purpose, via, id, username, &mut record).unwrap_or_else(Response::error);
        record.outcome = match &response {
            Response::AgentTwoFactor { outcome, .. } => outcome.clone(),
            Response::AgentChoose { .. } => "choose_item".into(),
            Response::AgentPages { .. } => "choose_page".into(),
            Response::Error { code } => code_name(*code),
            _ => String::new(),
        };
        host.record(&record);
        response
    }

    /// 設定画面を開いているページを見つける。`coded` なら、キーがなくても、コードの欄があるページでよい。
    fn find_two_factor(&self, via: &AgentBrowser, coded: bool) -> Found<'_> {
        let extension = || -> Found<'_> {
            if !self.channel.await_connection(CONNECT) {
                return Err(ErrorCode::NoBrowser.into());
            }
            if self.channel.busy() {
                return Err(ErrorCode::Busy.into());
            }
            let JobResult { origin, tab, setup, .. } = self.channel.run(Job::LocateSetup { coded }, LOCATE_TIMEOUT).ok_or(ErrorCode::NoBrowser)?;
            let (origin, setup) = origin.zip(setup).ok_or(ErrorCode::NoSetup)?;
            Ok((Box::new(ExtensionPage { channel: &self.channel, tab, apart: None }), "extension", origin, setup))
        };
        let direct = |endpoint: Option<&str>, target: Option<&str>| -> Found<'_> {
            let (page, origin, setup) = cdp::CdpPage::open_two_factor(endpoint, target, coded)?;
            Ok((Box::new(page), "cdp", origin, setup))
        };
        match via {
            AgentBrowser::Extension => extension(),
            AgentBrowser::Cdp { endpoint, target } => direct(endpoint.as_deref(), target.as_deref()),
            AgentBrowser::Auto => match direct(None, None) {
                Err(cdp::OpenError::Failed(first @ (ErrorCode::NoBrowser | ErrorCode::NoSetup))) if self.channel.connected() => {
                    extension().map_err(|second| match second {
                        cdp::OpenError::Failed(ErrorCode::NoBrowser) => first.into(),
                        other => other,
                    })
                }
                found => found,
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn two_factor_inner(
        &self,
        host: &dyn Host,
        agent: &str,
        purpose: &str,
        via: &AgentBrowser,
        id: Option<&str>,
        username: Option<&str>,
        record: &mut Record,
    ) -> Result<Response, ErrorCode> {
        if host.state() == VaultState::NoVault {
            return Err(ErrorCode::NoVault);
        }
        let username = username.map(str::trim).filter(|name| !name.is_empty());
        let coded = {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.retain(|p| Instant::now() < p.until);
            pending.iter().any(|p| p.agent == agent)
        };
        let (mut page, via, origin, seen) = match self.find_two_factor(via, coded) {
            Ok(found) => found,
            Err(cdp::OpenError::Choose(pages)) => return Ok(Response::AgentPages { pages }),
            Err(cdp::OpenError::Failed(code)) => return Err(code),
        };
        record.via = via;
        if web_origin(&origin).as_deref() != Some(origin.as_str()) {
            return Err(ErrorCode::UnsupportedPage);
        }
        record.origin = Some(origin.clone());
        let key = key_on(&seen);
        // 許可をもらって保存したキーの続きなら、もう一度は聞かない。
        let going = {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.iter_mut().find(|p| p.is_for(agent, via, &origin, id, username, key.as_ref().map(|k| k.as_str()))).map(|p| {
                p.tries += 1;
                (p.item.clone(), p.setup.clone())
            })
        };
        if going.is_none() && key.is_none() {
            return Err(ErrorCode::NoSetup);
        }
        self.unlocked(host, agent)?;
        let (item, setup) = match (going, key) {
            (Some(going), _) => going,
            (None, None) => return Err(ErrorCode::NoSetup),
            (None, Some(key)) => {
                let mut matching: Vec<Item> = host
                    .items()
                    .ok_or(ErrorCode::Unavailable)?
                    .into_iter()
                    .filter(|i| web_origin(&i.url).as_deref() == Some(origin.as_str()))
                    .filter(|i| id.is_none_or(|id| i.id == id))
                    .filter(|i| username.is_none_or(|name| i.username.eq_ignore_ascii_case(name)))
                    .collect();
                let item = match matching.len() {
                    0 => return Err(ErrorCode::NotFound),
                    1 => matching.remove(0),
                    _ => {
                        let items = matching
                            .into_iter()
                            .map(|i| MatchedItem { id: i.id, title: i.title, username: mask_username(&i.username), brand: None, icon: String::new() })
                            .collect();
                        return Ok(Response::AgentChoose { origin, items });
                    }
                };
                record.title = Some(item.title.clone());
                record.username = Some(item.username.clone());
                match host.approve_two_factor(agent, purpose, &origin, &item) {
                    Answer::Allowed => {}
                    Answer::Denied => return Err(ErrorCode::Denied),
                    Answer::NoAnswer => return Err(ErrorCode::NoAnswer),
                    Answer::Busy => return Err(ErrorCode::Busy),
                }
                // 保存できなければ、コードは入れない（サイトだけが有効になると、入れなくなる）。
                if !host.save_two_factor(&item, &key) {
                    return Err(crate::gone(host));
                }
                let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                pending.retain(|p| !(p.origin == origin && p.item.id == item.id));
                let (agent, origin, until) = (agent.to_owned(), origin.clone(), Instant::now() + PENDING);
                pending.push(Pending { agent, via, origin, item: item.clone(), setup: key.clone(), until, tries: 1 });
                (item, key)
            }
        };
        record.title = Some(item.title.clone());
        record.username = Some(item.username.clone());
        // もう保存してある。ここから先でつまずいても、断らずに「保存した」と伝える。
        let outcome = match fresh_code(&setup).filter(|_| seen.code) {
            Some(code) => page.enter_code(&origin, &code).unwrap_or_else(|_| "saved".into()),
            None => "saved".into(),
        };
        if outcome == "submitted" {
            self.pending.lock().unwrap_or_else(|e| e.into_inner()).retain(|p| !(p.origin == origin && p.item.id == item.id));
        }
        Ok(Response::AgentTwoFactor { origin, title: item.title, username: item.username, outcome })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use browser_protocol::{Envelope, Request};

    use super::*;

    const EXTENSION: &str = "chrome-extension://abc/";
    const SITE: &str = "https://shop.example";
    const KEY: &str = "JBSWY3DPEHPK3PXP";
    const URI: &str = "otpauth://totp/Shop:me?secret=JBSWY3DPEHPK3PXP&issuer=Shop";

    struct FakeHost {
        answer: Answer,
        saves: bool,
        items: Vec<Item>,
        log: Mutex<Vec<String>>,
    }

    impl Host for FakeHost {
        fn state(&self) -> VaultState {
            VaultState::Unlocked
        }
        fn items(&self) -> Option<Vec<Item>> {
            Some(self.items.clone())
        }
        fn approve(&self, _: &str, _: &str, _: &str, _: &Item) -> Answer {
            unreachable!("setting up 2FA is not a sign-in")
        }
        fn password(&self, _: &Item) -> Option<String> {
            unreachable!("the password is not needed")
        }
        fn code(&self, _: &Item) -> Option<String> {
            None
        }
        fn approve_two_factor(&self, _: &str, _: &str, _: &str, item: &Item) -> Answer {
            self.log.lock().unwrap().push(format!("ask {}", item.username));
            self.answer
        }
        fn save_two_factor(&self, item: &Item, setup: &str) -> bool {
            self.log.lock().unwrap().push(format!("save {} {setup}", item.id));
            self.saves
        }
        fn passkey(&self, _: &str, _: &str, _: &Request) -> Response {
            Response::error(ErrorCode::Denied)
        }
        fn record(&self, record: &Record) {
            self.log.lock().unwrap().push(format!("record {}", record.outcome));
        }
    }

    struct Scene {
        gateway: Arc<Gateway>,
        fake: Arc<FakeHost>,
    }

    fn item(id: &str, username: &str, url: &str) -> Item {
        Item { id: id.into(), title: "Shop".into(), username: username.into(), url: url.into(), has_totp: false }
    }

    fn scene(answer: Answer, saves: bool, items: Vec<Item>) -> Scene {
        Scene { gateway: Arc::new(Gateway::new(vec![EXTENSION.into()])), fake: Arc::new(FakeHost { answer, saves, items, log: Mutex::default() }) }
    }

    fn one(answer: Answer) -> Scene {
        scene(answer, true, vec![item("1", "me", SITE), item("2", "me", "https://other.example")])
    }

    fn shows(keys: &[&str], code: bool) -> TwoFactorPage {
        TwoFactorPage { keys: keys.iter().map(|k| (*k).to_owned()).collect(), images: Vec::new(), code }
    }

    impl Scene {
        fn ask(&self, username: Option<&str>, seen: TwoFactorPage, end: &'static str) -> Response {
            self.gateway.channel.wait(Duration::from_millis(1));
            let host: Arc<dyn Host> = self.fake.clone();
            let (gateway, worker, fake) = (Arc::clone(&self.gateway), Arc::clone(&host), Arc::clone(&self.fake));
            let done = Arc::new(AtomicBool::new(false));
            let finished = Arc::clone(&done);
            let extension = std::thread::spawn(move || {
                let wait = Envelope { caller: EXTENSION.into(), request: Request::AgentWait };
                // 本物の拡張と同じく、仕事がなくても待ち直す（コードが切り替わる直前は、次のコードまで数秒空く）。
                while !finished.load(Ordering::SeqCst) {
                    let Response::AgentJob { job, action, origin, code, .. } = gateway.handle(&worker, &wait).unwrap() else { continue };
                    let (origin, outcome, setup) = if action.starts_with("locate_setup") {
                        assert!(code.is_none());
                        (Some(SITE.to_owned()), None, Some(seen.clone()))
                    } else {
                        assert_eq!((action.as_str(), origin.as_deref()), ("fill_setup", Some(SITE)));
                        let code = code.unwrap();
                        assert!(code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()));
                        fake.log.lock().unwrap().push("type".into());
                        (None, Some(end.to_owned()), None)
                    };
                    let request = Request::AgentResult { job, origin, tab: Some(5), outcome, hints: None, setup };
                    gateway.handle(&worker, &Envelope { caller: EXTENSION.into(), request }).unwrap();
                }
            });
            let request = Request::AgentTwoFactor { via: AgentBrowser::Extension, item: None, username: username.map(str::to_owned), purpose: "p".into() };
            let response = self.gateway.handle(&host, &Envelope { caller: "agent:test".into(), request }).unwrap();
            done.store(true, Ordering::SeqCst);
            extension.join().unwrap();
            assert!(!serde_json::to_string(&response).unwrap().contains(KEY));
            response
        }

        fn log(&self) -> Vec<String> {
            std::mem::take(&mut *self.fake.log.lock().unwrap())
        }
    }

    fn ended(response: Response) -> String {
        match response {
            Response::AgentTwoFactor { outcome, .. } => outcome,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_key_is_saved_before_the_code_is_typed_and_never_returned() {
        let scene = one(Answer::Allowed);
        assert_eq!(ended(scene.ask(None, shows(&[URI, "jbsw y3dp ehpk 3pxp"], true), "submitted")), "submitted");
        assert_eq!(scene.log(), ["ask me".to_owned(), format!("save 1 {URI}"), "type".into(), "record submitted".into()]);
        // 済んだ登録の続きはない。コードの欄だけのページでは、何もしない。
        assert_eq!(scene.ask(None, shows(&[], true), "submitted"), Response::error(ErrorCode::NoSetup));
    }

    #[test]
    fn a_code_asked_on_the_next_page_needs_no_second_approval() {
        let scene = one(Answer::Allowed);
        assert_eq!(ended(scene.ask(None, shows(&["JBSW Y3DP EHPK 3PXP"], false), "")), "saved");
        assert_eq!(scene.log(), ["ask me".to_owned(), format!("save 1 {KEY}"), "record saved".into()]);
        assert_eq!(ended(scene.ask(None, shows(&[], true), "still_here")), "still_here");
        assert_eq!(ended(scene.ask(None, shows(&[KEY], true), "submitted")), "submitted");
        assert_eq!(scene.log(), ["type", "record still_here", "type", "record submitted"]);
        // 別のキーに変わっていたら、もう一度聞く。
        scene.ask(None, shows(&[KEY], false), "");
        scene.log();
        scene.ask(None, shows(&["KRSXG5DSNFXGOIDB"], false), "");
        assert_eq!(scene.log()[..2], ["ask me", "save 1 KRSXG5DSNFXGOIDB"]);
    }

    #[test]
    fn nothing_is_typed_without_approval_or_when_it_cannot_be_saved() {
        for (answer, code) in [(Answer::Denied, ErrorCode::Denied), (Answer::NoAnswer, ErrorCode::NoAnswer), (Answer::Busy, ErrorCode::Busy)] {
            let scene = one(answer);
            assert_eq!(scene.ask(None, shows(&[KEY], true), "submitted"), Response::error(code));
            assert_eq!(scene.log().len(), 2);
        }
        let scene = scene(Answer::Allowed, false, vec![item("1", "me", SITE)]);
        assert_eq!(scene.ask(None, shows(&[KEY], true), "submitted"), Response::error(ErrorCode::NotFound));
        assert!(!scene.log().contains(&"type".to_owned()));
    }

    #[test]
    fn only_an_account_of_this_site_is_used() {
        let elsewhere = scene(Answer::Allowed, true, vec![item("2", "me", "https://other.example")]);
        assert_eq!(elsewhere.ask(None, shows(&[KEY], true), "submitted"), Response::error(ErrorCode::NotFound));
        let two = scene(Answer::Allowed, true, vec![item("1", "me", SITE), item("3", "you", SITE)]);
        assert!(matches!(two.ask(None, shows(&[KEY], true), "submitted"), Response::AgentChoose { items, .. } if items.len() == 2));
        assert_eq!(two.ask(Some("nobody"), shows(&[KEY], true), "submitted"), Response::error(ErrorCode::NotFound));
        two.log();
        assert_eq!(ended(two.ask(Some("YOU"), shows(&[KEY], true), "submitted")), "submitted");
        assert_eq!(two.log()[0], "ask you");
    }

    #[test]
    fn a_page_with_two_different_keys_is_refused() {
        assert!(key_on(&shows(&[KEY, "KRSXG5DSNFXGOIDB"], true)).is_none());
        assert!(key_on(&shows(&["not a key!"], true)).is_none());
        assert_eq!(key_on(&shows(&["KRSXG5DSNFXGOIDB", URI], true)).unwrap().as_str(), URI);
    }

    /// QR コードを、余白をつけて `scale` 倍の画像にする。
    fn image(text: &str, scale: usize, invert: bool) -> QrImage {
        let code = qrcode::QrCode::new(text).unwrap();
        let (width, colors) = (code.width(), code.to_colors());
        let side = (width + 8) * scale;
        let mut bits = vec![0u8; (side * side).div_ceil(8)];
        for y in 0..side {
            for x in 0..side {
                let at = |v: usize| (v / scale).checked_sub(4);
                let dark = at(y).zip(at(x)).is_some_and(|(r, c)| r < width && c < width && colors[r * width + c] == qrcode::Color::Dark);
                if dark != invert {
                    bits[(y * side + x) / 8] |= 1 << (7 - (y * side + x) % 8);
                }
            }
        }
        QrImage { width: side as u32, height: side as u32, bits: bits.iter().map(|b| format!("{b:02x}")).collect() }
    }

    #[test]
    fn the_key_is_read_from_a_qr_code() {
        for (scale, invert) in [(3, false), (5, false), (5, true)] {
            let page = TwoFactorPage { keys: Vec::new(), images: vec![image(URI, scale, invert)], code: true };
            assert_eq!(key_on(&page).unwrap().as_str(), URI, "{scale} {invert}");
        }
        // 壊れた画像や、大きさの合わない画像は、読まない。
        for broken in [
            QrImage { width: 100, height: 100, bits: "00".into() },
            QrImage { width: u32::MAX, height: u32::MAX, bits: String::new() },
            QrImage { width: 24, height: 24, bits: "zz".repeat(72) },
            QrImage { width: 24, height: 24, bits: "ff".repeat(72) },
        ] {
            assert!(decode_qr(&broken).is_empty());
        }
    }
}
