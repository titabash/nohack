//! 各製品の書き出しの形を真似た、架空のデータでのテスト。

use super::*;

fn ok(bytes: &[u8]) -> Parsed {
    i18n::set(i18n::Lang::Ja);
    parse(bytes).unwrap_or_else(|e| panic!("{e}"))
}

fn first(p: &Parsed) -> &ItemInput {
    &p.items[0].item
}

#[test]
fn chrome() {
    let p = ok(b"\xEF\xBB\xBFname,url,username,password,note\r\nexample.com,https://example.com/login,alice,pw1,\"line1\nline2\"\r\n,https://www.other.test/,bob,pw2,\r\n");
    assert_eq!(p.source, Source::Chrome);
    assert_eq!(p.items.len(), 2);
    assert_eq!((first(&p).title.as_str(), first(&p).username.as_str(), first(&p).password.as_str()), ("example.com", "alice", "pw1"));
    assert_eq!(first(&p).notes, "line1\nline2");
    // 名前がなければ、URL のホスト名を題名にする。
    assert_eq!(p.items[1].item.title, "other.test");
}

#[test]
fn firefox_skips_its_own_account_and_uses_host_as_title() {
    let p = ok(br#""url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"
"https://shop.example","carol","pw","","https://shop.example","{1}","1","1","1"
"chrome://FirefoxAccounts","x","y","Firefox Accounts credentials","","{2}","1","1","1"
"#);
    assert_eq!(p.source, Source::Firefox);
    assert_eq!(p.items.len(), 1);
    assert_eq!(p.skipped, 1);
    assert_eq!(first(&p).title, "shop.example");
}

#[test]
fn apple_passwords_with_totp() {
    let p = ok(b"Title,URL,Username,Password,Notes,OTPAuth\ngithub.com (dave),https://github.com/,dave,pw,,otpauth://totp/GitHub:dave?secret=JBSWY3DPEHPK3PXP\n");
    assert_eq!(p.source, Source::Apple);
    assert!(first(&p).totp.starts_with("otpauth://"));
}

#[test]
fn bitwarden_csv_skips_cards_and_keeps_notes() {
    let p = ok(b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Mail,,\"pin: 1234\",0,https://mail.example,erin,pw,JBSWY3DPEHPK3PXP\n,,card,Visa,,,0,,,,\n,,note,Wi-Fi,ssid home,,0,,,,\n");
    assert_eq!(p.source, Source::Bitwarden);
    assert_eq!(p.items.len(), 2);
    assert_eq!(p.skipped, 1);
    assert_eq!(first(&p).notes, "pin: 1234");
    assert_eq!(first(&p).totp, "JBSWY3DPEHPK3PXP");
    assert_eq!(p.items[1].item.notes, "ssid home");
}

#[test]
fn lastpass_secure_notes() {
    let p = ok(b"url,username,password,totp,extra,name,grouping,fav\nhttps://a.example,frank,pw,,,A,Work,0\nhttp://sn,,,,secret note body,Note,Personal,0\n");
    assert_eq!(p.source, Source::LastPass);
    assert_eq!(p.items.len(), 2);
    assert_eq!(p.items[1].item.url, "");
    assert_eq!(p.items[1].item.notes, "secret note body");
}

#[test]
fn onepassword_csv() {
    let p = ok(b"Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nBank,https://bank.example,gina,pw,,false,false,,\n");
    assert_eq!(p.source, Source::OnePassword);
    assert_eq!(first(&p).title, "Bank");
}

#[test]
fn keepassxc_and_proton_and_dashlane_and_nordpass_headers() {
    let kp = ok(b"\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\"Root\",\"Router\",\"admin\",\"pw\",\"http://192.168.0.1\",\"\",\"\",\"0\",\"x\",\"x\"\n");
    assert_eq!(kp.source, Source::KeePassXc);
    let proton = ok(b"type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,Forum,https://forum.example,h@example.com,,pw,,,1,1,Personal\n");
    assert_eq!(proton.source, Source::ProtonPass);
    // ユーザー名がなければ、メールアドレスを使う。
    assert_eq!(first(&proton).username, "h@example.com");
    let dashlane = ok(b"username,username2,username3,title,password,note,url,category,otpSecret\nivan,,,Site,pw,,https://site.example,,\n");
    assert_eq!(dashlane.source, Source::Dashlane);
    let nord = ok(b"name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type\nApp,https://app.example,https://alt.example,jane,pw,,,,,,,,,,,,,,,,password\n");
    assert_eq!(nord.source, Source::NordPass);
    assert_eq!(first(&nord).notes, "ほかの URL: https://alt.example");
}

#[test]
fn duplicates_in_the_file_are_merged() {
    let p = ok(b"name,url,username,password,note\na,https://www.dup.example,kim,pw,\nb,https://dup.example/x,KIM,pw,\nc,https://dup.example,kim,other,\n");
    assert_eq!(p.items.len(), 2);
    assert_eq!(p.merged, 1);
}

#[test]
fn rows_without_secrets_are_skipped_and_unknown_files_refused() {
    let p = ok(b"name,url,username,password,note\nonly-url,https://x.example,,,\nreal,https://y.example,leo,pw,\nno-pass,https://z.example,leo,,\n");
    // パスワードがなくてもユーザー名があれば残す。URL だけの行は読み飛ばす。
    assert_eq!((p.items.len(), p.skipped), (2, 1));
    assert!(matches!(parse(b"hello,world\n1,2\n"), Err(ImportError::Unsupported(_))));
    assert!(matches!(parse(b"name,url,username,password,note\n"), Err(ImportError::Unsupported(_))));
}

#[test]
fn bitwarden_json_and_encrypted_json() {
    let json = br#"{"encrypted":false,"folders":[],"items":[
      {"type":1,"name":"Shop","notes":null,"fields":[{"name":"PIN","value":"9876","type":1}],
       "login":{"uris":[{"uri":"https://shop.example"},{"uri":"https://m.shop.example"}],"username":"mia","password":"pw","totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"}},
      {"type":3,"name":"Card","card":{}}]}"#;
    let p = ok(json);
    assert_eq!(p.source, Source::Bitwarden);
    assert_eq!((p.items.len(), p.skipped), (1, 1));
    assert_eq!(first(&p).url, "https://shop.example");
    assert_eq!(first(&p).notes, "ほかの URL: https://m.shop.example\nPIN: 9876");
    assert!(matches!(parse(br#"{"encrypted":true,"encKeyValidation_DO_NOT_EDIT":"x","data":"y"}"#), Err(ImportError::Encrypted(_))));
}

fn zip_of(name: &str, body: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut out = Cursor::new(Vec::new());
    let mut w = zip::ZipWriter::new(&mut out);
    w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
    w.write_all(body).unwrap();
    w.finish().unwrap();
    out.into_inner()
}

#[test]
fn onepassword_1pux() {
    let data = br#"{"accounts":[{"attrs":{},"vaults":[{"attrs":{"name":"Private"},"items":[
      {"uuid":"a","state":"active","categoryUuid":"001",
       "overview":{"title":"Example","url":"https://example.com","urls":[{"label":"","url":"https://example.com"},{"label":"","url":"https://alt.example.com"}]},
       "details":{"loginFields":[{"designation":"username","value":"nora"},{"designation":"password","value":"pw"}],"notesPlain":"hi",
         "sections":[{"title":"","fields":[{"title":"one-time password","value":{"totp":"otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"}},{"title":"recovery","value":{"concealed":"abcd"}}]}]}},
      {"uuid":"b","state":"trashed","categoryUuid":"001","overview":{"title":"Old"},"details":{"password":"x"}},
      {"uuid":"c","state":"active","categoryUuid":"002","overview":{"title":"Card"},"details":{}}]}]}]}"#;
    let p = ok(&zip_of("export.data", data));
    assert_eq!(p.source, Source::OnePassword);
    assert_eq!((p.items.len(), p.skipped), (1, 1));
    let it = first(&p);
    assert_eq!((it.username.as_str(), it.password.as_str()), ("nora", "pw"));
    assert!(it.totp.starts_with("otpauth://"));
    assert_eq!(it.notes, "hi\nほかの URL: https://alt.example.com\nrecovery: abcd");
}

#[test]
fn proton_zip_and_dashlane_zip() {
    let data = br#"{"version":"1","userId":"u","encrypted":false,"vaults":{"v1":{"name":"Personal","items":[
      {"itemId":"i","state":1,"data":{"type":"login","metadata":{"name":"Git","note":""},"extraFields":[],
       "content":{"itemEmail":"o@example.com","itemUsername":"oscar","password":"pw","urls":["https://git.example"],"totpUri":""}}},
      {"itemId":"j","state":2,"data":{"type":"login","metadata":{"name":"Trash"},"content":{"password":"x"}}}]}}}"#;
    let p = ok(&zip_of("Proton Pass/data.json", data));
    assert_eq!(p.source, Source::ProtonPass);
    assert_eq!(p.items.len(), 1);
    assert_eq!(first(&p).notes, "メールアドレス: o@example.com");
    let d = ok(&zip_of("credentials.csv", b"username,username2,username3,title,password,note,url,category,otpSecret\npia,,,Site,pw,,https://site.example,,\n"));
    assert_eq!(d.source, Source::Dashlane);
}

#[test]
fn hosts_and_site_keys() {
    assert_eq!(host_of("https://WWW.Example.com:8443/a?b"), "example.com");
    assert_eq!(host_of("example.com/login"), "example.com");
    assert_eq!(site_key("https://a.example", " Bob "), site_key("a.example", "bob"));
}

#[test]
fn unreadable_totp_moves_to_notes() {
    let p = ok(b"Title,URL,Username,Password,Notes,OTPAuth\nSite,https://s.example,u,pw,,not a secret!\n");
    assert_eq!(first(&p).totp, "");
    assert_eq!(first(&p).notes, "確認コード（2FA）の設定: not a secret!");
}

#[test]
fn multiple_urls_android_apps_and_lastpass_html() {
    let bw = ok(b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Multi,,,0,\"https://a.example,https://b.example\",u,pw,\n");
    assert_eq!(first(&bw).url, "https://a.example");
    assert_eq!(first(&bw).notes, "ほかの URL: https://b.example");
    let proton = ok(b"type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,P,\"https://p.example, https://q.example\",[],,u,pw,,,1,1,V\n");
    assert_eq!(first(&proton).url, "https://p.example");
    let chrome = ok(b"name,url,username,password,note\n,android://abc==@com.example.app/,u,pw,\n");
    assert_eq!(first(&chrome).title, "com.example.app");
    let lp = ok(b"<html><body><pre>url,username,password,totp,extra,name,grouping,fav\nhttps://l.example,u,p&amp;w,,,L,,0\n</pre></body></html>");
    assert_eq!(lp.source, Source::LastPass);
    assert_eq!(first(&lp).password, "p&w");
}

#[test]
fn dashlane_zip_with_secure_notes() {
    use std::io::Write;
    let mut out = Cursor::new(Vec::new());
    let mut w = zip::ZipWriter::new(&mut out);
    w.start_file("credentials.csv", zip::write::SimpleFileOptions::default()).unwrap();
    w.write_all(b"username,username2,username3,title,password,note,url,category,otpSecret\nq,,,Site,pw,,https://site.example,,\n").unwrap();
    w.start_file("securenotes.csv", zip::write::SimpleFileOptions::default()).unwrap();
    w.write_all(b"title,note\nDoor code,1234\n").unwrap();
    w.finish().unwrap();
    let p = ok(&out.into_inner());
    assert_eq!(p.source, Source::Dashlane);
    assert_eq!(p.items.len(), 2);
    assert_eq!(p.items[1].item.notes, "1234");
}

// ---- 直接の受け取り（CXF）とマージ ----

/// テスト用の P-256 の秘密鍵（PKCS#8 DER）を base64url で。
fn pkcs8_b64() -> String {
    use base64::Engine;
    use p256::pkcs8::EncodePrivateKey;
    let key = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.to_pkcs8_der().unwrap().as_bytes())
}

fn cxf_sample() -> String {
    format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"com.example.pm","exporterDisplayName":"Example PM","timestamp":1700000000,
        "accounts":[{{"id":"AQID","username":"u","email":"e","collections":[],"items":[
          {{"id":"AQ","creationAt":1700000000,"title":"Example","scope":{{"urls":["https://example.com/login","https://alt.example.com"],"androidApps":[]}},
            "credentials":[
              {{"type":"basic-auth","username":{{"fieldType":"string","value":"alice"}},"password":{{"fieldType":"concealed-string","value":"pw1"}}}},
              {{"type":"passkey","credentialId":"CQk","rpId":"example.com","username":"alice","userDisplayName":"Alice","userHandle":"Bw","key":"{key}"}},
              {{"type":"totp","secret":"JBSWY3DPEHPK3PXP","period":30,"digits":6,"algorithm":"sha1","issuer":"Example"}},
              {{"type":"note","content":{{"fieldType":"string","value":"hello"}}}}]}},
          {{"id":"Ag","title":"","credentials":[
              {{"type":"passkey","credentialId":"Cgo","rpId":"passkey-only.example","username":"bob","userDisplayName":"Bob","userHandle":"CA","key":"{key}"}}]}},
          {{"id":"Aw","title":"Card","credentials":[{{"type":"credit-card","number":{{"fieldType":"string","value":"4111"}}}}]}}
        ]}}]}}"#,
        key = pkcs8_b64()
    )
}

#[test]
fn credential_exchange_brings_passwords_passkeys_and_2fa() {
    let p = ok(cxf_sample().as_bytes());
    assert_eq!(p.source, Source::Exchange);
    assert_eq!(p.label, "Example PM");
    assert_eq!((p.items.len(), p.skipped), (2, 1));
    let first = &p.items[0];
    assert_eq!((first.item.username.as_str(), first.item.password.as_str()), ("alice", "pw1"));
    assert_eq!(first.item.url, "https://example.com/login");
    assert!(first.item.totp.starts_with("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"));
    assert!(totp::Totp::parse(&first.item.totp).is_ok());
    assert!(first.item.notes.contains("hello") && first.item.notes.contains("https://alt.example.com"));
    assert_eq!(first.passkeys.len(), 1);
    assert_eq!(first.passkeys[0].rp_id, "example.com");
    // 受け取った鍵で署名できる。
    assert!(first.passkeys[0].public_key_cose().is_ok());
    let second = &p.items[1];
    assert_eq!((second.item.title.as_str(), second.item.url.as_str()), ("passkey-only.example", "https://passkey-only.example"));
    assert_eq!(second.passkeys.len(), 1);
}

#[test]
fn a_broken_passkey_key_is_dropped_but_the_password_stays() {
    let json = cxf_sample().replace(&pkcs8_b64(), "AAAA");
    let p = ok(json.as_bytes());
    assert_eq!(p.items.len(), 1);
    assert!(p.items[0].passkeys.is_empty());
    assert_eq!(p.items[0].item.password, "pw1");
}

mod merging {
    use super::*;
    use crate::merge::{plan, Choice, Current, CurrentSecret, Status, Step};
    use zeroize::Zeroizing;

    fn current(id: &str, url: &str, user: &str, password: &str, totp: &str) -> Current {
        Current {
            id: id.into(),
            url: url.into(),
            username: user.into(),
            title: format!("Saved {id}"),
            secret: Some(CurrentSecret {
                password: Zeroizing::new(password.into()),
                notes: Zeroizing::new(String::new()),
                totp: Zeroizing::new(totp.into()),
                passkey_ids: Vec::new(),
            }),
        }
    }

    fn incoming(csv: &str) -> Vec<crate::Incoming> {
        ok(format!("name,url,username,password,note\n{csv}").as_bytes()).items
    }

    #[test]
    fn same_update_conflict_and_new_are_told_apart() {
        let now = vec![
            current("a", "https://a.example", "u", "pw", ""),
            current("b", "https://b.example", "u", "pw", ""),
            current("c", "https://c.example", "u", "old", ""),
        ];
        let items = incoming("A,https://www.a.example/x,U,pw,\nB,https://b.example,u,pw,new note\nC,https://c.example,u,newer,\nD,https://d.example,u,pw,\n");
        let planned = plan(&now, items, "Example");
        let status: Vec<_> = planned.iter().map(|p| p.status).collect();
        assert_eq!(status, [Status::Same, Status::Update, Status::Conflict, Status::New]);

        // 足りない情報を足す: 今の題名とパスワードはそのまま、メモだけ増える。
        let update = planned[1].replace.as_ref().unwrap();
        assert_eq!((update.title.as_str(), update.password.as_str()), ("Saved b", "pw"));
        assert_eq!(update.notes, "Example から: new note");

        // 食い違い: 選び方で手順が変わる。取り込んだ方を使うときは、前のパスワードをメモに残す。
        let c = &planned[2];
        assert!(matches!(c.step(Choice::KeepBoth), Step::Add(i, _) if i.password == "newer"));
        assert!(matches!(c.step(Choice::KeepCurrent), Step::Skip));
        match c.step(Choice::UseImported) {
            Step::Update(id, i, _) => {
                assert_eq!((id, i.password.as_str()), ("c", "newer"));
                assert!(i.notes.contains("以前のパスワード: old"));
            }
            _ => panic!("expected an update"),
        }
        assert!(matches!(planned[0].step(Choice::KeepBoth), Step::Skip));
    }

    #[test]
    fn missing_2fa_is_added_and_a_different_one_goes_to_notes() {
        let now = vec![current("a", "https://a.example", "u", "pw", ""), current("b", "https://b.example", "u", "pw", "JBSWY3DPEHPK3PXP")];
        let p = ok(b"Title,URL,Username,Password,Notes,OTPAuth\nA,https://a.example,u,pw,,otpauth://totp/A?secret=KRSXG5A\nB,https://b.example,u,pw,,otpauth://totp/B?secret=KRSXG5A\n");
        let planned = plan(&now, p.items, "Apple");
        assert_eq!(planned[0].status, Status::Update);
        assert_eq!(planned[0].replace.as_ref().unwrap().totp, "otpauth://totp/A?secret=KRSXG5A");
        let b = planned[1].replace.as_ref().unwrap();
        assert_eq!(b.totp, "JBSWY3DPEHPK3PXP");
        assert!(b.notes.contains("otpauth://totp/B?secret=KRSXG5A"));
    }

    #[test]
    fn passkeys_join_the_matching_item_and_known_ones_are_not_added_twice() {
        let mut now = vec![current("a", "https://example.com", "alice", "pw1", "")];
        let p = ok(cxf_sample().as_bytes());
        let planned = plan(&now, p.items, "Example PM");
        assert_eq!(planned[0].status, Status::Update);
        assert_eq!(planned[0].passkeys.len(), 1);
        assert_eq!(planned[1].status, Status::New);

        now[0].secret.as_mut().unwrap().passkey_ids.push(vec![9, 9]);
        now[0].secret.as_mut().unwrap().totp = Zeroizing::new("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&algorithm=SHA1&issuer=Example".into());
        now[0].secret.as_mut().unwrap().notes = Zeroizing::new("hello\nほかの URL: https://alt.example.com".into());
        let again = plan(&now, ok(cxf_sample().as_bytes()).items, "Example PM");
        assert_eq!(again[0].status, Status::Same);
    }

    #[test]
    fn a_vault_whose_secrets_cannot_be_read_marks_matches_as_duplicates() {
        let now = vec![Current { id: "a".into(), url: "https://a.example".into(), username: "u".into(), title: "A".into(), secret: None }];
        let planned = plan(&now, incoming("A,https://a.example,u,pw,\n"), "Chrome");
        assert_eq!(planned[0].status, Status::Duplicate);
        assert!(matches!(planned[0].step(Choice::KeepCurrent), Step::Skip));
        assert!(matches!(planned[0].step(Choice::UseImported), Step::Update("a", _, _)));
    }

    #[test]
    fn one_saved_item_is_matched_only_once() {
        let now = vec![current("a", "https://a.example", "u", "pw", "")];
        let planned = plan(&now, incoming("A,https://a.example,u,pw,\nA2,https://a.example,u,other,\n"), "Chrome");
        assert_eq!(planned[0].status, Status::Same);
        assert_eq!(planned[1].status, Status::New);
    }
}
