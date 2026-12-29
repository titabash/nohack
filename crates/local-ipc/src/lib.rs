//! 同じ端末の中だけで使う、プロセス間の通信路。
//!
//! デスクトップアプリが待ち受け、拡張の仲介プログラムと AI 向けの窓口がつなぐ。
//! 使えるのは同じ利用者のプロセスだけ:
//!
//! - macOS / Linux: Unix ソケット。所有者だけが使える権限で作る。
//! - Windows: 名前付きパイプ。同じ利用者だけがつなげるアクセス制御を付け、つなぐ側は
//!   相手のプロセスが同じ利用者のものかを確かめる（別の利用者が同じ名前で待ち受けても使わない）。
//!
//! 場所はどちらもファイルのパスで指定する。Windows ではパスから名前付きパイプの名前を作り、
//! ファイルは作らない。
//!
//! 同じ利用者の権限で動く別のプロセスは、ここにつなげる。macOS の配布版は、ブラウザ拡張を名乗る相手だけは
//! 署名で確かめる（[`Stream::is_browser_host`]）。それ以外の相手からの保護は提供しない。

use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

#[cfg(unix)]
#[path = "unix.rs"]
mod imp;
#[cfg(windows)]
#[path = "windows.rs"]
mod imp;
#[cfg(target_os = "macos")]
mod peer;

/// 待ち受ける側。
pub struct Listener(imp::Listener);

impl Listener {
    /// 待ち受けを始める。前回の起動が残したものは片付ける。同じ場所で別のプロセスが
    /// 待ち受けていれば失敗する（Windows）。
    pub fn bind(path: &Path) -> io::Result<Self> {
        imp::Listener::bind(path).map(Self)
    }

    /// 次の接続を待つ。
    pub fn accept(&self) -> io::Result<Stream> {
        self.0.accept().map(Stream)
    }

    /// 接続を順に返す。終わりはない。
    pub fn incoming(&self) -> impl Iterator<Item = io::Result<Stream>> + '_ {
        std::iter::repeat_with(|| self.accept())
    }
}

/// つながった通信路。読み書きできる。
pub struct Stream(imp::Stream);

impl Stream {
    pub fn connect(path: &Path) -> io::Result<Self> {
        imp::Stream::connect(path).map(Self)
    }

    /// 相手が、本物のブラウザが起動した、NoHack の中継プログラム（`nohack-native-host`）か。
    ///
    /// 確かめるのは、macOS で、Developer ID で署名した配布版として動いているときだけ。開発版と Windows では
    /// 確かめずに真を返す（同じ署名の仲間を見分ける手がかりがない）。確かめられなければ偽。
    pub fn is_browser_host(&self) -> bool {
        #[cfg(target_os = "macos")]
        return peer::is_browser_host(self.0.as_raw_fd());
        #[cfg(not(target_os = "macos"))]
        true
    }

    /// 読み取りを待つ上限。`try_clone` した側にも効く。
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(timeout)
    }

    /// 書き込みを待つ上限。`try_clone` した側にも効く。
    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(timeout)
    }

    /// 同じ通信路をもう 1 つの値として得る（読む側と書く側を分けるため）。
    pub fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Instant;

    use super::*;

    /// テストごとに別の場所。Unix ソケットのパスは長さに上限があるので、短くする。
    fn place(name: &str) -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("nh-ipc-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    /// 受け取った行をそのまま返す相手。
    fn echo(listener: Listener) {
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                        if line.trim() == "silent" {
                            std::thread::sleep(Duration::from_secs(5));
                        }
                        writer.write_all(line.as_bytes()).unwrap();
                        line.clear();
                    }
                });
            }
        });
    }

    fn exchange(stream: &Stream, line: &str) -> String {
        let mut writer = stream.try_clone().unwrap();
        writer.write_all(line.as_bytes()).unwrap();
        writer.write_all(b"\n").unwrap();
        let mut reply = String::new();
        BufReader::new(stream.try_clone().unwrap()).read_line(&mut reply).unwrap();
        reply.trim_end().to_owned()
    }

    #[test]
    fn a_line_goes_there_and_back() {
        let path = place("a.sock");
        echo(Listener::bind(&path).unwrap());
        let stream = Stream::connect(&path).unwrap();
        assert_eq!(exchange(&stream, "hello"), "hello");
        assert_eq!(exchange(&stream, "again"), "again");
    }

    #[test]
    fn several_clients_are_served_at_once() {
        let path = place("b.sock");
        echo(Listener::bind(&path).unwrap());
        let first = Stream::connect(&path).unwrap();
        let second = Stream::connect(&path).unwrap();
        let third = Stream::connect(&path).unwrap();
        assert_eq!(exchange(&second, "two"), "two");
        assert_eq!(exchange(&third, "three"), "three");
        assert_eq!(exchange(&first, "one"), "one");
    }

    #[test]
    fn a_large_message_arrives_whole() {
        let path = place("c.sock");
        echo(Listener::bind(&path).unwrap());
        let stream = Stream::connect(&path).unwrap();
        let big = "x".repeat(300_000);
        let mut writer = stream.try_clone().unwrap();
        let sent = big.clone();
        let sender = std::thread::spawn(move || {
            writer.write_all(sent.as_bytes()).unwrap();
            writer.write_all(b"\n").unwrap();
        });
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).unwrap();
        sender.join().unwrap();
        assert_eq!(reply.trim_end(), big);
    }

    #[test]
    fn reading_gives_up_after_the_timeout() {
        let path = place("d.sock");
        echo(Listener::bind(&path).unwrap());
        let stream = Stream::connect(&path).unwrap();
        stream.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let mut writer = stream.try_clone().unwrap();
        writer.write_all(b"silent\n").unwrap();
        let started = Instant::now();
        let mut reply = String::new();
        let result = BufReader::new(stream).read_line(&mut reply);
        assert!(result.is_err(), "no reply within the timeout is an error");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn the_reader_sees_the_end_when_the_other_side_closes() {
        let path = place("e.sock");
        let listener = Listener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap();
            stream.write_all(b"bye\n").unwrap();
        });
        let stream = Stream::connect(&path).unwrap();
        let mut all = String::new();
        BufReader::new(stream).read_to_string(&mut all).unwrap();
        server.join().unwrap();
        assert_eq!(all, "bye\n");
    }

    #[test]
    fn connecting_to_nothing_fails() {
        assert!(Stream::connect(&place("nobody.sock")).is_err());
    }

    #[test]
    fn binding_again_after_the_first_listener_is_gone_works() {
        let path = place("f.sock");
        drop(Listener::bind(&path).unwrap());
        echo(Listener::bind(&path).unwrap());
        assert_eq!(exchange(&Stream::connect(&path).unwrap(), "back"), "back");
    }
}
