//! `swift/Bridge.swift` を呼ぶ。

use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::mpsc::{channel, Sender};

use serde::{Deserialize, Serialize};

use crate::{Error, NewPasskey, Signed};

#[derive(Serialize)]
struct Request<'a> {
    create: bool,
    rp: &'a str,
    name: &'a str,
    user_id: String,
    challenge: String,
    credentials: Vec<String>,
}

#[derive(Deserialize)]
struct Reply {
    credential_id: String,
    attestation: String,
    authenticator_data: String,
    client_data: String,
    signature: String,
}

type Answer = Result<String, Error>;

extern "C" {
    fn nohack_passkey_ask(json: *const c_char, context: *mut c_void, callback: extern "C" fn(*mut c_void, i32, *const c_char));
}

extern "C" fn answered(context: *mut c_void, status: i32, json: *const c_char) {
    // SAFETY: `ask` が渡したもの。Swift 側は必ず 1 回だけ呼ぶ。
    let sender = unsafe { Box::from_raw(context.cast::<Sender<Answer>>()) };
    let answer = match status {
        // SAFETY: Swift 側が、呼び出しの間だけ有効な NUL 終端の文字列を渡す。
        0 if !json.is_null() => Ok(unsafe { CStr::from_ptr(json) }.to_string_lossy().into_owned()),
        1 => Err(Error::Cancelled),
        _ => Err(Error::Unavailable),
    };
    let _ = sender.send(answer);
}

fn ask(request: &Request) -> Result<Reply, Error> {
    let json = serde_json::to_string(request).ok().and_then(|j| CString::new(j).ok()).ok_or(Error::Unavailable)?;
    let (sender, receiver) = channel::<Answer>();
    let context = Box::into_raw(Box::new(sender)).cast();
    // SAFETY: Swift 側は、この呼び出しの間に JSON を写し取る。`context` は `answered` が受け取って片付ける。
    unsafe { nohack_passkey_ask(json.as_ptr(), context, answered) };
    let reply = receiver.recv().map_err(|_| Error::Unavailable)??;
    serde_json::from_str(&reply).map_err(|_| Error::Unavailable)
}

fn bytes(text: &str) -> Result<Vec<u8>, Error> {
    hex::decode(text).map_err(|_| Error::Unavailable)
}

pub fn create(new: &NewPasskey) -> Result<Vec<u8>, Error> {
    let credentials = new.existing.iter().map(hex::encode).collect();
    let reply = ask(&Request { create: true, rp: new.rp_id, name: new.name, user_id: hex::encode(new.user_id), challenge: hex::encode(new.challenge), credentials })?;
    bytes(&reply.attestation)
}

pub fn sign(rp_id: &str, challenge: &[u8], allowed: &[&[u8]]) -> Result<Signed, Error> {
    let credentials = allowed.iter().map(hex::encode).collect();
    let reply = ask(&Request { create: false, rp: rp_id, name: "", user_id: String::new(), challenge: hex::encode(challenge), credentials })?;
    Ok(Signed {
        credential_id: bytes(&reply.credential_id)?,
        authenticator_data: bytes(&reply.authenticator_data)?,
        client_data: bytes(&reply.client_data)?,
        signature: bytes(&reply.signature)?,
    })
}
