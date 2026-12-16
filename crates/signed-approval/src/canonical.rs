//! 決定的な JSON（キーを整列し、空白なし）。端末と Mac が同じバイト列を作るための形式。
//!
//! JavaScript の `JSON.stringify` と一致させる:
//! - キーは UTF-16 コード単位の順で整列する（`Array.prototype.sort` の既定）。
//! - 文字列のエスケープは serde_json と同じ（`\b \f \n \r \t`、他の制御文字は `\u00xx`）。
//! - 数は整数だけを許す。小数・指数表記は、言語間で表記がずれるので拒否する。

use serde_json::Value;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CanonicalError {
    #[error("non-integer number in canonical JSON")]
    NonInteger,
}

pub fn canonical(v: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write(v, &mut out)?;
    Ok(out)
}

fn write(v: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                out.push_str(&n.to_string());
            } else {
                return Err(CanonicalError::NonInteger);
            }
        }
        Value::String(s) => out.push_str(&serde_json::to_string(s).expect("string always serialises")),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(x, out)?;
            }
            out.push(']');
        }
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("key always serialises"));
                out.push(':');
                write(&o[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}
