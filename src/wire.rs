//! v1 framing. Parse every JSON object without last-key-wins semantics, including
//! nested method parameters. Only the opener writes the one-byte stream kind.
use anyhow::{Result, ensure};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, DeserializeOwned, Visitor},
};
use serde_json::{Value, json};
use std::fmt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME: usize = 256 * 1024;
pub const CONTROL: u8 = 1;
pub const EVENTS: u8 = 2;
pub const ARTIFACT: u8 = 3;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: String,
    pub method: String,
    pub params: Value,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Failure {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Error text is controlled by another device. Only render known codes.
        let code = match self.code.as_str() {
            "DENIED" | "EXPIRED" | "NOT_FOUND" | "CONFLICT" | "INVALID_ARGUMENT" | "BUSY"
            | "UNSUPPORTED" | "OUTCOME_UNKNOWN" | "CURSOR_EXPIRED" | "NO_QUORUM" | "INTEGRITY"
            | "NOT_READY" | "BUDGET_EXCEEDED" | "QUOTA_EXHAUSTED" => &self.code,
            _ => "REMOTE_ERROR",
        };
        f.write_str(code)
    }
}
impl std::error::Error for Failure {}

pub fn failure(id: &str, code: &str) -> Value {
    json!({"id":id,"error":{"code":code,"message":"request not completed",
           "retryable":matches!(code, "BUSY" | "NOT_READY" | "NO_QUORUM")}})
}

pub fn success(id: &str, result: Value) -> Value {
    json!({"id":id,"result":result})
}

pub fn response(mut frame: Value, expected: &str) -> Result<Value> {
    let map = frame
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("invalid response"))?;
    ensure!(
        map.len() == 2 && map.get("id").and_then(Value::as_str) == Some(expected),
        "response ID or envelope mismatch"
    );
    if let Some(result) = map.remove("result") {
        Ok(result)
    } else {
        let error = map
            .remove("error")
            .ok_or_else(|| anyhow::anyhow!("invalid response"))?;
        Err(serde_json::from_value::<Failure>(error)?.into())
    }
}

struct Checked(Value);
impl<'de> Deserialize<'de> for Checked {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Check;
        impl<'de> Visitor<'de> for Check {
            type Value = Checked;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON value")
            }
            fn visit_bool<E: de::Error>(self, x: bool) -> Result<Checked, E> {
                Ok(Checked(x.into()))
            }
            fn visit_u64<E: de::Error>(self, x: u64) -> Result<Checked, E> {
                Ok(Checked(x.into()))
            }
            fn visit_i64<E: de::Error>(self, x: i64) -> Result<Checked, E> {
                Ok(Checked(x.into()))
            }
            fn visit_f64<E: de::Error>(self, x: f64) -> Result<Checked, E> {
                Ok(Checked(x.into()))
            }
            fn visit_str<E: de::Error>(self, x: &str) -> Result<Checked, E> {
                Ok(Checked(x.into()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Checked, E> {
                Ok(Checked(Value::Null))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> Result<Checked, A::Error> {
                let mut items = Vec::new();
                while let Some(Checked(v)) = a.next_element()? {
                    items.push(v);
                }
                Ok(Checked(Value::Array(items)))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut a: A) -> Result<Checked, A::Error> {
                let mut fields = serde_json::Map::new();
                while let Some(key) = a.next_key::<String>()? {
                    if fields.contains_key(&key) {
                        return Err(de::Error::custom("duplicate key"));
                    }
                    fields.insert(key, a.next_value::<Checked>()?.0);
                }
                Ok(Checked(Value::Object(fields)))
            }
        }
        d.deserialize_any(Check)
    }
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let Checked(value) = serde_json::from_slice(bytes)?;
    ensure!(value.is_object(), "object required");
    Ok(serde_json::from_value(value)?)
}

pub async fn read<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
    max: usize,
) -> Result<T> {
    let n = stream.read_u32().await? as usize;
    ensure!(
        (1..=max.min(MAX_FRAME)).contains(&n),
        "invalid frame length"
    );
    let mut body = vec![0u8; n];
    stream.read_exact(&mut body).await?;
    decode(&body)
}

pub async fn write(
    stream: &mut (impl AsyncWrite + Unpin),
    frame: &impl Serialize,
    max: usize,
) -> Result<()> {
    let body = serde_json::to_vec(frame)?;
    ensure!(
        body.len() <= max.min(MAX_FRAME) && body.first() == Some(&b'{'),
        "invalid outgoing frame"
    );
    stream.write_u32(body.len() as u32).await?;
    stream.write_all(&body).await?;
    Ok(())
}

pub async fn expect_fin(stream: &mut (impl AsyncRead + Unpin)) -> Result<()> {
    ensure!(stream.read(&mut [0]).await? == 0, "trailing bytes");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fragmented_utf8_and_headers() -> Result<()> {
        let body = r#"{"message":"双机"}"#.as_bytes();
        let (mut a, mut b) = tokio::io::duplex(1);
        let send = async {
            a.write_u32(body.len() as u32).await.unwrap();
            a.write_all(body).await.unwrap();
            a.shutdown().await.unwrap();
        };
        let ((), frame) = tokio::join!(send, read::<Value>(&mut b, MAX_FRAME));
        assert_eq!(frame?["message"], "双机");
        expect_fin(&mut b).await
    }

    #[tokio::test]
    async fn malformed_or_oversized_frames_are_rejected() {
        for bytes in [
            b"\0\0\0\0".as_slice(),
            b"\xff\xff\xff\xff",
            b"\0\0\0\x03{}",
            b"\0\0\0\x01\xff",
            b"\0\0\0\x02[]",
            b"\0\0\0",
        ] {
            assert!(read::<Value>(&mut &bytes[..], MAX_FRAME).await.is_err());
        }
        assert!(decode::<Value>(br#"{"a":[{"x":1,"\u0078":2}]}"#).is_err());
        assert!(response(json!({"id":"a","result":{},"error":{}}), "a").is_err());
        assert!(response(success("b", json!({})), "a").is_err());
        assert!(expect_fin(&mut &b"x"[..]).await.is_err());
    }
}
