//! Persistent device identities and direct, authenticated QUIC sessions.
mod fleet;
mod transport;
pub mod wire;

pub use fleet::{Device, Invitation, NearbyRequest, PairWindow, Pending, Roster};
pub use iroh::{
    EndpointId,
    endpoint::{Connection, RecvStream, SendStream},
};
use std::time::{SystemTime, UNIX_EPOCH};
pub use transport::{Dial, JoinOffer, Listener, Route, Session, discover, read_request, reply};

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
