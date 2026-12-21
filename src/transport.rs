use crate::{
    Device, Invitation, Roster, now_ms,
    wire::{self, CONTROL, MAX_FRAME, Request},
};
use anyhow::{Result, bail, ensure};
use futures_util::StreamExt;
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, TransportAddr,
    address_lookup::AddrFilter,
    endpoint::{Connection, Incoming, RecvStream, SendStream, presets},
};
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    fs::File,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{sleep, timeout},
};

const PAIR: &[u8] = b"sundancer/pair/1";
const NODE: &[u8] = b"sundancer/node/1";
const SERVICE: &str = "sundancer-v1";
const FEATURES: &[&str] = &["task", "events", "artifact"];
const HANDSHAKE: Duration = Duration::from_secs(10);

/// Restrict direct candidates to LAN, loopback and existing overlay networks.
/// No address is a proof of identity.
fn allowed(addr: &SocketAddr) -> bool {
    addr.port() != 0
        && match addr.ip().to_canonical() {
            IpAddr::V4(ip) => {
                ip.is_private()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
            }
            IpAddr::V6(ip) => {
                ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
            }
        }
}

fn lan(addr: &SocketAddr) -> bool {
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() && ip.segments()[..3] != [0xfd7a, 0x115c, 0xa1e0],
    }
}

fn base(dev: &Device) -> iroh::endpoint::Builder {
    Endpoint::builder(presets::Minimal)
        .secret_key(dev.key())
        .relay_mode(RelayMode::Disabled)
        .clear_address_lookup()
}

pub struct Listener {
    pub addresses: Vec<SocketAddr>,
    pub mdns: bool,
    endpoint: Endpoint,
    _lease: File,
}

impl Listener {
    pub async fn bind(dev: &Device, addr: SocketAddr, mdns: bool) -> Result<Self> {
        let lease = dev.lease()?;
        let mut builder = base(dev)
            .clear_ip_transports()
            .bind_addr(addr)?
            .alpns(vec![PAIR.to_vec(), NODE.to_vec()]);
        if addr.ip().is_unspecified() && addr.is_ipv4() && addr.port() == 0 {
            builder = builder.bind_addr("[::]:0")?;
        }
        let endpoint = builder.bind().await?;
        let mut enabled = false;
        if mdns && !addr.ip().is_loopback() {
            let filter = AddrFilter::new(|addrs| {
                Cow::Owned(
                    addrs
                        .iter()
                        .filter(|a| matches!(a,TransportAddr::Ip(ip) if lan(ip)))
                        .cloned()
                        .collect(),
                )
            });
            if let Ok(lookup) = MdnsAddressLookup::builder()
                .service_name(SERVICE)
                .addr_filter(filter)
                .build(endpoint.id())
            {
                endpoint.address_lookup()?.add(lookup);
                enabled = true;
            }
        }
        let mut addresses = Vec::new();
        for _ in 0..20 {
            addresses = endpoint
                .addr()
                .ip_addrs()
                .copied()
                .filter(allowed)
                .take(32)
                .collect();
            if !addresses.is_empty() {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
        if addresses.is_empty() {
            addresses = endpoint
                .bound_sockets()
                .into_iter()
                .filter(allowed)
                .collect();
        }
        dev.remember(&dev.id().to_string(), &addresses)?;
        Ok(Self {
            addresses,
            mdns: enabled,
            endpoint,
            _lease: lease,
        })
    }

    pub async fn accept(&self) -> Option<Incoming> {
        self.endpoint.accept().await
    }
    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

#[derive(Serialize)]
pub struct Route {
    pub endpoint: String,
    pub addresses: Vec<SocketAddr>,
}

async fn browse(
    dev: &Device,
    duration: Duration,
    target: Option<EndpointId>,
) -> Result<Vec<Route>> {
    let lookup = MdnsAddressLookup::builder()
        .advertise(false)
        .service_name(SERVICE)
        .build(dev.id())?;
    let mut events = lookup.subscribe().await;
    let mut routes = BTreeMap::new();
    let _ = timeout(duration, async {
        while let Some(event) = events.next().await {
            match event {
                DiscoveryEvent::Discovered {
                    endpoint_info: info,
                    ..
                } => {
                    let id = info.endpoint_id;
                    if id == dev.id() || target.is_some_and(|t| t != id) {
                        continue;
                    }
                    let addresses: Vec<_> = info.ip_addrs().copied().filter(lan).take(32).collect();
                    if !addresses.is_empty() {
                        routes.insert(
                            id,
                            Route {
                                endpoint: id.to_string(),
                                addresses,
                            },
                        );
                        if target.is_some() || routes.len() >= 256 {
                            break;
                        }
                    }
                }
                DiscoveryEvent::Expired { endpoint_id } => {
                    routes.remove(&endpoint_id);
                }
                _ => {}
            }
        }
    })
    .await;
    Ok(routes.into_values().collect())
}

pub async fn discover(dev: &Device, duration: Duration) -> Result<Vec<Route>> {
    browse(dev, duration, None).await
}

#[derive(Default)]
pub struct Dial {
    pub via: Option<String>,
    pub no_mdns: bool,
    /// Extra addresses to try after the remembered routes, e.g. from a Mission roster.
    pub hints: Vec<SocketAddr>,
}

impl Dial {
    async fn connect(
        &self,
        dev: &Device,
        peer: EndpointId,
        hints: Vec<SocketAddr>,
        alpn: &[u8],
    ) -> Result<(Endpoint, Connection, Vec<SocketAddr>)> {
        ensure!(dev.id() != peer, "cannot dial this device");
        let endpoint = base(dev).bind().await?;
        let mut routes: Vec<_> = if let Some(addr) = &self.via {
            timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host(addr.as_str()),
            )
            .await??
            .filter(allowed)
            .take(32)
            .collect()
        } else {
            hints.into_iter().filter(allowed).take(32).collect()
        };
        for round in 0..2 {
            if round == 1 {
                if self.no_mdns || self.via.is_some() {
                    break;
                }
                routes = browse(dev, Duration::from_secs(4), Some(peer))
                    .await?
                    .into_iter()
                    .flat_map(|r| r.addresses)
                    .collect();
            }
            if routes.is_empty() {
                continue;
            }
            let target = routes
                .iter()
                .copied()
                .fold(EndpointAddr::new(peer), EndpointAddr::with_ip_addr);
            if let Ok(Ok(conn)) =
                timeout(Duration::from_secs(5), endpoint.connect(target, alpn)).await
            {
                ensure!(
                    conn.remote_id() == peer && conn.alpn() == alpn,
                    "unexpected remote identity"
                );
                return Ok((endpoint, conn, routes));
            }
        }
        bail!("device unreachable, check the private address or use --via host:port")
    }

    pub async fn join(&self, dev: &Device, invite: Invitation) -> Result<Roster> {
        let owner = invite.owner.parse::<EndpointId>()?;
        let known = dev.roster()?;
        ensure!(
            known.owner == invite.owner
                || (known.owner == dev.id().to_string() && known.revision == 1),
            "already in another fleet"
        );
        let (endpoint, conn, routes) = self.connect(dev, owner, invite.addresses, PAIR).await?;
        let session = Session {
            conn,
            max: MAX_FRAME,
            endpoint: Some(endpoint),
        };
        loop {
            ensure!(invite.expires_ms > now_ms(), "invitation expired");
            let result = session
                .call("pair.request", json!({"credential":invite.credential}))
                .await?;
            if result.get("pending") == Some(&Value::Bool(true)) {
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            let roster: Roster = serde_json::from_value(result)?;
            dev.enroll(&invite.owner, &roster)?;
            dev.remember(&invite.owner, &routes)?;
            session.close().await;
            return Ok(roster);
        }
    }

    pub async fn node(&self, dev: &Device, peer: EndpointId) -> Result<Session> {
        let remote = peer.to_string();
        dev.member(&remote)?;
        let mut hints = dev.routes(&remote)?;
        for h in &self.hints {
            if !hints.contains(h) && hints.len() < 32 {
                hints.push(*h);
            }
        }
        let (endpoint, conn, routes) = self.connect(dev, peer, hints, NODE).await?;
        let mut session = Session {
            conn,
            max: MAX_FRAME,
            endpoint: Some(endpoint),
        };
        let hello = Hello::new(dev.roster()?, MAX_FRAME);
        let ack: Hello = serde_json::from_value(
            session
                .call("node.hello", serde_json::to_value(hello)?)
                .await?,
        )?;
        dev.reconcile(peer, &ack.roster)?;
        session.max = ack.limit()?;
        dev.remember(&remote, &routes)?;
        Ok(session)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    version: u8,
    max_frame: usize,
    features: Vec<String>,
    roster: Roster,
}
impl Hello {
    fn new(roster: Roster, max_frame: usize) -> Self {
        Self {
            version: 1,
            max_frame,
            features: FEATURES.iter().map(|s| s.to_string()).collect(),
            roster,
        }
    }
    fn limit(&self) -> Result<usize> {
        ensure!(
            self.version == 1 && self.max_frame >= 1024,
            "unsupported protocol"
        );
        Ok(self.max_frame.min(MAX_FRAME))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairRequest {
    credential: String,
}

pub struct Session {
    pub conn: Connection,
    pub max: usize,
    // Keep the ephemeral client endpoint alive until responses have been consumed.
    endpoint: Option<Endpoint>,
}

impl Session {
    pub async fn accept(dev: &Device, incoming: Incoming) -> Result<Self> {
        let conn = timeout(HANDSHAKE, incoming).await??;
        let remote = conn.remote_id();
        let mut session = Self {
            conn,
            max: MAX_FRAME,
            endpoint: None,
        };
        if session.conn.alpn() == PAIR {
            // No runtime operation can be dispatched over a pairing connection.
            loop {
                let (mut tx, mut rx) = timeout(HANDSHAKE, session.conn.accept_bi()).await??;
                let (kind, req) = read_request(&mut rx, MAX_FRAME).await?;
                ensure!(
                    kind == CONTROL && req.method == "pair.request",
                    "pairing required"
                );
                let params: PairRequest = serde_json::from_value(req.params)?;
                let value = match dev.pair(remote, &params.credential) {
                    Ok(Some(roster)) => wire::success(&req.id, serde_json::to_value(roster)?),
                    Ok(None) => wire::success(&req.id, json!({"pending":true})),
                    Err(_) => wire::failure(&req.id, "DENIED"),
                };
                let pending = value["result"]["pending"] == true;
                reply(&mut tx, &value, MAX_FRAME).await?;
                if !pending {
                    let _ = timeout(HANDSHAKE, tx.stopped()).await;
                    bail!("pairing finished");
                }
            }
        }
        ensure!(session.conn.alpn() == NODE, "invalid protocol");
        let (mut tx, mut rx) = timeout(HANDSHAKE, session.conn.accept_bi()).await??;
        let (kind, req) = read_request(&mut rx, MAX_FRAME).await?;
        ensure!(
            kind == CONTROL && req.method == "node.hello",
            "hello required"
        );
        let hello: Hello = serde_json::from_value(req.params)?;
        let roster = match dev.reconcile(remote, &hello.roster) {
            Ok(roster) => roster,
            Err(_) => {
                reply(&mut tx, &wire::failure(&req.id, "DENIED"), MAX_FRAME).await?;
                let _ = timeout(HANDSHAKE, tx.stopped()).await;
                bail!("not a member");
            }
        };
        session.max = hello.limit()?;
        let mut ack = Hello::new(roster, session.max);
        ack.features.retain(|f| hello.features.contains(f));
        reply(
            &mut tx,
            &wire::success(&req.id, serde_json::to_value(ack)?),
            session.max,
        )
        .await?;
        Ok(session)
    }

    pub fn peer(&self) -> String {
        self.conn.remote_id().to_string()
    }

    pub async fn request(
        &self,
        kind: u8,
        method: &str,
        params: Value,
    ) -> Result<(Value, RecvStream)> {
        timeout(Duration::from_secs(30), async {
            let id = format!("{:032x}", rand::random::<u128>());
            let (mut tx, mut rx) = self.conn.open_bi().await?;
            tx.write_u8(kind).await?;
            wire::write(
                &mut tx,
                &Request {
                    id: id.clone(),
                    method: method.to_owned(),
                    params,
                },
                self.max,
            )
            .await?;
            tx.finish()?;
            let resp: Value = wire::read(&mut rx, self.max).await?;
            Ok((wire::response(resp, &id)?, rx))
        })
        .await?
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let (value, mut rx) = self.request(CONTROL, method, params).await?;
        timeout(HANDSHAKE, wire::expect_fin(&mut rx)).await??;
        Ok(value)
    }

    pub async fn close(&self) {
        self.conn.close(0u32.into(), b"done");
        if let Some(endpoint) = &self.endpoint {
            endpoint.close().await;
        }
    }
}

pub async fn read_request(stream: &mut RecvStream, max: usize) -> Result<(u8, Request)> {
    timeout(HANDSHAKE, async {
        let kind = stream.read_u8().await?;
        ensure!(matches!(kind, CONTROL | wire::ARTIFACT), "invalid stream");
        let req: Request = wire::read(stream, max).await?;
        ensure!(
            !req.id.is_empty()
                && req.id.len() <= 128
                && req.method.len() <= 64
                && req.params.is_object(),
            "invalid request"
        );
        wire::expect_fin(stream).await?;
        Ok((kind, req))
    })
    .await?
}

pub async fn reply(stream: &mut SendStream, value: &Value, max: usize) -> Result<()> {
    timeout(HANDSHAKE, wire::write(stream, value, max)).await??;
    stream.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_private_routes_and_no_overlay_in_lan_announcements() {
        for addr in [
            "1.1.1.1:80",
            "[::ffff:8.8.8.8]:53",
            "0.0.0.0:1234",
            "10.0.0.1:0",
            "100.128.0.1:1",
        ] {
            assert!(!allowed(&addr.parse().unwrap()), "{addr}");
        }
        for addr in ["100.64.0.1:1200", "[fd7a:115c:a1e0::1]:12", "127.0.0.1:1"] {
            let addr = addr.parse().unwrap();
            assert!(allowed(&addr) && !lan(&addr));
        }
        assert!(lan(&"192.168.1.68:15".parse().unwrap()));
    }
}
