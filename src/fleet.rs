//! A single fleet authority signs complete membership snapshots. Addresses are
//! local hints only. Issuing a membership never grants a runtime operation.
use crate::{now_ms, wire};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use iroh::{EndpointId, SecretKey, Signature};
use nix::{libc, unistd::Uid};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior::Immediate, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

mod nearby;
pub(crate) use nearby::Ticket;
pub use nearby::{NearbyRequest, PairWindow};

#[derive(Clone)]
pub struct Device {
    home: PathBuf,
    secret: SecretKey,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Roster {
    pub owner: String,
    pub revision: u64,
    // The revision at which each identity joined invalidates old grants on rejoin.
    pub members: BTreeMap<String, u64>,
    signature: String,
}

impl Roster {
    fn message(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "sundancer/fleet/1",
            &self.owner,
            self.revision,
            &self.members,
        ))?)
    }
    fn sign(&mut self, key: &SecretKey) -> Result<()> {
        ensure!(
            key.public().to_string() == self.owner,
            "only the fleet owner can sign membership"
        );
        self.signature = B64.encode(key.sign(&self.message()?).to_bytes());
        Ok(())
    }
    fn verify(&self, owner: &str) -> Result<()> {
        ensure!(
            self.owner == owner
                && self.members.get(owner) == Some(&1)
                && self.members.len() <= 256
                && self.members.iter().all(|(id, rev)| id
                    .parse::<EndpointId>()
                    .is_ok_and(|key| key.to_string() == *id)
                    && (1..=self.revision).contains(rev)),
            "invalid fleet record"
        );
        let raw: [u8; 64] = B64
            .decode(&self.signature)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid signature"))?;
        owner
            .parse::<EndpointId>()?
            .verify(&self.message()?, &Signature::from_bytes(&raw))?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invitation {
    pub owner: String,
    pub addresses: Vec<SocketAddr>,
    pub expires_ms: i64,
    pub(crate) credential: String,
}

impl Invitation {
    pub fn decode(text: &str) -> Result<Self> {
        ensure!(text.len() <= 8192, "invalid invitation");
        let encoded = text
            .trim()
            .strip_prefix("sd1.")
            .context("invalid invitation")?;
        let bytes = B64
            .decode(encoded)
            .map_err(|_| anyhow::anyhow!("invalid invitation"))?;
        let invite: Self =
            wire::decode(&bytes).map_err(|_| anyhow::anyhow!("invalid invitation"))?;
        ensure!(
            invite
                .owner
                .parse::<EndpointId>()
                .is_ok_and(|id| id.to_string() == invite.owner)
                && invite.addresses.len() <= 32
                && invite.credential.len() == 43
                && B64
                    .decode(&invite.credential)
                    .is_ok_and(|value| value.len() == 32),
            "invalid invitation"
        );
        ensure!(invite.expires_ms > now_ms(), "invitation expired");
        Ok(invite)
    }
}

#[derive(Serialize)]
pub struct Pending {
    pub endpoint: String,
    pub expires_ms: i64,
}

fn connect(home: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(
        home.join("beacon.db"),
        OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_secs(5))?;
    Ok(db)
}

fn current(db: &Connection) -> Result<Roster> {
    let json: String = db.query_row("SELECT roster FROM identity WHERE singleton=1", [], |r| {
        r.get(0)
    })?;
    Ok(serde_json::from_str(&json)?)
}

fn save(db: &Connection, roster: &Roster) -> Result<()> {
    db.execute(
        "UPDATE identity SET roster=?1 WHERE singleton=1",
        [serde_json::to_string(roster)?],
    )?;
    Ok(())
}

impl Device {
    pub fn open(home: &Path) -> Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(home)?;
        let meta = fs::symlink_metadata(home)?;
        ensure!(
            meta.is_dir() && meta.uid() == Uid::effective().as_raw() && meta.mode() & 0o077 == 0,
            "expected a private device directory (0700)"
        );
        let home = home.canonicalize()?;
        let path = home.join("beacon.db");
        if !path.try_exists()? {
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)?;
        }
        let meta = fs::symlink_metadata(&path)?;
        ensure!(
            meta.is_file() && meta.uid() == Uid::effective().as_raw() && meta.mode() & 0o077 == 0,
            "expected a private identity database"
        );
        let mut db = connect(&home)?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        ensure!(matches!(version, 0 | 1), "unsupported Beacon database");
        if version == 0 {
            let tx = db.transaction_with_behavior(Immediate)?;
            tx.execute_batch(include_str!("fleet.sql"))?;
            let key = SecretKey::generate();
            let owner = key.public().to_string();
            let mut roster = Roster {
                owner: owner.clone(),
                revision: 1,
                members: BTreeMap::from([(owner, 1)]),
                signature: String::new(),
            };
            roster.sign(&key)?;
            tx.execute(
                "INSERT OR IGNORE INTO identity VALUES (1,?1,?2)",
                params![key.to_bytes(), serde_json::to_string(&roster)?],
            )?;
            tx.commit()?;
        }
        let raw: [u8; 32] = db.query_row("SELECT secret FROM identity", [], |r| r.get(0))?;
        let roster = current(&db)?;
        roster.verify(&roster.owner)?;
        Ok(Self {
            home,
            secret: SecretKey::from_bytes(&raw),
        })
    }

    pub fn home(&self) -> &Path {
        &self.home
    }
    pub fn id(&self) -> EndpointId {
        self.secret.public()
    }
    pub(crate) fn key(&self) -> SecretKey {
        self.secret.clone()
    }

    /// A local listener can be starting, stopped, or alive with an
    /// unresponsive control socket. Only report stopped if its lease is free.
    pub fn listener_active(&self) -> Result<bool> {
        let file = Self::lock_file(self.home(), "listener.lock")?;
        match file.try_lock() {
            Ok(()) => Ok(false),
            Err(std::fs::TryLockError::WouldBlock) => Ok(true),
            Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    /// Serialize changes to the default worker independently from its listener.
    pub fn lifecycle_lease(&self) -> Result<File> {
        let file = Self::lock_file(self.home(), "node-lifecycle.lock")?;
        file.try_lock()
            .context("another local worker change is in progress")?;
        Ok(file)
    }

    fn lock_file(home: &Path, name: &str) -> Result<File> {
        Ok(OpenOptions::new()
            .mode(0o600)
            .create(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(home.join(name))?)
    }

    /// Exclude a listener while changing an on-disk format it may be using.
    /// The listener itself holds this lease until its endpoint shuts down.
    pub fn listener_lease(home: &Path) -> Result<File> {
        let file = Self::lock_file(home, "listener.lock")?;
        file.try_lock()
            .context("a node is already serving this device")?;
        Ok(file)
    }

    pub fn roster(&self) -> Result<Roster> {
        current(&connect(&self.home)?)
    }

    pub fn member(&self, peer: &str) -> Result<u64> {
        let state = self.roster()?;
        ensure!(
            state.members.contains_key(&self.id().to_string()),
            "device removed"
        );
        state
            .members
            .get(peer)
            .copied()
            .context("not a fleet member")
    }

    pub fn remember(&self, peer: &str, hints: &[SocketAddr]) -> Result<()> {
        ensure!(hints.len() <= 32, "too many routes");
        connect(&self.home)?.execute(
            "INSERT INTO routes(peer, addresses) VALUES(?1, ?2)
             ON CONFLICT(peer) DO UPDATE SET addresses = excluded.addresses
             WHERE routes.addresses <> excluded.addresses",
            params![peer, serde_json::to_string(&hints)?],
        )?;
        Ok(())
    }

    pub fn routes(&self, peer: &str) -> Result<Vec<SocketAddr>> {
        let row: Option<String> = connect(&self.home)?
            .query_row("SELECT addresses FROM routes WHERE peer=?1", [peer], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(serde_json::from_str(row.as_deref().unwrap_or("[]"))?)
    }

    pub fn invite(&self, target: Option<EndpointId>, ttl: u64) -> Result<String> {
        ensure!(
            (1..=600).contains(&ttl),
            "invitation duration must be 1 to 600 seconds"
        );
        let owner = self.id().to_string();
        ensure!(self.roster()?.owner == owner, "only the owner can invite");
        ensure!(target != Some(self.id()), "cannot invite this device");
        let credential = B64.encode(rand::random::<[u8; 32]>());
        let digest = Sha256::digest(credential.as_bytes());
        let expires_ms = now_ms() + ttl as i64 * 1000;
        let mut db = connect(&self.home)?;
        let tx = db.transaction_with_behavior(Immediate)?;
        tx.execute("DELETE FROM invitations WHERE expires_ms<=?1", [now_ms()])?;
        tx.execute(
            "INSERT INTO invitations VALUES(?1,?2,?3,?4)",
            params![
                digest.as_slice(),
                expires_ms,
                target.map(|id| id.to_string()),
                target.is_some()
            ],
        )?;
        tx.commit()?;
        let addresses = self.routes(&owner)?;
        Ok(format!(
            "sd1.{}",
            B64.encode(serde_json::to_vec(&Invitation {
                owner,
                addresses,
                expires_ms,
                credential
            })?)
        ))
    }

    pub fn pending(&self) -> Result<Vec<Pending>> {
        Ok(self
            .invitation_requests()?
            .into_iter()
            .filter_map(|(request, approved)| (!approved).then_some(request))
            .collect())
    }

    /// An approved invitation still needs its recipient to complete the
    /// authenticated handshake before that identity becomes a fleet member.
    pub fn invitation_requests(&self) -> Result<Vec<(Pending, bool)>> {
        let db = connect(&self.home)?;
        let mut stmt = db.prepare(
            "SELECT target,MAX(expires_ms),approved FROM invitations
            WHERE target IS NOT NULL AND expires_ms>?1 GROUP BY target,approved ORDER BY target",
        )?;
        Ok(stmt
            .query_map([now_ms()], |r| {
                Ok((
                    Pending {
                        endpoint: r.get(0)?,
                        expires_ms: r.get(1)?,
                    },
                    r.get(2)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn approve(&self, peer: EndpointId, approved: bool) -> Result<()> {
        let sql = if approved {
            "UPDATE invitations SET approved=1"
        } else {
            "DELETE FROM invitations"
        };
        let n = connect(&self.home)?.execute(
            &format!("{sql} WHERE target=?1 AND approved=0 AND expires_ms>?2"),
            params![peer.to_string(), now_ms()],
        )?;
        ensure!(n > 0, "no active pairing request for this identity");
        Ok(())
    }

    /// Bind an unused invitation to the authenticated handshake identity.
    /// Consumption and the signed roster update share one write transaction.
    pub(crate) fn pair(&self, remote: EndpointId, token: &str) -> Result<Option<Roster>> {
        ensure!(
            remote != self.id() && token.len() == 43,
            "invalid invitation"
        );
        let peer = remote.to_string();
        let mut db = connect(&self.home)?;
        let tx = db.transaction_with_behavior(Immediate)?;
        let digest = Sha256::digest(token.as_bytes());
        let (target, approved): (Option<String>, bool) = tx.query_row(
            "SELECT target,approved FROM invitations WHERE digest=?1 AND expires_ms>?2",
            params![digest.as_slice(), now_ms()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(target.as_ref().is_none_or(|id| id == &peer), "wrong device");
        if !approved {
            if target.is_none() {
                tx.execute(
                    "UPDATE invitations SET target=?1 WHERE digest=?2",
                    params![peer, digest.as_slice()],
                )?;
            }
            tx.commit()?;
            return Ok(None);
        }
        let roster = self.admit(&tx, peer)?;
        let n = tx.execute(
            "DELETE FROM invitations WHERE digest=?1 AND expires_ms>?2",
            params![digest.as_slice(), now_ms()],
        )?;
        ensure!(n == 1, "expired invitation");
        tx.commit()?;
        Ok(Some(roster))
    }

    fn admit(&self, tx: &rusqlite::Transaction<'_>, peer: String) -> Result<Roster> {
        let mut roster = current(tx)?;
        ensure!(roster.owner == self.id().to_string(), "not an authority");
        ensure!(peer != roster.owner, "cannot join this device to itself");
        if !roster.members.contains_key(&peer) {
            ensure!(roster.members.len() < 256, "fleet at capacity");
            roster.revision += 1;
            roster.members.insert(peer, roster.revision);
            roster.sign(&self.secret)?;
            save(tx, &roster)?;
        }
        Ok(roster)
    }

    pub fn remove(&self, peer: EndpointId) -> Result<()> {
        let mut db = connect(&self.home)?;
        let tx = db.transaction_with_behavior(Immediate)?;
        let mut roster = current(&tx)?;
        ensure!(
            roster.owner == self.id().to_string() && peer != self.id(),
            "owner operation required"
        );
        ensure!(
            roster.members.remove(&peer.to_string()).is_some(),
            "not a member"
        );
        roster.revision += 1;
        roster.sign(&self.secret)?;
        save(&tx, &roster)?;
        tx.execute("DELETE FROM invitations", [])?;
        tx.execute("DELETE FROM routes WHERE peer=?1", [peer.to_string()])?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn enroll(&self, owner: &str, next: &Roster) -> Result<()> {
        next.verify(owner)?;
        let local = self.id().to_string();
        ensure!(
            owner != local && next.members.contains_key(&local),
            "expected a different owner and this device in the signed roster"
        );
        let mut db = connect(&self.home)?;
        let tx = db.transaction_with_behavior(Immediate)?;
        let old = current(&tx)?;
        ensure!(
            (old.owner == local && old.revision == 1)
                || (old.owner == owner && (next.revision > old.revision || *next == old)),
            "cannot replace an existing fleet"
        );
        save(&tx, next)?;
        tx.execute("DELETE FROM invitations", [])?;
        tx.commit()?;
        Ok(())
    }

    pub fn reconcile(&self, remote: EndpointId, next: &Roster) -> Result<Roster> {
        let mut db = connect(&self.home)?;
        let tx = db.transaction_with_behavior(Immediate)?;
        let mut known = current(&tx)?;
        next.verify(&known.owner)?;
        if next.revision > known.revision {
            ensure!(
                self.id().to_string() != known.owner,
                "invalid authority revision"
            );
            save(&tx, next)?;
            known = next.clone();
        } else if next.revision == known.revision && *next != known {
            bail!("conflicting roster");
        }
        tx.commit()?;
        ensure!(
            known.members.contains_key(&remote.to_string())
                && known.members.contains_key(&self.id().to_string()),
            "not a member"
        );
        Ok(known)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembering_unchanged_routes_does_not_rewrite_the_database() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dev = Device::open(&home.path().join("node"))?;
        let peer = dev.id().to_string();
        let first = "127.0.0.1:1001".parse::<SocketAddr>()?;
        let second = "[::1]:1002".parse::<SocketAddr>()?;
        dev.remember(&peer, &[first, second])?;
        let db = connect(&dev.home)?;
        let version = || db.pragma_query_value(None, "data_version", |r| r.get::<_, i64>(0));
        let before = version()?;
        dev.remember(&peer, &[first, second])?;
        assert_eq!(before, version()?);
        assert_eq!(dev.routes(&peer)?, [first, second]);
        dev.remember(&peer, &[second, first])?;
        assert_ne!(before, version()?);
        assert_eq!(dev.routes(&peer)?, [second, first]);
        dev.remember(&peer, &[])?;
        assert!(dev.routes(&peer)?.is_empty());
        Ok(())
    }
}
