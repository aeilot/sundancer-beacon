//! A short, opt-in rendezvous between the owner's UI and its worker process.
//! The two random identifiers are local database keys. Neither is sent to a
//! peer. Approval belongs to a single authenticated connection in one window.
use super::*;

const HEARTBEAT_MS: i64 = 8_000;

pub struct PairWindow {
    dev: Device,
    id: String,
    pub expires_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearbyRequest {
    pub endpoint: String,
    ticket: String,
}

pub(crate) struct Ticket {
    dev: Device,
    request: NearbyRequest,
}

impl Device {
    pub fn open_nearby(&self, seconds: u64) -> Result<PairWindow> {
        ensure!((1..=300).contains(&seconds), "invalid pairing duration");
        let mut db = connect(&self.home)?;
        let tx = db.transaction_with_behavior(Immediate)?;
        let roster = current(&tx)?;
        ensure!(
            roster.owner == self.id().to_string(),
            "only the fleet owner can accept requests"
        );
        // Additive, optional tables. An earlier worker will still accept
        // manual invitations and will reject the unknown pairing method.
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS pair_window (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                id TEXT NOT NULL, revision INTEGER NOT NULL, expires INTEGER NOT NULL,
                active_until INTEGER NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS nearby (
                ticket TEXT PRIMARY KEY, peer TEXT UNIQUE NOT NULL, active_until INTEGER NOT NULL,
                approved INTEGER NOT NULL DEFAULT 0
            ) STRICT;
            DELETE FROM nearby;",
        )?;
        let id = format!("{:032x}", rand::random::<u128>());
        let now = now_ms();
        let expires_ms = now + seconds as i64 * 1000;
        tx.execute(
            "INSERT OR REPLACE INTO pair_window VALUES(1,?1,?2,?3,?4)",
            params![id, roster.revision, expires_ms, now + HEARTBEAT_MS],
        )?;
        tx.commit()?;
        Ok(PairWindow {
            dev: self.clone(),
            id,
            expires_ms,
        })
    }
}

impl PairWindow {
    pub fn requests(&self) -> Result<Vec<NearbyRequest>> {
        let mut db = connect(&self.dev.home)?;
        let tx = db.transaction_with_behavior(Immediate)?;
        let now = now_ms();
        let n = tx.execute(
            "UPDATE pair_window SET active_until=?1 WHERE id=?2 AND expires>?3
                AND active_until>?3 AND revision=?4",
            params![now + HEARTBEAT_MS, self.id, now, current(&tx)?.revision],
        )?;
        ensure!(n == 1, "pairing window closed or fleet changed");
        let requests = tx.prepare(
            "SELECT peer,ticket FROM nearby WHERE active_until>?1 AND approved=0 ORDER BY rowid"
        )?.query_map([now], |row| {
            Ok(NearbyRequest { endpoint:row.get(0)?, ticket: row.get(1)? })
        })?.collect::<rusqlite::Result<_>>()?;
        tx.commit()?;
        Ok(requests)
    }

    pub fn decide(&self, request: &NearbyRequest, accept: bool) -> Result<()> {
        let mut db = connect(&self.dev.home)?;
        let tx = db.transaction_with_behavior(Immediate)?;
        let action = if accept {
            "UPDATE nearby SET approved=1"
        } else {
            // Keep an explicit refusal until the waiting connection reads
            // it, even if the owner closes the panel in the same frame.
            "UPDATE nearby SET approved=-1"
        };
        let n = tx.execute(
            &format!(
                "{action} WHERE peer=?1 AND ticket=?2 AND approved=0 AND active_until>?3
                AND EXISTS (SELECT 1 FROM pair_window WHERE id=?4 AND active_until>?3
                    AND expires>?3 AND revision=?5)"
            ),
            params![
                request.endpoint,
                request.ticket,
                now_ms(),
                self.id,
                current(&tx)?.revision
            ],
        )?;
        ensure!(n == 1, "pairing request closed");
        if accept {
            tx.execute("DELETE FROM nearby WHERE ticket<>?1", [&request.ticket])?;
        }
        tx.commit()?;
        Ok(())
    }
}

impl Drop for PairWindow {
    fn drop(&mut self) {
        if let Ok(db) = connect(&self.dev.home) {
            let _ = db.execute("DELETE FROM pair_window WHERE id=?1", [&self.id]);
        }
    }
}

impl Ticket {
    pub(crate) fn begin(dev: &Device, peer: EndpointId) -> Result<Self> {
        let mut db = connect(&dev.home)?;
        let tx = db.transaction_with_behavior(Immediate)?;
        let roster = current(&tx)?;
        let endpoint = peer.to_string();
        ensure!(
            peer != dev.id()
                && roster.owner == dev.id().to_string()
                && roster.members.len() < 256
                && !roster.members.contains_key(&endpoint),
            "not eligible to join"
        );
        let now = now_ms();
        tx.query_row(
            "SELECT 1 FROM pair_window WHERE revision=?1 AND expires>?2 AND active_until>?2",
            params![roster.revision, now],
            |_| Ok(()),
        )?;
        tx.execute(
            "DELETE FROM nearby WHERE active_until<=?1 OR approved=-1",
            [now],
        )?;
        let ticket = format!("{:032x}", rand::random::<u128>());
        let n = tx.execute(
            "INSERT INTO nearby(ticket,peer,active_until) SELECT ?1,?2,?3
             WHERE (SELECT COUNT(*) FROM nearby)<8 AND NOT EXISTS(SELECT 1 FROM nearby WHERE approved=1)",
            params![ticket, endpoint, now + HEARTBEAT_MS],
        )?;
        ensure!(n == 1, "busy");
        tx.commit()?;
        Ok(Self {
            dev: dev.clone(),
            request: NearbyRequest { endpoint, ticket },
        })
    }

    // A poll only reports the decision. The joiner's *next* message, on
    // this same connection, is needed before either roster can change.
    pub(crate) fn poll(&self) -> Result<Option<bool>> {
        let now = now_ms();
        let db = connect(&self.dev.home)?;
        let decision: i64 = db.query_row(
            "UPDATE nearby SET active_until=?1 WHERE ticket=?2 AND active_until>?3
               AND (approved=-1 OR EXISTS (SELECT 1 FROM pair_window
                    WHERE expires>?3 AND active_until>?3 AND revision=?4))
             RETURNING approved",
            params![
                now + HEARTBEAT_MS,
                self.request.ticket,
                now,
                current(&db)?.revision
            ],
            |row| row.get(0),
        )?;
        match decision {
            0 => Ok(None),
            1 => Ok(Some(true)),
            -1 => Ok(Some(false)),
            _ => anyhow::bail!("invalid pairing decision"),
        }
    }

    pub(crate) fn finish(&self) -> Result<Roster> {
        let mut db = connect(&self.dev.home)?;
        let tx = db.transaction_with_behavior(Immediate)?;
        let n = tx.execute(
            "DELETE FROM pair_window WHERE active_until>?1 AND expires>?1 AND revision=?2
             AND EXISTS (SELECT 1 FROM nearby WHERE ticket=?3 AND peer=?4 AND approved=1 AND active_until>?1)",
            params![now_ms(), current(&tx)?.revision, self.request.ticket, self.request.endpoint],
        )?;
        ensure!(n == 1, "pairing request no longer active");
        let roster = self.dev.admit(&tx, self.request.endpoint.clone())?;
        tx.execute("DELETE FROM nearby", [])?;
        tx.commit()?;
        Ok(roster)
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Ok(db) = connect(&self.dev.home) {
            let _ = db.execute("DELETE FROM nearby WHERE ticket=?1", [&self.request.ticket]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn another_membership_change_invalidates_an_approved_nearby_request() -> Result<()> {
        let root = tempdir()?;
        let owner = Device::open(&root.path().join("owner"))?;
        let guest = Device::open(&root.path().join("guest"))?;
        let manual = Device::open(&root.path().join("manual"))?;
        let window = owner.open_nearby(30)?;
        assert!(Ticket::begin(&owner, owner.id()).is_err());
        assert!(owner.invite(Some(owner.id()), 30).is_err());
        let ticket = Ticket::begin(&owner, guest.id())?;
        assert!(Ticket::begin(&owner, guest.id()).is_err());
        let request = window.requests()?.remove(0);
        window.decide(&request, true)?;
        assert_eq!(ticket.poll()?, Some(true));

        let invite = crate::Invitation::decode(&owner.invite(Some(manual.id()), 30)?)?;
        assert!(owner.pair(manual.id(), &invite.credential)?.is_some());
        assert!(window.requests().is_err());
        assert!(ticket.poll().is_err());
        assert!(ticket.finish().is_err());
        assert_eq!(owner.roster()?.members.len(), 2);
        assert!(owner.member(&guest.id().to_string()).is_err());
        assert_eq!(guest.roster()?.revision, 1);
        Ok(())
    }

    #[test]
    fn closing_a_window_differs_from_declining_a_live_request() -> Result<()> {
        let root = tempdir()?;
        let owner = Device::open(&root.path().join("owner"))?;
        let guest = Device::open(&root.path().join("guest"))?;
        let window = owner.open_nearby(30)?;
        let ticket = Ticket::begin(&owner, guest.id())?;
        window.decide(&window.requests()?[0], false)?;
        drop(window);
        assert_eq!(ticket.poll()?, Some(false));
        assert!(ticket.finish().is_err());
        let window = owner.open_nearby(30)?;
        let next = Ticket::begin(&owner, guest.id())?;
        assert_eq!(next.poll()?, None);
        drop(window);
        assert!(next.poll().is_err());
        assert!(next.finish().is_err());
        assert_eq!(owner.roster()?.revision, 1);
        Ok(())
    }

    #[test]
    fn closed_stale_and_replayed_requests_cannot_enroll() -> Result<()> {
        let root = tempdir()?;
        let dev = Device::open(&root.path().join("authority"))?;
        let guest = Device::open(&root.path().join("guest"))?;
        let id = guest.id();
        assert!(Ticket::begin(&dev, id).is_err());
        let first = dev.open_nearby(300)?;
        let pending = Ticket::begin(&dev, id)?;
        assert_eq!(pending.poll()?, None);
        assert!(pending.finish().is_err());
        let old = first.requests()?.remove(0);
        drop(pending);
        let replacement = Ticket::begin(&dev, id)?;
        assert!(first.decide(&old, true).is_err());
        let request = first.requests()?.remove(0);
        first.decide(&request, false)?;
        assert_eq!(replacement.poll()?, Some(false));
        assert!(replacement.finish().is_err());
        let pending = Ticket::begin(&dev, id)?;
        first.decide(&first.requests()?[0], true)?;
        assert_eq!(pending.poll()?, Some(true));
        let second = dev.open_nearby(300)?;
        drop(first);
        assert!(pending.finish().is_err());
        let stale = Ticket::begin(&dev, id)?;
        second.decide(&second.requests()?[0], true)?;
        connect(dev.home())?.execute("UPDATE pair_window SET expires=0", [])?;
        assert!(stale.finish().is_err());
        assert!(second.requests().is_err());
        let third = dev.open_nearby(300)?;
        let closed = Ticket::begin(&dev, id)?;
        third.decide(&third.requests()?[0], true)?;
        drop(third);
        assert!(closed.finish().is_err());
        assert_eq!(dev.roster()?.revision, 1);
        assert_eq!(guest.roster()?.revision, 1);
        Ok(())
    }

    #[tokio::test]
    async fn two_identities_pair_only_after_both_confirm_on_the_same_connection() -> Result<()> {
        use crate::{Dial, Listener, Session};
        use tokio::time::{sleep, timeout};
        let root = tempdir()?;
        let dev = Device::open(&root.path().join("authority"))?;
        let guest = Device::open(&root.path().join("guest"))?;
        let listener = Listener::bind(&dev, "127.0.0.1:0".parse()?, false).await?;
        let dial = Dial {
            no_mdns: true,
            hints: listener.addresses.clone(),
            ..Default::default()
        };
        let server = dev.clone();
        let accept = tokio::spawn(async move {
            while let Some(incoming) = listener.accept().await {
                let server = server.clone();
                tokio::spawn(async move {
                    assert!(Session::accept(&server, incoming).await.is_err());
                });
            }
        });
        timeout(Duration::from_secs(15), async {
            let window = dev.open_nearby(60)?;
            let decide = async |yes| {
                loop {
                    if let Some(req) = window.requests()?.first() {
                        assert_eq!(req.endpoint, guest.id().to_string());
                        assert_eq!(dev.roster()?.revision, 1);
                        return window.decide(req, yes);
                    }
                    sleep(Duration::from_millis(20)).await;
                }
            };
            let (decision, refused) =
                tokio::join!(decide(false), dial.request_nearby(&guest, dev.id()));
            decision?;
            let failure = refused.err().context("owner declined the request")?;
            assert_eq!(
                failure.downcast_ref::<crate::wire::Failure>().unwrap().code,
                "DENIED"
            );
            let (decision, offer) =
                tokio::join!(decide(true), dial.request_nearby(&guest, dev.id()));
            decision?;
            let approved = offer?;
            assert_eq!(guest.roster()?.revision, 1);
            assert_eq!(dev.roster()?.revision, 1);
            let receipt = approved.finish().await?;
            assert_eq!(receipt.revision, 2);
            assert_eq!(receipt, guest.roster()?);
            assert_eq!(receipt, dev.roster()?);
            assert!(window.requests().is_err());
            assert!(guest.open_nearby(30).is_err());
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        accept.abort();
        Ok(())
    }
}
