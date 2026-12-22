//! A single-use invitation bound to the second device. Nothing leaves loopback.
use anyhow::{Context, Result, ensure};
use std::time::Duration;
use sundancer_beacon::{Device, Dial, Invitation, Listener, Session};

#[tokio::main]
async fn main() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Device::open(&root.path().join("owner"))?;
    let member = Device::open(&root.path().join("member"))?;
    let listener = Listener::bind(&owner, "127.0.0.1:0".parse()?, false).await?;
    let invite = Invitation::decode(&owner.invite(Some(member.id()), 60)?)?;
    let dial = Dial {
        via: Some(
            listener
                .addresses
                .first()
                .context("missing route")?
                .to_string(),
        ),
        no_mdns: true,
        ..Default::default()
    };
    let accept = async {
        let incoming = listener.accept().await.context("listener closed")?;
        // A pairing stream ends here without yielding a work session.
        // Both peers independently check the resulting membership.
        let outcome = Session::accept(&owner, incoming).await;
        ensure!(outcome.is_err(), "unexpected application session");
        owner.member(&member.id().to_string())
    };
    let (admitted, joined) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(accept, dial.join(&member, invite))
    })
    .await?;
    listener.close().await;
    let roster = joined?;
    ensure!(roster.owner == owner.id().to_string());
    ensure!(roster.members.len() == 2);
    ensure!(admitted? == member.member(&member.id().to_string())?);
    println!(
        "Two devices agreed on membership at revision {}.",
        roster.revision
    );
    Ok(())
}
