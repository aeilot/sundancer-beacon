# Beacon

Beacon gives a Sundancer device a persistent identity and connects it directly to other trusted devices. It handles discovery, pairing and authenticated QUIC sessions. [Runtime](../runtime/README.md) decides whether a particular task, file transfer or agent request is allowed.

## Identify a device

Run these commands from the same Sundancer home as the local worker.

```sh
sundancer node id
sundancer fleet members
sundancer node discover --seconds 3
```

The first command prints the local public endpoint ID. Discovery shows candidates on the network. Compare the **full ID** using a channel you trust before approving membership. Names such as `@arch` are local shortcuts and an IP address can change.

In [interactive pairing](../../docs/quick-start.md#pair-once), open `/pair` on both devices, select the owner on the joining device and verify both IDs before confirming. Only the owner can admit a new member. Nearby approval expires in five minutes and never creates a grant. Use **M** for manual invitations. A shell invitation made with `fleet invite --for ID` preapproves that specific identity. Always exchange invitations privately and enter them at the receiving prompt. Never paste them into an issue, script or shell argument.

## Connect without multicast

On a trusted private network you can use explicit routes when multicast discovery is unavailable. Start one foreground service per device. Skip `/node` while that service is running. This example binds all IPv4 interfaces. Choose an appropriate local address if you want a narrower bind.

```sh
sundancer node serve --bind 0.0.0.0:7400 --no-mdns
```

On the joining device, use `sundancer fleet join --via HOST:7400 --no-mdns` and enter the owner's invitation at the prompt. Substitute the owner's reachable private address for `HOST`. For an untargeted invitation, the owner must check `fleet pending` and approve the full ID with `fleet approve ID`.

After pairing, on the controller set `PEER` to the other device's full endpoint ID and `ADDR` to its private `IP:PORT`. The second ping checks that the verified route was saved.

```sh
sundancer remote --to "$PEER" --via "$ADDR" --no-mdns ping
sundancer remote --to "$PEER" --no-mdns ping
```

A successful `/route @arch HOST:7400` also refreshes the route. Runs without an explicitly pinned address can pick up the new value on reconnect. A fixed `--route` continues to use the address supplied for the run.

## Trust and recovery

The fleet owner signs changes to the membership roster. Peers apply the latest valid roster they have received. A disconnected worker may still have an older view. Removing a member invalidates outstanding invitations. A device that leaves and rejoins needs fresh grants.

Membership, script grants, snapshot shares and agent grants have separate lifetimes. Keep the device home private. Copying a home onto another active machine duplicates its identity. See the [security policy](../../SECURITY.md) and [recovery guide](../../docs/troubleshooting.md#a-worker-is-unreachable).

## Implementation and tests

- [Fleet state](src/fleet.rs) and [schema](src/fleet.sql) store membership, invitations and routes.
- [Transport](src/transport.rs) handles discovery, dialing and session setup. [Wire framing](src/wire.rs) bounds protocol messages.
- [Protocol reference](../../docs/protocol.md) describes the pairing and node streams in Chinese.

Run `cargo test --locked -p sundancer-beacon` for unit tests and `cargo test --locked -p sundancer-cli --test fleet` for real loopback processes. [Network partition tests](../../dev/m6/partition.py) require Docker Compose and a compatible Linux build.
