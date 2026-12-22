# Beacon

[![Rust CI](https://github.com/aeilot/sundancer-beacon/actions/workflows/ci.yml/badge.svg)](https://github.com/aeilot/sundancer-beacon/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/sundancer-beacon.svg)](https://crates.io/crates/sundancer-beacon)
[API reference](https://docs.rs/sundancer-beacon) · [MIT](LICENSE)

Give each installation a persistent endpoint identity, pair two devices and exchange requests over direct QUIC sessions. Beacon can discover devices on a LAN or dial a known private address. The application decides what each peer may do.

## Get started

Add the library to a Rust project using a current stable compiler on macOS or Linux.

```sh
cargo add sundancer-beacon
```

To try it from this repository, run the following command.

```sh
cargo run --locked --example pair
```

The [pair example](examples/pair.rs) creates two disposable identities, binds to loopback with discovery disabled and admits one specific peer. It checks that both devices agree on their two-member roster. No other machine or background service is needed.

## From pairing to a session

1. Use `Device::open` with a private, durable directory for each installation. Keep the directory on one device. Copying it also copies the identity.
2. Bind a `Listener` and service incoming connections with `Session::accept`. Compare the full endpoint IDs over a trusted channel. Network names and routes are hints.
3. Issue a short-lived `Device::invite` for the chosen endpoint. Pass it privately to `Dial::join`. For interactive discovery, let the owner review the nearby request before finishing the join.
4. For later requests, use `Dial::node` with the enrolled endpoint. Authorize the operation against `Session::peer` and bound request and response sizes in your application.

A pairing stream can end without yielding an application session. Check the join outcome and the local roster. Do not log or commit invitation strings or identity material.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo doc --locked --no-deps
```

This is the standalone home of `sundancer-beacon`. Its initial library source matches version 1.5.0 on crates.io. [Sundancer](https://github.com/aeilot/sundancer) uses the public crate. You can build and test this repository independently.

Please include a regression test with behavioral changes. For private reports see [Security](SECURITY.md).
