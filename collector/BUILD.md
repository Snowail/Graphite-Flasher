# Read-only factory collector

Corresponding source: Stock2UBI-derived collector commit
`ccc269e40a83d749634172f7abe14baed4d1b7d7`, upstream
[AN758x Stock2UBI](https://github.com/pbs05/an758x-stock2ubi), licensed GPL-2.0-only.
The source uses only the standalone collector and inventory, with no MTD
unlock module or flash-write code.

From `collector/source`:
```sh
rustup target add aarch64-unknown-linux-musl
cargo build --locked --release --target aarch64-unknown-linux-musl --bin graphite-stock-inspect
cp target/aarch64-unknown-linux-musl/release/graphite-stock-inspect ../graphite-stock-inspect
```
On a compatible stock system the collector runs as an authorized root user
and returns read-only inventory or a streamed backup. Review the device layout
and save both reads through Graphite Flasher.


Staged preview collector is a fresh AArch64 musl source build, independently
compiled twice with rustc 1.96.0 and Cargo 1.96.0, using the locked dependencies.
Both output files match SHA-256:
`1f3dde899c6740e4ade084ee018cdd0d2a3a1bc88301a3d14ffd2a4276dbfef1`.
The earlier engineering sample used a collector compiled from the same
revision in a different source tree; its binary checksum differs. This
preview is not an independently enrolled migration helper.
