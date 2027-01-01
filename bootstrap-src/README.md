# Standard Nokia MD migration helper (source only)

GPL-2.0-only helper derived from AN758x Stock2UBI at upstream revision
`2d11f7fff7618d2c54f7750dccbcb3c8476f9850`; exact Flasher source revision
`88d5693aa0a6a1e57cd0860dbbb2f4c8c8a6005b`. See LICENSE-GPL-2.0.

The retained MTD module C source is included. The historical .ko is not
distributed: it requires independently verified corresponding Linux 5.4.55
vendor source, build configuration and ABI, with no guessed compatibility.
The native helper embeds that module. Before any occupied-device qualification,
build the module against the matching complete kernel source/config/toolchain,
then place the qualified artifact as `an758x_mtd_rw.ko`. Build the helper with
`cargo build --locked --release --target aarch64-unknown-linux-musl --bin graphite-md-bootstrap`.
The released helper requires a separate exact signed asset enrollment for the
final FIP, BL2, FIT and generated bootstrap; the historical feature-gated pins
in this source are not an authorization to write. Refer to
../PRODUCTION-RELEASE.md for the release boundary.
