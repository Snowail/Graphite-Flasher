# Raw factory migration and independent FIP-only qualification

This source preview does not contain an enrolled production key or write bundle.
Production enrollment verifies a locally maintained exact key SHA-256,
source IDs, independent qualification report hash, native bootstrap image,
recovery version and exact size/SHA-256 of helper, BL2, FIP and FIT.
The signed catalog must state the exact durable-v2 profile. A lab key/catalog
cannot activate production. See production_enrollment.py.

Standard MD previously passed an engineering end-to-end stock migration and
first-setup handoff on an isolated test device. For the official independent
assets, verify the exact source-built FIP and firstblock, native helper with
the matching bootstrap hash, final FIT, independent readbacks plus durable
handoff across an interrupted reboot. A user-confirmed power cycle is acceptable
after write completion. Other hardware models do not automatically inherit
that qualification.

A normal non-disassembly original-stock writer also requires a trustworthy
same-current-boot secure-area check. The vendor secureboot status result alone
does not establish successful eFuse read; until a verified read-only ABI or
source-level solution exists, retain the physical confirmation requirement.
No TTL-free production stock migration is currently enrolled.

Linux with a dedicated direct NIC is the candidate write platform. A Windows
host with a dedicated NIC assigned to an isolated Linux VM can run that path.
Native Windows/macOS launchers are for discovery, backup and preparation;
they have not received writer enrollment. The existing OpenWrt FIP update is
a separate transport and enrollment. See existing_release.py and upgrade_uboot.py.

The raw first-install bootstrap is not a running-system FIP update image.
Production deployment requires exact trusted asset verification and explicit
operator confirmation. Publish only the trusted public key; never include
private keys, raw device backups, serial captures or lab transport overrides.


## Exact installed-system FIP update

The physically verified existing standard MD bootloader pair is independent
from stock migration. An exact signed catalog binds the incumbent boot version,
BL2 digest, incumbent FIP, target FIP, final FIT and qualification receipt hash.
The caller confirms backup and recovery; the writer rechecks the current boot
session, actual current chosen boot version, device geometry, protected data and
empty or absent provisioning record. It writes only the static FIP volume,
then checks readbacks and syncs without reboot. A local on-link authenticated
SSH route is sufficient for this already-running device; stock migration
continues to require its isolated interface and independently verified secure state.
