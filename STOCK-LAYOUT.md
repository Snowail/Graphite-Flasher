# Nokia MD OEM archive review (offline)

Source references for the coarse original layout:
- https://github.com/Loong1996/ImmortalWrt-Airoha/blob/main/docs/backup-and-restore.md
- https://github.com/Medvedolog/nokia-router-medveflasher/blob/main/docs/ARCHITECTURE_EN.md
- https://github.com/Medvedolog/nokia-router-medveflasher/blob/main/docs/INSTRUCTION_EN.md

These projects report successful same-unit rollback from original backups; their
documents describe overlapping NSB/kernel/rootfs views, and variable sub-view
lengths between vendor revisions. They do not establish a device-independent
factory restore image. A validated raw NAND view also requires the exact
board/chip, page geometry, bad-block state and boot-chain acceptance.

Run this read-only review on an existing MD OEM ZIP:

    python3 stock_layout_review.py <archive>

The tool confirms the 235.625 MiB logical export matches independent bootloader,
BOSA and RI files at the three known offsets. It validates the structure of both
NSB containers and embedded SquashFS headers without producing payloads or
exposing device credentials. FIP header validation is distinct from verification
against a vendor trust anchor. Even identical A/B NSB files do not prove that
the system contains no device-specific information.

For factory migration testing use a standard XG-040G-MD that is still running
its original OS, has working authorized administrative access, and can be
isolated with its optical cable disconnected. Capture the complete native
inventory and same-device rollback evidence before any write. Factory default
initialization or blank replacement of romfile/env/config/data has not been
verified, so the review cannot create a factory image from another router.
