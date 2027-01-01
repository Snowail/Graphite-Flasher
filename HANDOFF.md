# Durable first-setup handoff

A signed matching durable-v2 installation profile binds the target board/layout,
exact FIP and FIT and protected-volume independent readbacks. It records
provisioning state before boot; a restart or timeout is not evidence of success.
The first boot returns a transaction-bound proof; the first-setup wizard then
verifies actual calibration/identity content before consuming the handoff.
A timeout allows a read-only wait for the existing proof, never automatic
retransmission of writes or a new nomination.

Authenticated SSH support has a separately verified host-key requirement.
Synthetic provenance in QA does not establish an owner's original board
content. Never expose calibration and identity backups or secret key material.
