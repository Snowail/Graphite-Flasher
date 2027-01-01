"""Post-boot handoff. Call only from the live, authorized migration controller.

No import/resume of a saved journal, and no donor/clone receipt path.
The new host's key must be independently acquired from the *same device* via
console or a future authenticated recovery-to-system key provisioning channel.
"""
import hashlib
import json
import re
import secrets
import subprocess
from dataclasses import dataclass
from pathlib import Path
from flasher import FlasherError
from migration_plan import local_capture, BOARD, LAYOUT

HEX = re.compile(r"[0-9a-f]{64}\Z")
TX = re.compile(r"[0-9a-f]{32}\Z")
LOGICAL = 262144
FULL = 380928

@dataclass(frozen=True)
class LiveHandoff:
    transaction_id: str
    recovery_session: str
    sums: tuple
    # Deliberately not serializable/importable as migration evidence.
    # Trusted controller creates this only after its physical/session gates.

def bind_verified_capture(path, *, live_transaction_id, recovery_session,
                          verified_readbacks, same_physical_device,
                          original_source_confirmed, lab_clone):
    """Recheck local capture + independent full padded recovery readbacks.

    The caller MUST obtain live_transaction_id from its own running capture
    callback, NOT from a selected file. verified_readbacks must come directly
    from the same active recovery transaction (not a loaded journal).
    """
    if same_physical_device is not True or original_source_confirmed is not True or lab_clone is not False:
        raise FlasherError("Same original device confirmation required; lab/donor cannot issue receipt")
    if not TX.fullmatch(live_transaction_id) or not TX.fullmatch(recovery_session):
        raise FlasherError("Invalid live transaction/session")
    path=Path(path)
    manifest=json.loads((path/"manifest.json").read_bytes())
    if manifest.get("source") not in ("authenticated-ssh-stock-session","authorized-telnet-stock-session"):
        raise FlasherError("Offline/imported stock capture cannot issue receipt")
    if manifest.get("transaction_id")!=live_transaction_id:
        raise FlasherError("Capture is not part of the active transaction")
    parts=local_capture(path)
    sums=[]
    for name in ("bosa","ri"):
        data=(path/(name+".bin")).read_bytes()
        expected=hashlib.sha256(data).hexdigest()
        full=hashlib.sha256(data+b"\xff"*(FULL-LOGICAL)).hexdigest()
        if len(data)!=LOGICAL or expected!=parts[name]["sha256"]:
            raise FlasherError("Capture changed")
        if verified_readbacks.get(name)!={"logical_bytes":LOGICAL,"logical_sha256":expected,"actual_readback_bytes":FULL,"actual_readback_sha256":full}:
            raise FlasherError("Recovery readback did not match")
        sums.append((name,expected,full))
    return LiveHandoff(live_transaction_id,recovery_session,tuple(sums))

def write_receipt(proof, *, address, pinned_hosts, identity=None, source_address=None, runner=subprocess.run):
    """Use independently pinned SSH host key, not TOFU. No remote shell expansion.

    pinned_hosts must be the fresh controller-owned known_hosts file containing
    ONLY the exact verified new host. Caller establishes root authentication.
    The writer performs its own geometry/readback checks before atomic commit.
    """
    if type(proof) is not LiveHandoff or not TX.fullmatch(proof.transaction_id) or not TX.fullmatch(proof.recovery_session):
        raise FlasherError("No live handoff proof")
    # Fixed isolated install address; do not accept arbitrary routing aliases.
    if address!="10.0.0.1":
        raise FlasherError("Unexpected first-boot address")
    p=Path(pinned_hosts)
    if p.is_symlink() or not p.is_file() or p.stat().st_size>4096:
        raise FlasherError("Pinned host key required")
    lines=p.read_text(encoding="ascii").splitlines()
    if len(lines)!=1 or not re.fullmatch(r"10\.0\.0\.1 (ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/=]+",lines[0]):
        raise FlasherError("Exactly one independently verified host key required")
    if len(proof.sums)!=2 or tuple(x[0] for x in proof.sums)!=("bosa","ri") or any(not HEX.fullmatch(s) for x in proof.sums for s in x[1:]):
        raise FlasherError("Invalid partition proof")
    nonce=secrets.token_hex(16)
    payload="\n".join([nonce,proof.transaction_id,*[s for x in proof.sums for s in x[1:]]])+"\n"
    cmd=["ssh","-F","none","-T","-oBatchMode=yes","-oStrictHostKeyChecking=yes","-oGlobalKnownHostsFile=none",
         "-oUserKnownHostsFile="+str(p.resolve()),"-oConnectTimeout=10","-oForwardAgent=no","-oClearAllForwardings=yes",
         "-oUpdateHostKeys=no"]
    if source_address is not None:
        import ipaddress
        try: src=str(ipaddress.IPv4Address(source_address))
        except (ValueError,TypeError) as e: raise FlasherError("Invalid isolated SSH source address") from e
        if src==address:raise FlasherError("SSH source conflicts with target")
        cmd+=["-b",src]
    if identity is not None: cmd+=["-oIdentitiesOnly=yes","-i",str(Path(identity).resolve())]
    cmd+=["root@"+address,"/usr/sbin/ponwrt-migration-receipt"]
    result=runner(cmd,input=payload.encode("ascii"),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=40)
    if result.returncode or result.stdout!=("GRAPHITE_RECEIPT_OK "+nonce+"\n").encode("ascii"):
        raise FlasherError("Authenticated receipt handoff failed; use first setup manual recovery")
    return True
