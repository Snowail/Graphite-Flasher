"""Fixed-transcript first-install boot proof on a physically isolated link.

Durable-v2 additionally binds exact signed FIT/FIP readbacks. The HMAC key
never leaves this process. The token is a bearer challenge on the isolated
link, not protection against an on-path attacker. Neither token nor key is
written to a local journal or browser state.
"""
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from handoff import LiveHandoff, HEX, TX
from flasher import FlasherError

VOLATILE="volatile-v1"
DURABLE="durable-v2"

class ProofPending(FlasherError):
    """Only a read-only wait may be retried, never the nomination POST."""
    def __init__(self,message,phase="proof-pending"):
        if phase not in ("commit-pending","committed-await-boot","proof-pending"):
            raise ValueError("Invalid pending handoff phase")
        super().__init__(message)
        self.phase=phase

@dataclass(frozen=True)
class BoundImage:
    size: int
    sha256: str

@dataclass(frozen=True)
class AutoNomination:
    _payload: tuple = field(repr=False)
    expected: str = field(repr=False)
    protocol: str

    @property
    def body(self):
        return dict(self._payload)

def image_valid(image,maximum):
    return type(image) is BoundImage and type(image.size) is int and 0<image.size<=maximum and isinstance(image.sha256,str) and bool(HEX.fullmatch(image.sha256))

def nominate(proof, device, *, isolated_direct_link, protocol=VOLATILE, fit=None, fip=None,
             explicit_persist=False):
    if isolated_direct_link is not True or type(proof) is not LiveHandoff:
        raise FlasherError("Verified original device and isolated recovery link required")
    if device.get("session_id")!=proof.recovery_session or device.get("board")!="nokia,xg-040g-md-ubi":
        raise FlasherError("Recovery device changed")
    layout=device.get("layout_id","")
    if not isinstance(layout,str) or not HEX.fullmatch(layout) or not isinstance(proof.transaction_id,str) or not TX.fullmatch(proof.transaction_id) or not isinstance(proof.recovery_session,str) or not TX.fullmatch(proof.recovery_session):
        raise FlasherError("Invalid recovery proof")
    if len(proof.sums)!=2 or any(not isinstance(row,tuple) or len(row)!=3 for row in proof.sums) or tuple(row[0] for row in proof.sums)!=("bosa","ri") or any(not isinstance(x,str) or not HEX.fullmatch(x) for row in proof.sums for x in row[1:]):
        raise FlasherError("Invalid recovery readback")
    fields=[proof.transaction_id,*[x for row in proof.sums for x in row[1:]]]
    extra={}
    if protocol==VOLATILE:
        if fit is not None or fip is not None or explicit_persist:
            raise FlasherError("Unexpected durable fields for volatile handoff")
        domain="GRAPHITE_INSTALL_PROOF_V1"
        operation="first-install-handoff-boot"
        image_fields=[]
    elif protocol==DURABLE:
        if not image_valid(fit,128*1024**2) or not image_valid(fip,1048576):
            raise FlasherError("Durable handoff requires exact verified FIT/FIP")
        domain="GRAPHITE_INSTALL_PROOF_V2"
        operation="first-install-handoff-persist" if explicit_persist else "first-install-handoff-persist-boot"
        image_fields=[str(fit.size),fit.sha256,str(fip.size),fip.sha256]
        extra={"fit_bytes":fit.size,"fit_sha256":fit.sha256,
               "fip_bytes":fip.size,"fip_sha256":fip.sha256}
    else:
        raise FlasherError("Unsupported first-install handoff protocol")
    transcript=":".join([domain,proof.recovery_session,layout,*fields,*image_fields]).encode("ascii")
    key=secrets.token_bytes(32)
    expected=hmac.new(key,transcript,hashlib.sha256).hexdigest()
    capsule=":".join([expected,*fields])
    body={"operation":operation,"board":device["board"],"session_id":proof.recovery_session,
          "layout_id":layout,"handoff":capsule,**extra}
    return AutoNomination(tuple(body.items()),expected,protocol)

def verify_reply(nomination, raw):
    return type(nomination) is AutoNomination and isinstance(raw,bytes) and hmac.compare_digest(raw,(nomination.expected+"\n").encode("ascii"))
