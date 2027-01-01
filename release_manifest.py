"""Ed25519-verified release selection. No production signing key is enrolled yet."""
import json
import re
from pathlib import Path
from flasher import FlasherError, DIGEST, positive_int, digest_file

MAX_MANIFEST=1024*1024
ASSET=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}\Z")
PUBLISHED_SCHEMA="graphite-flasher-release-v1"


def verify_release(raw, signature, trusted_public_key):
    if len(raw)>MAX_MANIFEST or len(signature)!=64 or len(trusted_public_key)!=32:
        raise FlasherError("Invalid release signature or manifest length")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except ImportError as e:
        raise FlasherError("Release signature verifier unavailable") from e
    try:
        Ed25519PublicKey.from_public_bytes(trusted_public_key).verify(signature,raw)
    except (InvalidSignature,ValueError) as e:
        raise FlasherError("Release signature verification failed") from e
    try:
        manifest=json.loads(raw)
    except (ValueError,UnicodeError) as e:
        raise FlasherError("Invalid signed release manifest") from e
    if (not isinstance(manifest,dict) or manifest.get("schema")!=PUBLISHED_SCHEMA or
        not isinstance(manifest.get("release"),str) or not manifest["release"] or
        not isinstance(manifest.get("assets"),list) or not manifest["assets"] or
        len(manifest["assets"])>512):
        raise FlasherError("Invalid signed release catalog")
    seen=set()
    for a in manifest["assets"]:
        if not isinstance(a,dict):
            raise FlasherError("Invalid release asset")
        name=a.get("filename")
        if (not isinstance(name,str) or not ASSET.fullmatch(name) or ".." in name or
            name in seen or a.get("kind") not in ("sysupgrade-itb","fip","bl2","recovery-initramfs","migration-helper","migration-bootstrap")):
            raise FlasherError("Invalid or duplicate signed release asset")
        seen.add(name)
        if not isinstance(a.get("sha256"),str) or not DIGEST.fullmatch(a["sha256"]):
            raise FlasherError("Invalid signed digest")
        positive_int(a.get("size"))
        m=a.get("match")
        if not isinstance(m,dict) or any(not isinstance(m.get(k),str) or not m[k] for k in ("board","soc","variant")):
            raise FlasherError("Missing board match")
        for k in ("nand_bytes","page","erase","oob","bl2_size","ubi_size"):
            positive_int(m.get(k))
        for k in ("bl2_offset","ubi_offset"):
            if type(m.get(k)) is not int or m[k]<0:
                raise FlasherError("Invalid partition offset")
    return manifest


def layout_match(device, confirmed_variant=None):
    if device.get("protocol")!="graphite-v1":
        raise FlasherError("Graphite v1 is required for automated matching")
    layout=device.get("layout")
    if not isinstance(layout,dict) or layout.get("supported") is not True:
        raise FlasherError("Board layout has not been verified")
    variant=layout.get("variant")
    if layout.get("variant_known") is True and isinstance(variant,str) and variant not in ("","unknown","unspecified"):
        if confirmed_variant is not None and confirmed_variant != variant:
            raise FlasherError("Confirmed variant conflicts with detected hardware")
    elif (layout.get("variant_known") is False and variant in ("","unknown","unspecified")
          and confirmed_variant == "standard"):
        # Independent physical identification, never inferred from the compiled DT.
        variant = confirmed_variant
    else:
        raise FlasherError("Hardware variant is not identified")
    nand,bl2,ubi=(layout.get(k) for k in ("nand","bl2","ubi"))
    if not all(isinstance(x,dict) for x in (nand,bl2,ubi)):
        raise FlasherError("Incomplete device layout")
    return {"board":layout["board"],"soc":layout["soc"],"variant":variant,
            "nand_bytes":nand["bytes"],"page":nand["page"],"erase":nand["erase"],"oob":nand["oob"],
            "bl2_offset":bl2["offset"],"bl2_size":bl2["size"],
            "ubi_offset":ubi["offset"],"ubi_size":ubi["size"]}


def select_asset(manifest,device,kind,confirmed_variant=None):
    match=layout_match(device,confirmed_variant)
    choices=[a for a in manifest["assets"] if a["kind"]==kind and a["match"]==match]
    if len(choices)!=1:
        raise FlasherError("No unique signed image for this exact hardware layout")
    return choices[0]


def verify_asset(asset,path):
    path=Path(path)
    if (path.is_symlink() or not path.is_file() or path.name!=asset["filename"] or
        path.stat().st_size!=asset["size"] or digest_file(path)!=asset["sha256"]):
        raise FlasherError("Firmware file does not match the signed release")
    return path
