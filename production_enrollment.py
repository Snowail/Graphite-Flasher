"""Independently enrolled exact production release verification; read-only."""
import hashlib,re
from pathlib import Path
from release_manifest import verify_release,verify_asset
from flasher import FlasherError
from first_install import MATCH,LAYOUT
PROFILE="standard-md-handoff-production-v1"
# Maintainer-reviewed source record only; never read from the download ZIP.
ENROLLED=None
KINDS={"migration-helper","migration-bootstrap","fip","sysupgrade-itb"}
def require(ok,msg):
    if not ok:raise FlasherError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def hexval(x,n):return isinstance(x,str) and re.fullmatch("[0-9a-f]{%d}"%n,x) is not None
def validate(root,raw,sig,key,*,enrollment=None):
    e=ENROLLED if enrollment is None else enrollment
    require(type(e) is dict and set(e)=={"key_sha256","firmware_source","uboot_source","helper_source","qualification_report_sha256","bootstrap_sha256","recovery_version","pins"},"Production migration not independently enrolled")
    require(all(hexval(e[k],64) for k in ("key_sha256","qualification_report_sha256","bootstrap_sha256"))
            and all(hexval(e[k],40) for k in ("firmware_source","uboot_source","helper_source"))
            and isinstance(e["recovery_version"],str) and re.fullmatch("[0-9a-f]{8,40}",e["recovery_version"])
            and e["uboot_source"].startswith(e["recovery_version"]),"Invalid enrollment provenance")
    pins=e["pins"]
    require(type(pins) is dict and set(pins)==KINDS and all(type(v) is tuple and len(v)==2 and hexval(v[0],64) and type(v[1]) is int and v[1]>0 for v in pins.values()),"Invalid enrollment pins")
    require(pins["migration-bootstrap"][1]==131072 and pins["sysupgrade-itb"][1]<=64*1024**2 and all(pins[k][1]<=8*1024**2 for k in ("fip","migration-helper")),"Unsupported asset size")
    require(type(key) is bytes and len(key)==32 and sha(key)==e["key_sha256"],"Production trusted key differs from enrollment")
    c=verify_release(raw,sig,key)
    require("laboratory" not in c and c.get("first_install")==dict(layout=LAYOUT,profile=PROFILE,enabled=True,handoff="durable-v2"),"Not a production migration catalog")
    meta={k:e[k] for k in ("firmware_source","uboot_source","helper_source","qualification_report_sha256","bootstrap_sha256","recovery_version")}
    require(c.get("production")==dict(deployable=True,**meta),"Production provenance differs from enrollment")
    out={}
    for kind,pin in pins.items():
        choices=[a for a in c["assets"] if a["kind"]==kind and a["match"]==MATCH]
        require(len(choices)==1,"No unique exact standard MD asset: "+kind)
        a=choices[0]
        require((a["sha256"],a["size"])==pin,"Asset differs from qualification: "+kind)
        require((a.get("first_install_handoff")=="durable-v2") if kind=="sysupgrade-itb" else "first_install_handoff" not in a,"Handoff property differs")
        path=verify_asset(a,Path(root)/a["filename"])
        if kind=="migration-helper":
            with path.open("rb") as f:h=f.read(20)
            require(h[:6]==bytes.fromhex("7f454c460201") and h[18:20]==bytes.fromhex("b700"),"Helper is not AArch64 ELF")
        out[kind]=(a,path)
    return out
def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("release",type=Path);p.add_argument("--trusted-public-key",type=Path,required=True);a=p.parse_args()
    try:
        validate(a.release,(a.release/"release.json").read_bytes(),(a.release/"release.sig").read_bytes(),a.trusted_public_key.read_bytes())
    except (FlasherError,OSError,ValueError) as e:p.exit(2,str(e)+"\n")
    print("Exact independently enrolled production assets verified.")
if __name__=="__main__":main()
