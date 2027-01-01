"""Exact physically qualified installed-system FIP-only release enrollment."""
import hashlib
from release_manifest import verify_release
from flasher import FlasherError

PUBKEY_SHA="ad04b813e7e1b6536dd8f1877c03d2c157d86e909180100450c7902365371076"
BL2_PIN=("f94ba2aadf4646935c4a37fbe433fdf05eea5d57cde844020d0c7096a8510b42",131072)
PREIMAGE_PIN=("dcf9bbb221c9dcdbfe39c71166437c59270d6117b353b2a09baa460f605db101",384476)
FIP_PIN=("0e750f568259549d4cd8acba6a270f748f8051fcda468c26731171f85ee6ebad",529408)
FIT_PIN=("8bda2f0733c155e4386c4b951203143df9e007ad111ab2dcb80b76112a0c5f54",37544237)
INCUMBENT_VERSION="2026.07-ImmortalWrt-r41528-41d7b64f93"
RECEIPT_SHA="c09f0e3059c5d091259bc60f0775d7b5e6022eadf5f2f95ce1c2cd0efb6723d6"
CONFIRMATION="INSTALL GRAPHITE U-BOOT 1.0.0"
def require(ok,msg):
    if not ok: raise FlasherError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def profile():
    return {"schema":"graphite-existing-fip-update-v1","board":"nokia,xg-040g-md-ubi",
            "bl2_sha256":BL2_PIN[0],"bl2_bytes":BL2_PIN[1],
            "preimage_sha256":PREIMAGE_PIN[0],"preimage_bytes":PREIMAGE_PIN[1],
            "target_sha256":FIP_PIN[0],"target_bytes":FIP_PIN[1],
            "incumbent_boot_version":INCUMBENT_VERSION,
            "physical_receipt_sha256":RECEIPT_SHA,"scope":"ubi0_0-fip-only",
            "boot_policy":"already-running-exact-ordinary-fip",
            "raw_stock":False}
def validate_catalog(bundle,key):
    import re
    from existing_openwrt import MATCH
    require(bool(re.fullmatch("[0-9a-f]{64}",RECEIPT_SHA)),"引导实机资格记录尚未登记")
    require(bundle is not None and isinstance(key,bytes) and len(key)==32 and sha(key)==PUBKEY_SHA,
            "发行公钥未独立登记")
    _,raw,sig,_=bundle
    c=verify_release(raw,sig,key)
    require(c.get("release")=="graphite-v1.0.0" and c.get("purpose")=="existing-system-install-preparation-v1"
            and not any(x in c for x in ("production","first_install","laboratory")),
            "不是精确已安装系统的 FIP 发行目录")
    require(c.get("qualification",{}).get("existing_fip_update")==profile(),"发行资格记录或组件不匹配")
    require(len(c["assets"])==2,"发行组件范围异常")
    pins={"fip":FIP_PIN,"sysupgrade-itb":FIT_PIN}
    for kind,pin in pins.items():
        a=[x for x in c["assets"] if x["kind"]==kind and x["match"]==MATCH]
        require(len(a)==1 and (a[0]["sha256"],a[0]["size"])==pin,"发行目标组件不匹配")
    return True
def pair_matches(records,raw,snapshot):
    def pin(k):
        r=records.get(k,{})
        return r.get("sha256"),r.get("bytes")
    return bool(RECEIPT_SHA and snapshot.ready and snapshot.row("fip") is not None and
                snapshot.row("fip")[3]==9 and snapshot.row("fip")[5]==PREIMAGE_PIN[1] and
                pin("bl2")==BL2_PIN and pin("fip")==PREIMAGE_PIN and
                (sha(raw),len(raw))==FIP_PIN)


def fetch_fip(bundle,key,*,opener=None):
    """Fetch only the exact signed public FIP if not already available locally."""
    import os,secrets,urllib.request,urllib.parse
    from release_manifest import verify_asset
    validate_catalog(bundle,key)
    root,raw,sig,_=bundle
    c=verify_release(raw,sig,key)
    asset=next(x for x in c["assets"] if x["kind"]=="fip")
    path=root/asset["filename"]
    if path.exists() or path.is_symlink():
        return verify_asset(asset,path)
    require(asset["filename"]=="an7581-nokia-xg-040g-md-bl31-u-boot.fip","发行 FIP 名称异常")
    url="https://github.com/Snowail/Graphite-U-Boot/releases/download/uboot-1.0.0/"+asset["filename"]
    hosts={"github.com","release-assets.githubusercontent.com","objects.githubusercontent.com"}
    def allowed(u):
        q=urllib.parse.urlsplit(u)
        return q.scheme=="https" and q.hostname in hosts and q.port in (None,443) and not q.username and not q.password
    class StrictRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,hdrs,newurl):
            require(allowed(newurl),"引导下载地址异常")
            return super().redirect_request(req,fp,code,msg,hdrs,newurl)
    opener=opener or urllib.request.build_opener(StrictRedirect())
    tmp=root/(".download-"+secrets.token_hex(8))
    try:
        with opener.open(urllib.request.Request(url,headers={"User-Agent":"Graphite-Flasher/1.0.0"}),timeout=20) as response:
            require(allowed(response.geturl()),"引导下载地址异常")
            fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            count=0;h=hashlib.sha256()
            with os.fdopen(fd,"wb") as f:
                while True:
                    chunk=response.read(65536)
                    if not chunk:break
                    count+=len(chunk);require(count<=asset["size"],"引导下载长度异常")
                    h.update(chunk);f.write(chunk)
                f.flush();os.fsync(f.fileno())
            require(count==asset["size"] and h.hexdigest()==asset["sha256"],"引导下载校验失败")
        require(not path.exists() and not path.is_symlink(),"本地引导文件已改变")
        os.replace(tmp,path)
        return verify_asset(asset,path)
    except FlasherError:raise
    except (OSError,ValueError):
        raise FlasherError("无法下载签名引导。请从 Graphite U-Boot 官方发行下载对应 FIP，放入 release 目录后重试。") from None
    finally:
        if tmp.exists():tmp.unlink()
