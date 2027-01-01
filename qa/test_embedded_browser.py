"""Actual Chromium UI regression with synthetic SSH/device transport only."""
import argparse,hashlib,json,secrets,sys,tempfile,threading,time
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from playwright.sync_api import sync_playwright,expect
root=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(root),str(root/"tests")]
from wizard import create_server
from embedded_ssh import HostProbe
from flasher import FlasherError
import existing_release as er,existing_openwrt as e
from test_existing_release import ExactTransport
from test_existing_openwrt import FIP,FIT

class SyntheticTransport(ExactTransport):
    disposed=False
    def dispose(self):self.disposed=True

class Manager:
    first=True
    mismatch=False
    def __init__(self):self.auths=[];self.transports=[]
    def probe(self,address,mode,standard,isolated):
        if self.mismatch:raise FlasherError("设备 SSH 主机指纹已变化；本次连接已停止")
        assert standard and mode in ("existing","uboot")
        return HostProbe(address,mode,("fixture","192.168.1.2"),"ssh-ed25519",b"fixture-public-host-key",
                         "fixture-host-nonce",time.monotonic(),not self.first)
    def confirm(self,p,nonce,verified):
        assert nonce==p.nonce and verified is True
        self.first=False
        return HostProbe(p.address,p.mode,p.binding,p.algorithm,p.blob,p.nonce,time.monotonic(),True)
    def authenticate(self,p,nonce,key,password):
        assert p.trusted and nonce==p.nonce and key in ("fixture-private-file","fixture-private-paste")
        self.auths.append(key=="fixture-private-file")
        assert password in ("","fixture-pass")
        t=SyntheticTransport();self.transports.append(t);return t

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--chromium",required=True);ap.add_argument("--out",type=Path,required=True);a=ap.parse_args()
    a.out.mkdir(exist_ok=True,parents=True)
    with tempfile.TemporaryDirectory() as d:
        p=Path(d);release=p/"release";release.mkdir()
        key=Ed25519PrivateKey.generate()
        pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        fixture=ExactTransport()
        profile=dict(BL2_PIN=(e.sha(fixture.data["bl2"]),len(fixture.data["bl2"])),PREIMAGE_PIN=(e.sha(fixture.data["fip"]),len(fixture.data["fip"])),
                     FIP_PIN=(e.sha(FIP),len(FIP)),FIT_PIN=(e.sha(FIT),len(FIT)),PUBKEY_SHA=e.sha(pub),RECEIPT_SHA="a"*64)
        with patch.multiple(er,**profile):
            assets=[]
            for kind,name,data in (("fip","target.fip",FIP),("sysupgrade-itb","target.itb",FIT)):
                if kind=="fip":(release/name).write_bytes(data) # no unused FIT intentionally
                assets.append(dict(kind=kind,filename=name,sha256=e.sha(data),size=len(data),match=e.MATCH))
            c=dict(schema="graphite-flasher-release-v1",release="graphite-v1.0.0",purpose="existing-system-install-preparation-v1",
                   qualification=dict(existing_fip_update=er.profile()),assets=assets)
            raw=json.dumps(c).encode();(release/"release.json").write_bytes(raw);(release/"release.sig").write_bytes(key.sign(raw))
            manager=Manager()
            server,_=create_server(release_dir=release,trusted_key=pub,embedded_manager=manager,
                                    official_fip_fetch=lambda bundle,key:release/"target.fip")
            th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
            origin=f"http://127.0.0.1:{server.server_port}"
            try:
                with sync_playwright() as pw:
                    browser=pw.chromium.launch(headless=True,executable_path=a.chromium,args=["--no-sandbox","--disable-gpu"])
                    for width,mode in ((1440,"file"),(390,"paste")):
                        context=browser.new_context(viewport={"width":width,"height":1000},locale="zh-CN")
                        # Block all external network; synthetic loopback only.
                        context.route("**/*",lambda route:route.continue_() if route.request.url.startswith(origin+"/") else route.abort())
                        page=context.new_page();errors=[];page.on("pageerror",lambda exc:errors.append(str(exc)))
                        page.goto(origin+"/");page.locator("#choose-uboot").click()
                        page.locator("#existing-standard").check();page.locator("#ssh-probe").click()
                        expect(page.locator("#ssh-host")).to_be_visible()
                        if not manager.first:
                            expect(page.locator("#ssh-key-box")).to_be_visible()
                        else:
                            expect(page.locator("#ssh-key-box")).to_be_hidden()
                            page.locator("#ssh-verified").check()
                            page.screenshot(path=str(a.out/"first-host-confirm.png"),full_page=True)
                            page.locator("#ssh-confirm").click();expect(page.locator("#ssh-key-box")).to_be_visible()
                        if mode=="file":
                            page.locator("#ssh-key-file").set_input_files({"name":"fixture-id","mimeType":"text/plain","buffer":b"fixture-private-file"})
                        else:
                            page.locator('input[name=ssh-key-mode][value=paste]').check()
                            page.locator("#ssh-key-text").evaluate("""el=>{const d=new DataTransfer();d.setData('text/plain','fixture-private-paste');el.dispatchEvent(new ClipboardEvent('paste',{clipboardData:d,bubbles:true,cancelable:true}))}""")
                            assert "fixture" not in page.locator("#ssh-key-text").input_value()
                            expect(page.locator("#ssh-key-paste-wrap")).to_be_visible()
                        page.screenshot(path=str(a.out/f"ssh-{mode}-{width}.png"),full_page=True)
                        page.locator("#existing-detect").click();expect(page.locator("#existing-facts")).to_be_visible()
                        assert page.locator("#ssh-key-text").input_value()=="" and page.locator("#ssh-passphrase").input_value()==""
                        page.locator("#existing-dest").fill(str(p/"backups"));page.locator("#existing-backup").click()
                        expect(page.locator("#existing-stage-card")).to_be_visible(timeout=10000)
                        page.locator("#existing-stage").click();expect(page.locator("#existing-update-confirm")).to_be_visible(timeout=15000)
                        expect(page.locator("#existing-secure-label")).to_be_hidden()
                        page.screenshot(path=str(a.out/f"uboot-update-ready-{width}.png"),full_page=True)
                        page.locator("#existing-rescue").check()
                        page.once("dialog",lambda dialog:dialog.accept())
                        page.locator("#existing-update").click()
                        expect(page.locator("#existing-stage-status")).to_contain_text("自行重启",timeout=15000)
                        expect(page.locator("#existing-recovery-next")).to_be_hidden()
                        page.screenshot(path=str(a.out/f"uboot-update-complete-{width}.png"),full_page=True)
                        assert manager.transports[-1].write_count==1 and manager.transports[-1].disposed
                        assert page.evaluate("() => document.documentElement.scrollWidth<=innerWidth+1")
                        assert not errors,errors
                        context.close()
                    assert manager.auths==[True,False]
                    manager.mismatch=True
                    ctx=browser.new_context(viewport={"width":1440,"height":900},locale="zh-CN")
                    page=ctx.new_page();page.goto(origin+"/");page.locator("#choose-uboot").click()
                    page.locator("#existing-standard").check();page.locator("#ssh-probe").click()
                    expect(page.locator("#existing-connect-status")).to_contain_text("指纹已变化")
                    expect(page.locator("#ssh-key-box")).to_be_hidden()
                    assert manager.auths==[True,False]
                    page.screenshot(path=str(a.out/"ssh-mismatch-block.png"),full_page=True)
                    ctx.close();browser.close()
            finally:server.shutdown();server.server_close();th.join()
    print("Browser file/paste, first-host confirmation, mismatch block, exact FIP-only write mock PASS")
if __name__=="__main__":main()
