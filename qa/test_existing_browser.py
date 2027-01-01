"""Actual loopback browser path using only test-generated release and SSH data."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"tests"))
import tempfile,threading
from playwright.sync_api import sync_playwright,expect
from test_existing_openwrt import FakeSSH,WritableSSH,FIP,META,bundle_at,hash
from wizard import create_server

def run(browser,width,height):
    with tempfile.TemporaryDirectory() as d:
        root=Path(d);bundle,key=bundle_at(root/"release")
        fake=FakeSSH(matching=True)
        server,_=create_server(release_dir=bundle[0],trusted_key=key,existing_ssh_factory=lambda *a:fake)
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        page=browser.new_page(viewport={"width":width,"height":height})
        errors=[]
        page.on("pageerror",lambda e:errors.append(str(e)))
        try:
            page.goto("http://127.0.0.1:%d/"%server.server_port)
            page.locator("#choose-existing").click()
            expect(page.locator("#existing-connect")).to_be_visible()
            expect(page.locator("#recovery-device")).to_be_hidden()
            page.locator("#existing-hosts").fill("fixture-hosts")
            page.locator("#existing-key").fill("fixture-key")
            page.locator("#existing-isolated").check()
            page.locator("#existing-standard").check()
            page.locator("#existing-detect").click()
            expect(page.locator("#existing-os")).to_contain_text("ImmortalWrt")
            expect(page.locator("#existing-backup-card")).to_be_visible()
            page.locator("#existing-dest").fill(str(root/"backups"))
            page.locator("#existing-backup").click()
            expect(page.locator("#existing-backup-status")).to_contain_text("备份已复读校验",timeout=15000)
            page.locator("#existing-stage").click()
            expect(page.locator("#existing-fip-state")).to_have_text("已匹配",timeout=15000)
            expect(page.locator("#existing-recovery-next")).to_be_visible()
            expect(page.locator("#execute-box")).to_be_hidden()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            # Existing non-Graphite image does not become a write flow.
            fake.data["fip"]=b"U"*3072
            page.locator("#existing-detect").click()
            expect(page.locator("#existing-connect-status")).to_contain_text("标准 MD UBI")
            page.locator("#existing-backup").click()
            expect(page.locator("#existing-backup-status")).to_contain_text("备份已复读校验",timeout=15000)
            page.locator("#existing-stage").click()
            expect(page.locator("#existing-fip-state")).to_have_text("待更新",timeout=15000)
            expect(page.locator("#existing-recovery-next")).to_be_hidden()
            expect(page.locator("#existing-stage-status")).to_contain_text("尚需实机验证")
            fake.meta=META.replace(b"|bosa|dynamic|3",b"|bosa|static|3")
            page.locator("#existing-detect").click()
            expect(page.locator("#existing-connect-status")).to_contain_text("卷状态异常")
            expect(page.locator("#existing-backup-card")).to_be_hidden()
            page.locator("#choose-recovery").click()
            expect(page.locator("#existing-connect")).to_be_hidden()
            expect(page.locator("#recovery-device")).to_be_visible()
            page.locator("#choose-stock").click()
            expect(page.locator("#stock-web-card")).to_be_visible()
            expect(page.locator("#existing-connect")).to_be_hidden()
            assert not errors,errors
            print(f"PASS actual Chromium {width}x{height}: third entrance, matched FIP, staged-only, incompatible layout, mode switch, no overflow/JS error")
        finally:
            page.close();server.shutdown();server.server_close();worker.join()

def run_candidate(browser,width,height,fault=False):
    from unittest.mock import patch
    with tempfile.TemporaryDirectory() as d, patch("existing_openwrt.QUALIFIED_FIP_PIN",(hash(FIP),len(FIP))), patch("existing_openwrt.QUALIFIED_BL2",frozenset({hash(b"L"*131072)})):
        root=Path(d);bundle,key=bundle_at(root/"release");fake=WritableSSH()
        server,_=create_server(release_dir=bundle[0],trusted_key=key,existing_ssh_factory=lambda *a:fake,
                               lab_write=True,existing_md_candidate=True)
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        page=browser.new_page(viewport={"width":width,"height":height})
        errors=[];page.on("pageerror",lambda e:errors.append(str(e)))
        page.on("dialog",lambda dialog:dialog.accept())
        try:
            page.goto("http://127.0.0.1:%d/"%server.server_port)
            page.locator("#choose-existing").click()
            page.locator("#existing-hosts").fill("fixture-hosts")
            page.locator("#existing-key").fill("fixture-key")
            page.locator("#existing-isolated").check();page.locator("#existing-standard").check()
            page.locator("#existing-detect").click()
            expect(page.locator("#existing-backup-card")).to_be_visible()
            page.locator("#existing-dest").fill(str(root/"backups"));page.locator("#existing-backup").click()
            expect(page.locator("#existing-backup-status")).to_contain_text("备份已复读校验",timeout=15000)
            page.locator("#existing-stage").click()
            expect(page.locator("#existing-update-confirm")).to_be_visible(timeout=15000)
            page.locator("#existing-update").click()
            assert fake.write_count==0
            page.locator("#existing-rescue").check();page.locator("#existing-secure").check()
            if fault:fake.fault="lost"
            page.locator("#existing-update").click()
            if fault:
                expect(page.locator("#existing-fault")).to_be_visible(timeout=15000)
                expect(page.locator("#existing-fip-state")).to_have_text("待确认")
                expect(page.locator("#existing-recovery-next")).to_be_hidden()
            else:
                expect(page.locator("#existing-fip-state")).to_have_text("已匹配",timeout=15000)
                expect(page.locator("#existing-recovery-next")).to_be_visible()
                expect(page.locator("#existing-stage-status")).to_contain_text("独立回读校验")
            expect(page.locator("#existing-update-confirm")).to_be_hidden()
            assert fake.write_count==1 and not errors,errors
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            print(f"PASS actual Chromium {width}x{height} candidate: {'lost-result lock' if fault else 'explicit one-shot update + recovery handoff'}")
        finally:
            page.close();server.shutdown();server.server_close();worker.join()

if __name__=="__main__":
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=sys.argv[1],args=["--no-sandbox","--disable-dev-shm-usage"])
        try:
            run(browser,1440,900);run(browser,360,800)
            run_candidate(browser,1440,900);run_candidate(browser,360,800,True)
        finally:browser.close()
