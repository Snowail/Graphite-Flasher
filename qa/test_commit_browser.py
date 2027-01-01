"""Actual loopback browser: queue must never look like persisted or prompt reset."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"tests"))
import tempfile,time,json
from playwright.sync_api import sync_playwright,expect
from test_durable_handoff import WizardDurableFixture
from handoff_auto import ProofPending

def test(browser,w,h):
    with tempfile.TemporaryDirectory() as d:
        f=WizardDurableFixture(Path(d));page=browser.new_page(viewport={"width":w,"height":h})
        old_step=f.adapter.step;retry_count=0
        def step(stage,transaction,**kw):
            if stage=="boot":
                f.adapter.calls.append(stage)
                raise ProofPending("fixture queue timeout","commit-pending")
            return old_step(stage,transaction,**kw)
        def retry():
            nonlocal retry_count
            retry_count+=1
            if retry_count==1:raise ProofPending("fixture still verifying","commit-pending")
            if retry_count==2:raise ProofPending("fixture exact record persisted","committed-await-boot")
            return {"board":"nokia,xg-040g-md-ubi","board_data_readback_verified":True}
        f.adapter.step=step;f.adapter.retry_durable_proof=retry
        errors=[];page.on("pageerror",lambda e:errors.append(str(e)))
        page.on("dialog",lambda dialog:dialog.accept())
        try:
            page.goto(f.origin+"/")
            page.locator("#choose-stock").click()
            page.locator("#stock-isolated").check();page.locator("#stock-open").click()
            expect(page.locator("#stock-existing-step")).to_be_visible(timeout=10000)
            page.locator("#stock-existing-service").select_option("telnet")
            page.locator("#stock-existing-authorized").check();page.locator("#stock-existing-next").click()
            page.locator("#stock-user").fill("fixture")
            page.locator("#stock-password").fill("fixture-only")
            page.locator("#stock-direct-dest").fill(d)
            page.locator("#stock-plain-consent").check();page.locator("#stock-telnet-backup").click()
            expect(page.locator("#migration-start")).to_be_enabled(timeout=15000)
            page.locator("#migration-start").click()
            retry_button=page.locator("#migration-proof-retry");msg=page.locator("#migration-blocker")
            expect(retry_button).to_have_text("继续确认持久记录",timeout=15000)
            expect(msg).to_contain_text("保持供电")
            assert "可以安全复位" not in msg.inner_text()
            initial=list(f.adapter.calls)
            retry_button.click();expect(retry_button).to_be_enabled(timeout=10000)
            expect(msg).to_contain_text("保持供电")
            assert retry_count==1
            retry_button.click()
            expect(retry_button).to_have_text("启动后继续等待证明",timeout=10000)
            expect(msg).to_contain_text("可以安全复位")
            assert f.adapter.calls==initial and retry_count==2
            j=json.loads((Path(d)/("migration-"+"a"*32+".json")).read_text())
            assert j["state"]=="handoff-committed-await-boot:read-only"
            assert set(j)=={"transaction","state","time"}
            retry_button.click()
            expect(msg).to_have_text("首次安装和交接已完成",timeout=10000)
            expect(retry_button).to_be_hidden()
            assert f.adapter.calls==initial+["handoff"] and retry_count==3
            assert not errors,errors
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            print(f"PASS actual Chromium {w}x{h}: queue pending keeps power; only verified ACK permits boot; retry exclusively read-only")
        finally:page.close();f.close()

if __name__=="__main__":
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=sys.argv[1],args=["--no-sandbox","--disable-dev-shm-usage"])
        try:test(browser,1440,900);test(browser,360,800)
        finally:browser.close()
