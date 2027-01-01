"""Actual desktop/mobile stock wizard, entirely local synthetic migration."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"tests"))
import tempfile,time
from playwright.sync_api import sync_playwright,expect
from test_durable_handoff import WizardDurableFixture

def test(browser,w,h):
    with tempfile.TemporaryDirectory() as d:
        f=WizardDurableFixture(Path(d))
        page=browser.new_page(viewport={"width":w,"height":h})
        errors=[];page.on("pageerror",lambda e:errors.append(str(e)))
        page.on("dialog",lambda dialog:dialog.accept())
        def waits(n):
            until=time.monotonic()+10
            while time.monotonic()<until:
                if f.adapter.waits>=n:return
                time.sleep(.05)
            raise AssertionError("fixture wait not invoked")
        try:
            page.goto(f.origin+"/")
            page.locator("#choose-stock").click()
            page.locator("#stock-isolated").check()
            page.locator("#stock-open").click()
            expect(page.locator("#stock-existing-step")).to_be_visible(timeout=10000)
            page.locator("#stock-existing-service").select_option("telnet")
            page.locator("#stock-existing-authorized").check()
            page.locator("#stock-existing-next").click()
            expect(page.locator("#stock-direct")).to_be_visible(timeout=10000)
            page.locator("#stock-user").fill("fixture")
            page.locator("#stock-password").fill("fixture-only")
            page.locator("#stock-direct-dest").fill(str(f.root))
            page.locator("#stock-plain-consent").check()
            page.locator("#stock-telnet-backup").click()
            expect(page.locator("#migration-start")).to_be_enabled(timeout=15000)
            expect(page.locator("#migration-candidate")).to_contain_text("持久交接")
            page.locator("#migration-start").click()
            expect(page.locator("#migration-proof-retry")).to_be_visible(timeout=15000)
            expect(page.locator("#migration-proof-retry")).to_be_enabled()
            initial=list(f.adapter.calls)
            page.locator("#migration-proof-retry").click()
            waits(1)
            expect(page.locator("#migration-proof-retry")).to_be_enabled(timeout=10000)
            assert f.adapter.calls==initial
            page.locator("#migration-proof-retry").click()
            waits(2)
            expect(page.locator("#migration-blocker")).to_have_text("首次安装和交接已完成",timeout=10000)
            expect(page.locator("#migration-proof-retry")).to_be_hidden()
            expect(page.locator("#migration-stages")).to_contain_text("✓ 交接首次配置向导")
            assert f.adapter.calls==initial+["handoff"]
            assert not errors,errors
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            print(f"PASS actual Chromium {w}x{h}: durable signed stock wizard, timeout, second read-only wait, verified completion, no repeat writes")
        finally:
            page.close();f.close()

if __name__=="__main__":
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=sys.argv[1],args=["--no-sandbox","--disable-dev-shm-usage"])
        try:test(browser,1440,900);test(browser,360,800)
        finally:browser.close()
