"""Actual loopback Wizard displays precise redacted failed range state."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"tests"))
import tempfile,json
from playwright.sync_api import sync_playwright,expect
from test_durable_handoff import WizardDurableFixture
from migration_diagnostic import MigrationFailure

def test(browser,w,h):
    with tempfile.TemporaryDirectory() as d:
        fixture=WizardDurableFixture(Path(d));page=browser.new_page(viewport={"width":w,"height":h})
        original=fixture.adapter.step
        def step(stage,transaction,**kw):
            if stage=="fit":
                fixture.adapter.calls.append(stage)
                raise MigrationFailure("fit","range-status","download-expired",
                    target="fit",task_id=21813,offset=1048576,expected_bytes=524288,
                    actual_bytes=32768,prior_category="short-read",attempt=1,
                    write_task_completed=True,raw_secret="never-expose")
            return original(stage,transaction,**kw)
        fixture.adapter.step=step
        page.on("dialog",lambda dialog:dialog.accept())
        errors=[];page.on("pageerror",lambda e:errors.append(str(e)))
        try:
            page.goto(fixture.origin+"/")
            page.locator("#choose-stock").click()
            page.locator("#stock-isolated").check();page.locator("#stock-open").click()
            expect(page.locator("#stock-existing-step")).to_be_visible(timeout=10000)
            page.locator("#stock-existing-service").select_option("telnet")
            page.locator("#stock-existing-authorized").check();page.locator("#stock-existing-next").click()
            expect(page.locator("#stock-direct")).to_be_visible(timeout=10000)
            page.locator("#stock-user").fill("fixture")
            page.locator("#stock-password").fill("fixture-secret")
            page.locator("#stock-direct-dest").fill(d)
            page.locator("#stock-plain-consent").check();page.locator("#stock-telnet-backup").click()
            expect(page.locator("#migration-start")).to_be_enabled(timeout=15000)
            page.locator("#migration-start").click()
            msg=page.locator("#migration-blocker")
            expect(msg).to_contain_text("FIT 系统 / 核对回读任务状态",timeout=15000)
            expect(msg).to_contain_text("任务 21813")
            expect(msg).to_contain_text("偏移 1048576 B")
            expect(msg).to_contain_text("预期 524288 B")
            expect(msg).to_contain_text("收到 32768 B")
            expect(msg).to_contain_text("此前 响应长度不足")
            expect(msg).to_contain_text("设备已返回写入任务完成，独立回读未通过")
            expect(page.locator("#migration-stages")).to_contain_text("✕ 安装系统固件 · 失败")
            assert fixture.adapter.calls[-1]=="fit"
            state=fixture.state();detail=state["migration"]["failure"]
            assert detail["category"]=="download-expired" and detail["offset"]==1048576
            assert "never-expose" not in json.dumps(state) and "fixture-secret" not in json.dumps(state)
            journal=json.loads((Path(d)/("migration-"+"a"*32+".json")).read_text())
            assert journal["failure"]==detail and journal["state"]=="stopped:no-auto-retry"
            assert "never-expose" not in json.dumps(journal)
            expect(page.locator("#migration-proof-retry")).to_be_hidden()
            assert not errors,errors
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            print(f"PASS actual Chromium {w}x{h}: exact readback category/task/range, failed FIT, private journal, no reboot/retry")
        finally:page.close();fixture.close()

if __name__=="__main__":
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=sys.argv[1],args=["--no-sandbox","--disable-dev-shm-usage"])
        try:test(browser,1440,900);test(browser,360,800)
        finally:browser.close()
