"""Manual Chromium regression and mock preview, no real stock requests."""
import argparse, sys, threading
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright, expect
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from wizard import create_server

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--chromium",required=True);ap.add_argument("--out",type=Path,required=True)
    a=ap.parse_args();a.out.mkdir(exist_ok=True,parents=True)
    def access(s,service,enabled):
        assert enabled is True
        return dict(s,stage="access-check",service=service,reachable=True)
    jobs=[]
    def fake_capture(s,u,p,d,c,progress,maintenance=None):
        assert u=="demo-user" and p=="demo-pass" and maintenance==("demo-maintenance","demo-second")
        jobs.append(True);progress("all",100,100)
        return Path(d)/"Graphite-stock-demo"
    ports={"ssh":False,"telnet":False}
    server,_=create_server(access_checker=access,telnet_capturer=fake_capture,existing_probe=lambda s:dict(s,services=dict(ports)))
    origin="http://127.0.0.1:%d"%server.server_port
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
      with sync_playwright() as pw:
        b=pw.chromium.launch(headless=True,executable_path=a.chromium,args=["--no-sandbox","--disable-gpu"])
        for width in (1440,390):
          ctx=b.new_context(viewport={"width":width,"height":900},locale="zh-CN")
          def route(r):
            u=urlsplit(r.request.url)
            if r.request.url.startswith(origin+"/"):return r.continue_()
            if u.hostname=="192.168.1.1":return r.fulfill(body="<html><title>Mock Stock Management</title>Mock factory management page</html>",content_type="text/html")
            return r.abort()
          ctx.route("**/*",route)
          p=ctx.new_page();errors=[];p.on("pageerror",lambda x:errors.append(str(x)))
          p.goto(origin+"/")
          p.locator("#choose-stock").click()
          p.screenshot(path=str(a.out/f"stock-web-wizard-login-{width}.png"),full_page=True)
          p.locator("#stock-isolated").check()
          p.locator("#stock-open").click()
          p.locator("#stock-login-link").wait_for()
          with p.expect_popup() as x:p.locator("#stock-login-link").click()
          pop=x.value;pop.wait_for_url("http://192.168.1.1/");pop.close()
          p.locator("#stock-authorized").check()
          with p.expect_popup() as x:p.locator("#stock-service-open").click()
          pop=x.value;pop.wait_for_url("**/system.cgi?telnet");pop.close()
          p.locator("#stock-enabled").check();p.locator("#stock-probe").click()
          p.locator("#stock-direct").wait_for()
          expect(p.locator("#stock-connected-summary")).to_be_visible()
          p.locator("#stock-direct-dest").fill(r"C:\Graphite-backups")
          p.locator("#stock-maintenance").check()
          # Screenshot before credentials: no actual device data.
          p.screenshot(path=str(a.out/f"stock-web-wizard-demo-{width}.png"),full_page=True)
          p.locator("#stock-user").fill("demo-user");p.locator("#stock-password").fill("demo-pass")
          p.locator("#stock-muser").fill("demo-maintenance");p.locator("#stock-mpass").fill("demo-second")
          p.locator("#stock-plain-consent").check();p.locator("#stock-telnet-backup").click()
          expect(p.locator("#stock-direct-result")).to_contain_text("校验通过",timeout=6000)
          assert p.locator("#stock-password").input_value()=="" and p.locator("#stock-mpass").input_value()==""
          assert not errors,errors
          assert p.evaluate("() => document.documentElement.scrollWidth<=innerWidth+1")
          print("Mock browser flow passed",width)
          ctx.close()
        assert len(jobs)==2
        for ssh,telnet in ((False,False),(True,False),(False,True),(True,True)):
          ports.update(ssh=ssh,telnet=telnet)
          ctx=b.new_context(viewport={"width":1440,"height":900},locale="zh-CN")
          ctx.route("**/*",lambda r:r.continue_() if r.request.url.startswith(origin+"/") else r.abort())
          p=ctx.new_page();p.goto(origin+"/");p.locator("#choose-stock").click();p.locator("#stock-isolated").check();p.locator("#stock-open").click()
          expect(p.locator("#stock-ports-status")).to_be_visible()
          expect(p.locator("#stock-ssh-status")).to_have_text("已开启" if ssh else "未开启")
          expect(p.locator("#stock-telnet-status")).to_have_text("已开启" if telnet else "未开启")
          if ssh or telnet:
            expect(p.locator("#stock-existing-next")).to_be_visible()
            assert p.locator("#stock-service-step").is_hidden()
            assert p.locator("#stock-existing-service").input_value()==("ssh" if ssh else "telnet")
            p.locator("#stock-existing-authorized").check();p.locator("#stock-existing-next").click()
            expect(p.locator("#stock-connected-summary")).to_be_visible()
            if ssh:assert p.locator("#stock-ssh-details").get_attribute("open") is not None
            else:expect(p.locator("#stock-direct")).to_be_visible()
          else:
            expect(p.locator("#stock-existing-step")).to_be_hidden()
            expect(p.locator("#stock-service-step")).to_be_visible()
          p.screenshot(path=str(a.out/f"stock-existing-ssh{int(ssh)}-telnet{int(telnet)}.png"),full_page=True)
          print("Existing ports flow",ssh,telnet,"PASS")
          ctx.close()
        b.close()
    finally:
      server.shutdown();server.server_close();thread.join()
if __name__=="__main__":main()
