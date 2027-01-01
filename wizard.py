#!/usr/bin/env python3
"""Local Graphite installation/backup wizard. Loopback-only; writes require an explicitly enabled lab test."""
import argparse
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from flasher import FlasherError, RecoveryClient
from stock_archive import inspect_checked
from stock_capture import capture_alias, import_stream
import stock_web
from first_install import LiveCapture, review as first_install_review, execute as first_install_execute, STAGES, PendingProof, retry_pending_proof, pending_message
from stock_telnet import capture_direct
from release_manifest import verify_release, select_asset, MAX_MANIFEST
from migration_diagnostic import failure_detail,message as diagnostic_message
import existing_openwrt as existing
import platform

DEFAULT_DEST = Path.home() / "Graphite-backups"


def create_server(client=RecoveryClient, port=0, release_dir=None, trusted_key=None, lab_write=False, stock_capturer=capture_alias, stock_importer=import_stream, access_checker=stock_web.access_check, telnet_capturer=capture_direct, existing_probe=stock_web.probe_existing, migration_adapter=None, md_candidate=False, existing_ssh_factory=existing.SSH, existing_md_candidate=False, production=False, embedded_manager=None, official_fip_fetch=None):
    token = secrets.token_urlsafe(32)
    lock = threading.Lock()
    state = {"busy": False, "address": "", "device": None, "progress": None,
             "message": "", "archive": None, "review": None, "operation": None}
    pending = {"plan": None,"capture":None,"stock_session":None,"existing":None,"existing_capture":None,"existing_stage":None,"bootloader":None,"proof_retry":None,"ssh_probe":None,"existing_mode":None}
    state["flash"] = None
    state["stock_web"] = None
    state["migration"] = None
    state["existing"] = None
    state["bootloader"] = None
    state["existing_write_enabled"] = bool(lab_write and existing_md_candidate)
    state["existing_update_fault"] = False
    state["lab_write"] = bool(lab_write)
    bundle = None
    if release_dir is not None:
        root = Path(release_dir).resolve(strict=True)
        raw_path, sig_path = root / "release.json", root / "release.sig"
        if (raw_path.is_symlink() or sig_path.is_symlink() or
                raw_path.stat().st_size > MAX_MANIFEST or sig_path.stat().st_size != 64):
            raise FlasherError("Invalid signed release bundle")
        with raw_path.open("rb") as f:
            raw = f.read(MAX_MANIFEST+1)
        with sig_path.open("rb") as f:
            sig = f.read(65)
        catalog = verify_release(raw, sig, trusted_key or b"")
        bundle = (root, raw, sig, catalog)
    if production:
        from production_enrollment import validate
        if lab_write or md_candidate or existing_md_candidate or migration_adapter is not None or bundle is None or platform.system()!="Linux":
            raise FlasherError("Production mode requires an enrolled local bundle and isolated native Linux")
        validate(root,raw,sig,trusted_key)
    from embedded_ssh import SSHManager
    from existing_release import validate_catalog as verify_official,fetch_fip,CONFIRMATION as OFFICIAL_CONFIRMATION
    manager=embedded_manager if embedded_manager is not None else SSHManager()
    fetch_official=official_fip_fetch if official_fip_fetch is not None else fetch_fip
    state["existing_official"]=False
    if bundle is not None and not (production or lab_write or md_candidate or existing_md_candidate):
        try:state["existing_official"]=verify_official(bundle,trusted_key)
        except FlasherError:pass
    def reset_embedded():
        old=pending.get("existing")
        if old and hasattr(old[0],"dispose"):old[0].dispose()
        pending.update(existing=None,existing_capture=None,existing_stage=None,ssh_probe=None,existing_mode=None)
        state["existing"]=None
    state["production_write"] = bool(production)
    stock_write = bool(production or lab_write and (migration_adapter or md_candidate))
    html = Path(__file__).with_name("wizard.html").read_text(encoding="utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def origin(self):
            return "http://127.0.0.1:%d" % self.server.server_port

        def allowed_host(self):
            return self.headers.get("Host") == self.origin()[7:]

        def authorized(self):
            return (self.allowed_host() and
                    secrets.compare_digest(self.headers.get("X-Graphite-Session", ""), token))

        def send_data(self, status, body, kind="application/json; charset=utf-8"):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)

        def obj(self, status, data):
            self.send_data(status, json.dumps(data, ensure_ascii=False).encode("utf-8"))

        def do_GET(self):
            if not self.allowed_host():
                return self.obj(403, {"error": "Invalid host"})
            if self.path == "/":
                page = html.replace("__SESSION_TOKEN__", token)
                return self.send_data(200, page.encode("utf-8"), "text/html; charset=utf-8")
            if self.path == "/api/state" and self.authorized():
                with lock:
                    value = dict(state)
                value["first_install"] = value.get("migration") or first_install_review(None, None, None)
                value["default_dest"] = str(DEFAULT_DEST)
                value["release"] = bundle[3]["release"] if bundle else None
                return self.obj(200, value)
            self.obj(404, {"error": "Unknown path"})

        def do_POST(self):
            if not self.authorized() or self.headers.get("Origin") != self.origin():
                return self.obj(403, {"error": "Invalid session"})
            if self.path not in ("/api/inspect", "/api/backup", "/api/prepare", "/api/execute", "/api/stock-check","/api/stock-capture","/api/stock-import-stream","/api/stock-telnet-capture","/api/stock-start","/api/stock-management","/api/stock-access-check","/api/stock-select-existing","/api/first-install","/api/first-install-proof-retry","/api/route-probe","/api/existing-inspect","/api/existing-backup","/api/existing-stage","/api/existing-update","/api/ssh-probe","/api/ssh-confirm","/api/ssh-auth","/api/ssh-reset"):
                return self.obj(404, {"error": "Operation unavailable"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= (65536 if self.path=="/api/ssh-auth" else 8192):
                    raise ValueError
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError
            except (ValueError, OSError):
                return self.obj(400, {"error": "Invalid request"})
            if self.path in ("/api/ssh-probe","/api/ssh-confirm","/api/ssh-auth","/api/ssh-reset"):
                op=self.path.rsplit("/",1)[-1]
                with lock:
                    if state["busy"] or state["flash"] is not None:
                        return self.obj(409,{"error":"请先完成当前任务"})
                    if op=="ssh-reset":
                        if data:return self.obj(400,{"error":"请求无效"})
                        reset_embedded()
                        return self.obj(200,{"reset":True})
                    if op=="ssh-probe":
                        if (set(data)!={"address","mode","standard","isolated"} or not isinstance(data["address"],str)
                                or data["mode"] not in ("existing","uboot")):
                            return self.obj(400,{"error":"请输入管理地址并确认当前设备"})
                        reset_embedded()
                        pending.update(plan=None,capture=None,stock_session=None,bootloader=None)
                        state.update(address="",device=None,archive=None,review=None,stock_web=None,migration=None,bootloader=None)
                    elif pending["ssh_probe"] is None:
                        return self.obj(400,{"error":"请先核对 SSH 主机"})
                    elif op=="ssh-confirm" and set(data)!={"probe_id","verified"}:
                        return self.obj(400,{"error":"请确认当前主机指纹"})
                    elif op=="ssh-auth" and set(data)!={"probe_id","private_key","passphrase"}:
                        return self.obj(400,{"error":"请选择或粘贴 SSH 私钥"})
                    state.update(busy=True,operation=op,progress=None,message="")
                    probe=pending["ssh_probe"]
                t=None
                try:
                    if op=="ssh-probe":
                        probe=manager.probe(data["address"],data["mode"],data["standard"],data["isolated"])
                        with lock:pending["ssh_probe"]=probe
                        return self.obj(200,{"host":probe.public()})
                    if op=="ssh-confirm":
                        probe=manager.confirm(probe,data["probe_id"],data["verified"])
                        with lock:pending["ssh_probe"]=probe
                        return self.obj(200,{"host":probe.public()})
                    # Secrets never enter state, responses, backup manifests or logs.
                    text=data.pop("private_key")
                    passphrase=data.pop("passphrase")
                    try:t=manager.authenticate(probe,data["probe_id"],text,passphrase)
                    finally:text=passphrase=None
                    snapshot=t.inspect()
                    conn=secrets.token_hex(16)
                    found={"snapshot":snapshot.public(),"archive":None,"stage":None,"mode":probe.mode}
                    with lock:
                        pending["existing"]=(t,snapshot,conn)
                        pending["existing_mode"]=probe.mode
                        pending["ssh_probe"]=None
                        state.update(existing=found,message=snapshot.reason)
                    t=None
                    return self.obj(200,{"existing":found})
                except FlasherError as e:return self.obj(400,{"error":str(e)})
                except Exception:return self.obj(400,{"error":"SSH 连接未完成，请重新核对设备与授权私钥"})
                finally:
                    if t is not None and hasattr(t,"dispose"):t.dispose()
                    data.pop("private_key",None);data.pop("passphrase",None)
                    with lock:state["busy"]=False
            if self.path in ("/api/existing-inspect","/api/existing-backup","/api/existing-stage","/api/existing-update"):
                op=self.path.rsplit("/",1)[-1]
                with lock:
                    if state["busy"] or state["flash"] is not None:
                        return self.obj(409,{"error":"请先完成当前任务"})
                    official=pending.get("existing_mode")=="uboot"
                    if op=="existing-inspect":
                        if set(data)!={"address","pinned_hosts","identity","isolated","standard"} or not all(isinstance(data[k],str) and data[k].strip() for k in ("address","pinned_hosts","identity")):
                            return self.obj(400,{"error":"请输入管理地址、已核对的主机密钥及登录私钥"})
                        reset_embedded()
                        pending.update(plan=None,capture=None,stock_session=None,bootloader=None)
                        state.update(address="",device=None,archive=None,review=None,stock_web=None,migration=None,existing=None,bootloader=None)
                    elif pending["existing"] is None:
                        return self.obj(400,{"error":"请先识别当前设备"})
                    elif op=="existing-backup":
                        if set(data)!={"dest"} or not isinstance(data["dest"],str) or not data["dest"].strip():
                            return self.obj(400,{"error":"请选择本地备份目录"})
                        pending["existing_capture"]=None
                        pending["existing_stage"]=None
                    elif op=="existing-update":
                        ready=pending["existing_stage"]
                        common=(not state["existing_update_fault"] and pending["existing_capture"] is not None and
                                ready and ready.get("execution_available") is True)
                        if official:
                            permitted=(state["existing_official"] and common and ready.get("mode")=="release-fip-update"
                                       and set(data)=={"confirmation","rescue_confirm"} and
                                       data["confirmation"]==OFFICIAL_CONFIRMATION and data["rescue_confirm"] is True)
                        else:
                            permitted=(state["existing_write_enabled"] and common and ready.get("mode")=="lab-fip-update"
                                       and set(data)=={"confirmation","rescue_confirm","secure_area_zero"} and
                                       data["confirmation"]==existing.UPDATE_CONFIRMATION and data["rescue_confirm"] is True and data["secure_area_zero"] is True)
                        if not permitted:return self.obj(400,{"error":"请完成对应的引导更新预检，并明确确认写入与恢复准备"})
                    elif set(data) or pending["existing_capture"] is None:
                        return self.obj(400,{"error":"请先完成本机数据备份"})
                    state.update(busy=True,operation=op,progress=None,message="")
                    current=pending["existing"]
                    captured=pending["existing_capture"]
                    staged=pending["existing_stage"]
                    if op in ("existing-stage","existing-update"):
                        pending["existing_stage"]=None
                    if state["existing"] and op!="existing-inspect":
                        state["existing"]={**state["existing"],"stage":None,**({"archive":None} if op=="existing-backup" else {})}
                if op=="existing-inspect":
                    try:
                        transport=existing_ssh_factory(data["address"],data["pinned_hosts"],data["identity"],data["isolated"],data["standard"])
                        snapshot=transport.inspect()
                        connection=secrets.token_hex(16)
                        found={"snapshot":snapshot.public(),"archive":None,"stage":None}
                        with lock:
                            pending["existing"]=(transport,snapshot,connection)
                            pending["existing_mode"]="legacy"
                            state.update(existing=found,message=snapshot.reason)
                        return self.obj(200,{"existing":found})
                    except (FlasherError,OSError,ValueError,TypeError):
                        # No raw SSH diagnostics, paths or credentials in JSON.
                        return self.obj(400,{"error":"未能识别系统，请检查独立网线、SSH 主机密钥与登录权限"})
                    finally:
                        with lock:state["busy"]=False
                def existing_job():
                    try:
                        t,snapshot,connection=current
                        if op=="existing-backup":
                            def progress(role,done,total):
                                with lock:state["progress"]={"target":role,"done":done,"total":total}
                            c=existing.capture(t,snapshot,data["dest"],connection,progress)
                            with lock:
                                pending["existing_capture"]=c
                                state["existing"]={**state["existing"],"archive":str(c.folder),"stage":None}
                                state["message"]="当前分区与配置备份已复读校验"
                        elif op=="existing-stage":
                            if official and state["existing_official"]:
                                fetch_official(bundle,trusted_key)
                            result=existing.stage(t,captured,connection,bundle,trusted_key,
                                allow_update=(state["existing_official"] if official else state["existing_write_enabled"]) and not state["existing_update_fault"],
                                official_fip_update=official)
                            with lock:
                                pending["existing_stage"]=result
                                state["existing"]={**state["existing"],"stage":result}
                                state["message"]=result["message"]
                        else:
                            result=existing.execute_fip_update(t,captured,connection,bundle,trusted_key,
                                staged,data["confirmation"],data["rescue_confirm"],data.get("secure_area_zero"),
                                official_fip_update=official)
                            if official and hasattr(t,"dispose"):t.dispose()
                            with lock:
                                state["existing"]={**state["existing"],"stage":result}
                                state["message"]=result["message"]
                    except existing.UpdateUncertain as e:
                        if hasattr(t,"dispose"):t.dispose()
                        with lock:
                            state["existing_update_fault"]=True
                            state["existing"]={**state["existing"],"stage":{**staged,"execution_available":False,
                                "update_state":"uncertain","message":str(e)}}
                            state["message"]=str(e)
                    except FlasherError as e:
                        with lock:state["message"]=str(e)
                    except (OSError,ValueError,TypeError,KeyError):
                        with lock:state["message"]="本机数据或签名组件校验未完成，请重新检查"
                    finally:
                        with lock:state["busy"]=False
                threading.Thread(target=existing_job,daemon=False).start()
                return self.obj(202,{"started":True})
            if self.path == "/api/route-probe":
                # Local routing table only. This endpoint makes no connection
                # to the selected device and never changes network settings.
                try:
                    from route_probe import probe
                    session=stock_web.begin(data.get("address"),"http",stock_web.STANDARD_MD,data.get("isolated"))
                    return self.obj(200,{"probe":probe(session["address"])})
                except (FlasherError,OSError,ValueError,KeyError) as e:
                    return self.obj(400,{"error":str(e)})
            if self.path in ("/api/stock-start","/api/stock-management","/api/stock-access-check","/api/stock-select-existing"):
                with lock:
                    if state["busy"] or state["flash"] is not None:
                        return self.obj(409,{"error":"请先完成当前任务"})
                    state["busy"]=True
                    previous=state["stock_web"]
                try:
                    if self.path=="/api/stock-start":
                        result=existing_probe(stock_web.begin(data.get("address"),data.get("scheme"),data.get("profile"),data.get("isolated")))
                        url=result["management_url"]
                        with lock:
                            # Selecting an original device invalidates any pending
                            # recovery flash plan for the previously selected unit.
                            state.update(address="",device=None,archive=None,review=None,progress=None,message="",operation=None)
                            pending["plan"]=None
                            pending["capture"]=None
                            state["migration"]=None
                            pending["stock_session"]=secrets.token_hex(16)
                            reset_embedded()
                            pending["bootloader"]=None
                            state.update(existing=None,bootloader=None)
                    elif self.path=="/api/stock-management":
                        result,url=stock_web.management(previous,data.get("authorized"))
                    elif self.path=="/api/stock-select-existing":
                        result=stock_web.select_existing(previous,data.get("service"),data.get("authorized"))
                        url=None
                    else:
                        result=access_checker(previous,data.get("service"),data.get("enabled"))
                        url=None
                    with lock: state["stock_web"]=result
                    return self.obj(200,{"stock":result,"url":url})
                except (FlasherError,OSError,ValueError) as e:
                    return self.obj(400,{"error":str(e)})
                finally:
                    with lock: state["busy"]=False
            if self.path == "/api/stock-telnet-capture":
                user=data.pop("username",None);password=data.pop("password",None);dest=data.get("dest")
                maintenance_user=data.pop("maintenance_username",None);maintenance_password=data.pop("maintenance_password",None)
                maintenance=(maintenance_user,maintenance_password) if data.get("maintenance_enabled") is True else None
                maintenance_user=maintenance_password=None
                if maintenance is not None and not all(isinstance(x,str) and x.strip() for x in maintenance):
                    return self.obj(400,{"error":"请填写已有权限的第二维护账号和密码"})
                if data.get("plain_local_consent") is not True or not all(isinstance(x,str) and x.strip() for x in (user,password,dest)):
                    return self.obj(400,{"error":"请输入授权终端凭据并确认直连网络"})
                with lock:
                    if state["busy"] or state["flash"] is not None:
                        return self.obj(409,{"error":"请先完成当前任务"})
                    session=state["stock_web"]
                    if (not isinstance(session,dict) or session.get("profile")!=stock_web.STANDARD_MD
                            or session.get("service")!="telnet" or session.get("reachable") is not True):
                        return self.obj(400,{"error":"请先完成标准 MD 原厂 Web 登录和 Telnet 检查"})
                    pending["capture"]=None
                    state["migration"]=None
                    state.update(busy=True,operation="stock-telnet-capture",message="",progress=None)
                def capture_telnet():
                    nonlocal user,password,maintenance
                    try:
                        def progress(role,done,total):
                            with lock: state["progress"]={"target":role,"done":done,"total":total}
                        collector=Path(__file__).parent/"collector"/"graphite-stock-inspect"
                        path=telnet_capturer(session,user,password,dest,collector,progress,maintenance=maintenance)
                        capture=LiveCapture.from_active_capture(path,pending["stock_session"],"authorized-telnet-stock-session")
                        with lock:
                            pending["capture"]=capture
                            state["migration"]=first_install_review(capture,bundle,trusted_key,(migration_adapter or md_candidate or production) if stock_write else None)
                            state["message"]="设备数据备份及校验通过。备份位置："+str(path)
                    except (FlasherError,OSError,ValueError):
                        # Do not expose device banners, remote errors, usernames
                        # or passwords in state or HTTP errors.
                        with lock: state["message"]="原厂终端采集未完成，请确认已授权 UID 0 登录、原厂维护服务及采集器所需工具，或使用 U 盘导出。"
                    finally:
                        user=password=maintenance=None
                        with lock: state["busy"]=False
                threading.Thread(target=capture_telnet,daemon=False).start()
                return self.obj(202,{"started":True})
            if self.path == "/api/first-install-proof-retry":
                with lock:
                    proof=pending["proof_retry"];r=state.get("migration")
                    if (set(data) or state["busy"] or type(proof) is not PendingProof or
                        not proof.active or not r or r.get("proof_retry") is not True or
                        not state.get("flash") or state["flash"].get("state")!="first-install-reviewed"):
                        return self.obj(400,{"error":"没有当前会话中的持久交接等待"})
                    state.update(busy=True,operation="first-install-proof-retry")
                    r["proof_retry"]=False
                    r["blocker"]="正在只读确认持久记录，保持供电…" if proof.phase=="commit-pending" else "正在等待新系统交接证明，仅读取状态…"
                def retry_progress(stage,result):
                    with lock:
                        for item in r["stages"]:
                            if item["id"]==stage:item["status"]=result
                        if stage=="failure":r["failure"]=result
                        if stage in ("stopped","proof-pending"):r["blocker"]=result
                def retry_wait():
                    try:
                        complete=retry_pending_proof(proof,retry_progress)
                        with lock:
                            if complete:
                                pending["proof_retry"]=None
                                r["blocker"]="首次安装和交接已完成"
                            else:
                                r["proof_retry"]=True
                                r["wait_phase"]=proof.phase
                                r["blocker"]=pending_message(proof.phase)
                    except Exception as exc:
                        with lock:
                            pending["proof_retry"]=None
                            r["proof_retry"]=False
                            detail=r.get("failure") or failure_detail(exc,"handoff","proof")
                            r["failure"]=detail;r["blocker"]=diagnostic_message(detail)
                    finally:
                        with lock:state["busy"]=False
                threading.Thread(target=retry_wait,daemon=False).start()
                return self.obj(202,{"started":True})
            if self.path == "/api/first-install":
                with lock:
                    r=state.get("migration")
                    c,session=pending["capture"],pending["stock_session"]
                    if (state["busy"] or state["existing_update_fault"] or not stock_write
                        or not r or r.get("enabled") is not True or c is None
                        or data.get("confirmation")!="FIRST INSTALL STANDARD MD"):
                        return self.obj(400,{"error":"当前没有已验证的迁移执行计划"})
                    try:
                        adapter=migration_adapter
                        if adapter is None:
                            from md_transport import StandardMDTransport
                            adapter=StandardMDTransport(state["stock_web"],data.pop("username",None),data.pop("password",None),
                                physical_confirm=data.get("physical_confirm") is True,rescue_confirm=data.get("rescue_confirm") is True,
                                secure_area_zero=data.get("secure_area_zero") is True,original_confirm=data.get("original_confirm") is True,
                                pinned_hosts=data.get("pinned_hosts"),identity=data.get("identity"),activity=lambda msg:r.update(blocker=msg))
                    except (FlasherError,OSError,ValueError,TypeError) as e:return self.obj(400,{"error":str(e)})
                    state.update(busy=True,operation="first-install")
                    r["enabled"]=False
                    r["proof_retry"]=False
                    pending["proof_retry"]=None
                    pending["capture"]=None # one-shot only
                def progress(stage,result):
                    with lock:
                        for item in r["stages"]:
                            if item["id"]==stage:item["status"]=result
                        if stage=="failure":r["failure"]=result
                        if stage in ("stopped","proof-pending"):r["blocker"]=result
                def migrate():
                    try:
                        result=first_install_execute(c,session,bundle,trusted_key,adapter,data["confirmation"],progress)
                        with lock:
                            if type(result) is PendingProof:
                                pending["proof_retry"]=result
                                r["proof_retry"]=True
                                r["wait_phase"]=result.phase
                                r["blocker"]=pending_message(result.phase)
                            else:
                                r["blocker"]="首次安装已完成；实验模式跳过身份回执" if any(x["status"]=="skipped" for x in r["stages"]) else "首次安装和交接已完成"
                    except Exception as exc:
                        with lock:
                            detail=r.get("failure") or failure_detail(exc,"precheck","precheck")
                            r["failure"]=detail;r["blocker"]=diagnostic_message(detail)
                    finally:
                        with lock:
                            state["busy"]=False
                            state["flash"]={"state":"first-install-reviewed"}
                threading.Thread(target=migrate,daemon=False).start()
                return self.obj(202,{"started":True})
            if self.path == "/api/stock-import-stream":
                source,dest=data.get("path"),data.get("dest")
                if not all(isinstance(x,str) and x.strip() for x in (source,dest)):
                    return self.obj(400,{"error":"请填写本地采集流以及备份位置"})
                with lock:
                    if state["busy"] or state["flash"] is not None:
                        return self.obj(409,{"error":"请先完成当前任务"})
                    pending["capture"]=None
                    state["migration"]=None
                    state.update(busy=True,operation="stock-import-stream",message="",progress=None)
                def load_stream():
                    try:
                        def progress(role,done,total):
                            with lock: state["progress"]={"target":role,"done":done,"total":total}
                        path=stock_importer(source,dest,progress)
                        with lock: state["message"]="设备数据备份及校验通过。备份位置："+str(path)
                    except (FlasherError,OSError,ValueError) as e:
                        with lock: state["message"]=str(e)
                    finally:
                        with lock: state["busy"]=False
                threading.Thread(target=load_stream,daemon=False).start()
                return self.obj(202,{"started":True})
            if self.path == "/api/stock-capture":
                alias=data.get("alias"); dest=data.get("dest")
                if not all(isinstance(x,str) and x.strip() for x in (alias,dest)) or data.get("standard") is not True:
                    return self.obj(400,{"error":"请确认标准 MD，并填写 SSH 别名和备份位置"})
                with lock:
                    if state["busy"] or state["flash"] is not None: return self.obj(409,{"error":"请先完成当前任务"})
                    pending["capture"]=None
                    state["migration"]=None
                    state.update(busy=True,operation="stock-capture",message="",progress=None)
                def collect():
                    def progress(role,done,total):
                        with lock: state["progress"]={"target":role,"done":done,"total":total}
                    try:
                        path=stock_capturer(alias,dest,progress)
                        with lock: state["message"]="设备数据备份及校验通过。备份位置："+str(path)
                    except (FlasherError,OSError,ValueError) as e:
                        with lock: state["message"]=str(e)
                    finally:
                        with lock: state["busy"]=False
                threading.Thread(target=collect,daemon=False).start()
                return self.obj(202,{"started":True})
            if self.path == "/api/stock-check":
                path = data.get("path")
                if not isinstance(path,str) or not path.strip():
                    return self.obj(400, {"error":"请选择本地备份路径"})
                with lock:
                    if state["busy"]:
                        return self.obj(409, {"error":"任务进行中"})
                    state["busy"] = True
                try:
                    # Purely local operation. Do not put its result in the live-device
                    # backup slot, or allow it to satisfy a current-session preflight.
                    report=inspect_checked(path)
                    return self.obj(200,{"report":report})
                except (FlasherError,OSError) as e:
                    return self.obj(400,{"error":str(e)})
                finally:
                    with lock: state["busy"]=False
            with lock:
                if state["busy"]:
                    return self.obj(409, {"error": "Task is running"})
                if state["flash"] is not None:
                    return self.obj(409, {"error": "Previous flash result must be reviewed before continuing"})
                if self.path == "/api/execute":
                    if state["existing_update_fault"] or not lab_write or data.get("confirmation") != "ERASE SETTINGS" or pending["plan"] is None or not pending["bootloader"] or pending["bootloader"].get("ready") is not True:
                        return self.obj(400, {"error": "Explicit upgrade confirmation and a current preflight are required"})
                    plan = pending["plan"]
                else:
                    plan = None
                pending["plan"] = None
                state.update(busy=True, progress=None, message="", review=None,
                             operation=self.path.rsplit("/",1)[-1])
                if self.path in ("/api/inspect", "/api/backup"):
                    state["archive"] = None
                    pending["bootloader"]=None
                    state["bootloader"]=None
                if self.path == "/api/inspect":
                    state.update(address="", device=None,stock_web=None,existing=None)
                    reset_embedded()
                    pending["capture"]=None
                    pending["stock_session"]=None
                    state["migration"]=None
                selected = state["device"]
                address = state["address"]
                archive = state["archive"]
            if self.path == "/api/inspect":
                try:
                    address = data.get("address", "")
                    device = client(address).inspect()
                    with lock:
                        state.update(address=address, device=device, message="Device detected")
                    result = {"device": device}
                except (ValueError, FlasherError, OSError) as e:
                    result = {"error": str(e)}
                finally:
                    with lock:
                        state["busy"] = False
                return self.obj(400 if "error" in result else 200, result)
            if self.path == "/api/execute":
                def progress(phase, status):
                    with lock:
                        state["message"] = ({"waiting-recovery":"正在等待闪存写入完成…","done":"正在读取任务结果"}.get(phase, str(phase) + " · " + str(status)))
                def execute():
                    try:
                        result = client(address).execute_upgrade(plan, data["confirmation"], progress)
                        with lock:
                            state["flash"] = result
                    except (ValueError, FlasherError, OSError) as e:
                        with lock:
                            state["flash"] = {"state": "blocked", "message": str(e)}
                    finally:
                        with lock:
                            state["busy"] = False
                threading.Thread(target=execute, daemon=False).start()
                return self.obj(202, {"started": True})
            if self.path == "/api/prepare":
                variant = "standard" if data.get("confirmed_standard") is True else None
                if not bundle or not archive or not selected or selected.get("protocol") != "graphite-v1":
                    with lock:
                        state["busy"] = False
                    return self.obj(400, {"error": "Complete the full backup and select a verified release bundle"})
                def prepare():
                    try:
                        recovery = client(address)
                        if recovery.inspect() != selected:
                            raise FlasherError("Device catalog changed; detect again")
                        root, raw, sig, catalog = bundle
                        asset = select_asset(catalog, selected, "sysupgrade-itb", variant)
                        plan = recovery.prepare_upgrade_plan(Path(archive), root / asset["filename"],
                                                               raw, sig, trusted_key, variant)
                        with lock:
                            proof=pending["bootloader"]
                            ready=bool(proof and proof.get("ready") is True and proof.get("session")==selected["v1"] and proof.get("release")==catalog["release"])
                            # Read-only RAM review is still useful; a final write
                            # requires independently read-back current signed FIP.
                            pending["plan"] = plan if ready else None
                            state.update(review={**plan.summary,"bootloader_ready":ready},
                                         message="RAM preflight completed")
                    except (ValueError, FlasherError, OSError) as e:
                        with lock:
                            state["message"] = str(e)
                    finally:
                        with lock:
                            state["busy"] = False
                threading.Thread(target=prepare, daemon=True).start()
                return self.obj(202, {"started": True})
            scope = data.get("scope")
            dest = data.get("dest")
            if selected is None or scope not in ("full", "board") or not isinstance(dest, str) or not dest:
                with lock:
                    state["busy"] = False
                return self.obj(400, {"error": "Complete device detection and choose a backup directory"})
            def progress(name, done, total):
                with lock:
                    state["progress"] = {"target": name, "done": done, "total": total}
            def run():
                try:
                    recovery = client(address)
                    if recovery.inspect() != selected:
                        raise FlasherError("Device catalog changed; detect again")
                    proof=existing.check_recovery_fip(recovery,selected,bundle,trusted_key) if scope=="full" else None
                    folder = recovery.backup(Path(dest).expanduser(), scope, progress)
                    with lock:
                        pending["bootloader"]=proof
                        state.update(archive=str(folder), message="Backup verified",
                            bootloader={k:v for k,v in proof.items() if k!="session"} if proof else None)
                except (ValueError, FlasherError, OSError) as e:
                    with lock:
                        state["message"] = str(e)
                finally:
                    with lock:
                        state["busy"] = False
            threading.Thread(target=run, daemon=True).start()
            return self.obj(202, {"started": True})

    return ThreadingHTTPServer(("127.0.0.1", port), Handler), token


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--no-browser", action="store_true")
    p.add_argument("--release-dir", type=Path, help="Directory containing signed release.json, release.sig and images")
    p.add_argument("--trusted-public-key", type=Path, help="Independently trusted raw 32-byte Ed25519 key")
    p.add_argument("--production", action="store_true", help="Exact independently enrolled production standard MD stock migration")
    p.add_argument("--enable-md-migration-candidate", action="store_true", help="Explicit isolated Linux standard MD qualification mode")
    p.add_argument("--enable-existing-md-update-candidate", action="store_true", help="Explicit isolated standard MD FIP update qualification mode")
    p.add_argument("--enable-lab-write", action="store_true", help="Lab-only system flash after explicit confirmation")
    args = p.parse_args()
    if not args.release_dir and not args.trusted_public_key:
        here=Path(__file__).resolve().parent
        if (here/"release/release.json").is_file() and (here/"release/release.sig").is_file():
            args.release_dir=here/"release"
            args.trusted_public_key=here/"release-keys/flasher-ed25519-public.raw"
    if bool(args.release_dir) != bool(args.trusted_public_key):
        p.error("Both release directory and independently trusted public key are required")
    key = args.trusted_public_key.read_bytes() if args.trusted_public_key else None
    server, _ = create_server(port=args.port, release_dir=args.release_dir, trusted_key=key, lab_write=args.enable_lab_write,md_candidate=args.enable_md_migration_candidate,existing_md_candidate=args.enable_existing_md_update_candidate,production=args.production)
    url = "http://127.0.0.1:%d/" % server.server_port
    print(url, flush=True)
    if not args.no_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
