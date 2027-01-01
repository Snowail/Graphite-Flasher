"""Only whitelisted public diagnostic fields. Never serialize remote output."""
import http.client
import socket
from urllib.error import HTTPError,URLError
from flasher import FlasherError

STAGE_NAMES={"precheck":"安装预检","stock-backup":"原厂备份","bootstrap":"引导迁移",
    "recovery":"恢复程序","ubi-rebuild":"UBI 初始化","fip":"FIP 引导",
    "bosa":"BOSA 校准","ri":"RI 身份","fit":"FIT 系统","boot":"启动","handoff":"交接"}
OPERATIONS={"stage":"阶段验证","precheck":"预检","readback":"独立回读",
    "backup-request":"建立只读回读任务","range-status":"核对回读任务状态",
    "range-read":"下载回读范围","readback-verify":"校验回读内容",
    "layout-check":"核对布局","upload":"上传","write-task":"写入任务",
    "force-reboot":"原厂重启","helper-write":"原厂引导写入","proof":"交接证明"}
CATEGORIES={"http-status":"HTTP 响应错误","timeout":"请求超时","transport":"连接中断",
    "short-read":"响应长度不足","response-header":"响应头不匹配","protocol":"恢复响应格式异常",
    "validation":"验证条件不匹配","unexpected":"未识别错误","task-changed":"回读任务已改变",
    "session-changed":"恢复会话或布局已改变","download-expired":"原回读任务已过期或释放",
    "download-busy":"原回读连接尚未释放","server-read-error":"设备报告读取失败",
    "server-task-error":"设备任务返回非零状态",
    "retry-exhausted":"相同只读范围重试次数用尽","content-mismatch":"实际回读内容与预期不一致",
    "padding-mismatch":"回读填充字节非 FF","size-mismatch":"回读长度与卷几何不匹配",
    "recovery-wait-timeout":"引导写入和同步已验证，但 10 分钟内未识别到新恢复程序"}
NUMERIC={"task_id","offset","expected_bytes","actual_bytes","http_status","attempt"}
TARGETS={"bl2","fip","bosa","ri","fit"}

def report_detail(stage, operation, category, **fields):
    # No arbitrary text, paths, source IPs, identities, bearer, digests or
    # exception messages are ever part of the public channel/journal.
    out={"stage":stage if stage in STAGE_NAMES else "precheck",
         "operation":operation if operation in OPERATIONS else "stage",
         "category":category if category in CATEGORIES else "unexpected"}
    for k in NUMERIC:
        v=fields.get(k)
        if type(v) is int and 0<=v<=2**64-1:
            if k!="http_status" or 100<=v<=599:out[k]=v
    code=fields.get("server_code")
    if type(code) is int and -(2**31)<=code<2**31:out["server_code"]=code
    if fields.get("target") in TARGETS:out["target"]=fields["target"]
    if fields.get("prior_category") in CATEGORIES:out["prior_category"]=fields["prior_category"]
    if type(fields.get("write_task_completed")) is bool:out["write_task_completed"]=fields["write_task_completed"]
    return out

def message(detail):
    stage=STAGE_NAMES[detail["stage"]];op=OPERATIONS[detail["operation"]];cat=CATEGORIES[detail["category"]]
    extra=[]
    if "target" in detail:extra.append("目标 "+detail["target"].upper())
    if "task_id" in detail:extra.append("任务 "+str(detail["task_id"]))
    if "offset" in detail:extra.append("偏移 "+str(detail["offset"])+" B")
    if "expected_bytes" in detail:extra.append("预期 "+str(detail["expected_bytes"])+" B")
    if "actual_bytes" in detail:extra.append("收到 "+str(detail["actual_bytes"])+" B")
    if "http_status" in detail:extra.append("HTTP "+str(detail["http_status"]))
    if "server_code" in detail:extra.append("设备返回 "+str(detail["server_code"]))
    if "attempt" in detail:extra.append("尝试 "+str(detail["attempt"]))
    if "prior_category" in detail:extra.append("此前 "+CATEGORIES[detail["prior_category"]])
    suffix=("（"+"；".join(extra)+"）") if extra else ""
    result=stage+" / "+op+"："+cat+suffix+"。"
    if detail.get("write_task_completed") is True:
        if detail["operation"] in ("readback","backup-request","range-status","range-read","readback-verify"):
            result+="设备已返回写入任务完成，独立回读未通过。"
        elif detail["operation"]=="force-reboot":
            result+="引导写入回读已通过，重启步骤未完成。"
        else:result+="设备已返回写入任务完成，后续核对未通过。"
    if detail["category"]=="recovery-wait-timeout":
        return result+"保留同一 LAN1 网线，检查专用网卡地址及设备启动；当前助手已停止，不要重新开始安装。"
    return result+"保持设备状态，不会重复刷写。"

class MigrationFailure(FlasherError):
    def __init__(self,stage,operation,category,**fields):
        self.detail=report_detail(stage,operation,category,**fields)
        super().__init__(message(self.detail))
    def with_context(self,stage,operation=None,**extra):
        d=dict(self.detail);cat=d.pop("category");d.pop("stage");op=d.pop("operation")
        d.update(extra)
        return MigrationFailure(stage,operation or op,cat,**d)

def error_category(exc):
    if isinstance(exc,HTTPError):return "http-status",{"http_status":exc.code}
    if isinstance(exc,http.client.IncompleteRead):return "short-read",{"actual_bytes":len(exc.partial)}
    if isinstance(exc,(socket.timeout,TimeoutError)):return "timeout",{}
    if isinstance(exc,URLError):
        return ("timeout" if isinstance(exc.reason,(socket.timeout,TimeoutError)) else "transport"),{}
    if isinstance(exc,(ConnectionError,OSError,http.client.HTTPException)):return "transport",{}
    if isinstance(exc,(ValueError,TypeError,KeyError)):return "protocol",{}
    if isinstance(exc,FlasherError):return "validation",{}
    return "unexpected",{}

def failure_detail(exc,stage="precheck",operation="stage",**context):
    if isinstance(exc,MigrationFailure):
        d=dict(exc.detail);category=d.pop("category");d.pop("stage");op=d.pop("operation")
        d.update(context)
        return report_detail(stage,op,category,**d)
    category,fields=error_category(exc);fields.update(context)
    return report_detail(stage,operation,category,**fields)
