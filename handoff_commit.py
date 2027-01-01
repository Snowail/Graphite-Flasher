"""Explicit durable-v2 persistence acknowledgment, never a queue ACK.

The immutable expected record digest binds the original session/layout, complete
nomination capsule, exact FIT/FIP sizes and hashes. Task IDs are RAM-only; a
restarted recovery can only provide read-only independently verified record
evidence (task_id=0), not authority to repeat a write or automatically boot.
"""
from copy import deepcopy
from dataclasses import dataclass,field
import hashlib
import re

from flasher import FlasherError
from handoff import HEX,TX
from handoff_auto import AutoNomination,DURABLE

CAPABILITY = "explicit-v1"
PERSIST = "first-install-handoff-persist"
BOOT = "first-install-handoff-boot-persisted"
BOARD = "nokia,xg-040g-md-ubi"


def require(ok,msg):
    if not ok:raise FlasherError(msg)


def record_digest(nomination):
    """Exact canonical U-Boot record checksum, no bearer returned."""
    require(type(nomination) is AutoNomination and nomination.protocol==DURABLE,
            "持久记录证据缺失")
    p=nomination.body
    require(p["operation"]==PERSIST,"不是显式持久提交请求")
    cap=p["handoff"].split(":")
    require(len(cap)==6 and tuple(map(len,cap))==(64,32,64,64,64,64),"交接记录字段异常")
    token,tx,bosa,bosa_full,ri,ri_full=cap
    prefix=("GRAPHITE-MD-HANDOFF-V2\n"
            f"layout={p['layout_id']}\nsession={p['session_id']}\n"
            f"token={token}\ntransaction={tx}\nbosa={bosa}\nbosa_full={bosa_full}\n"
            f"ri={ri}\nri_full={ri_full}\n"
            f"fit_bytes={p['fit_bytes']}\nfit={p['fit_sha256']}\n"
            f"fip_bytes={p['fip_bytes']}\nfip={p['fip_sha256']}\n").encode("ascii")
    return hashlib.sha256(prefix).hexdigest()


@dataclass(frozen=True)
class PersistPlan:
    session: str
    layout: str
    task: int
    record_sha256: str
    before: dict = field(repr=False,compare=False)


def common(status):
    require(type(status) is dict and status.get("api")==1 and status.get("board")==BOARD and
            isinstance(status.get("session_id"),str) and TX.fullmatch(status["session_id"]) and
            isinstance(status.get("layout_id"),str) and HEX.fullmatch(status["layout_id"]) and
            type(status.get("busy")) is bool and type(status.get("id")) is int and
            0<=status["id"]<=0xffffffff and type(status.get("code")) is int,
            "恢复提交状态异常")
    ack=status.get("handoff_commit")
    require(type(ack) is dict and set(ack)=={"state","task_id","origin_session","origin_layout","record_sha256"}
            and ack["state"] in ("none","queued","verifying","persisted","failed","unverified")
            and type(ack["task_id"]) is int and 0<=ack["task_id"]<=0xffffffff
            and all(isinstance(ack[k],str) for k in ("origin_session","origin_layout","record_sha256")),
            "持久提交状态缺失或异常")
    return ack


def before_submit(nomination,device,status):
    p=nomination.body
    ack=common(status)
    require(device.get("board")==BOARD and device.get("session_id")==p["session_id"] and
            device.get("layout_id")==p["layout_id"] and status["session_id"]==p["session_id"] and
            status["layout_id"]==p["layout_id"] and not status["busy"] and
            status["state"] in ("idle","done") and status["code"]==0 and
            status["id"]<0xffffffff and ack=={"state":"none","task_id":0,"origin_session":"",
                "origin_layout":"","record_sha256":""} and
            type(device.get("layout")) is dict and device["layout"].get("provisioning_state")=="empty",
            "恢复会话、任务或空交接卷已改变")
    return PersistPlan(p["session_id"],p["layout_id"],status["id"]+1,
                       record_digest(nomination),deepcopy(device["layout"]))


def origin(plan,ack):
    return (ack["origin_session"],ack["origin_layout"])==(plan.session,plan.layout)


def queue_ack(plan,status):
    """Strictly distinguish queue receipt from a later persistent commit."""
    ack=common(status)
    require(status["session_id"]==plan.session and status["layout_id"]==plan.layout and
            status["id"]==plan.task and status["state"]=="queued" and status["busy"] and status["code"]==0 and
            origin(plan,ack) and ack["task_id"]==plan.task and ack["state"]=="queued" and
            not ack["record_sha256"],"恢复队列确认异常，必须只读核对完成状态")
    return True


def classify(plan,status):
    """Return wait/current/recovered. Any nonmatching evidence stops."""
    ack=common(status)
    same=status["session_id"]==plan.session
    if same and status["id"]==plan.task-1 and ack=={"state":"none","task_id":0,
                                               "origin_session":"","origin_layout":"","record_sha256":""}:
        # Uncertain POST may not yet have been received. Never resubmit.
        require(status["layout_id"]==plan.layout and not status["busy"],
                "持久提交前恢复布局发生改变")
        return "wait"
    if not same:
        # A new recovery session cannot reuse the old RAM task ID. Only
        # independently validated persistent record evidence can survive.
        require(ack["state"]=="persisted" and ack["task_id"]==0 and
                origin(plan,ack) and ack["record_sha256"]==plan.record_sha256 and
                not status["busy"] and status["state"] in ("idle","done") and status["code"]==0,
                "恢复已重启且缺少匹配的持久记录；请人工检查，不再提交")
        return "recovered"
    require(status["id"]==plan.task and ack["task_id"]==plan.task and origin(plan,ack),
            "持久提交任务或原始恢复会话不匹配")
    if ack["state"] in ("queued","verifying"):
        require(status["state"] in ("queued","running") and status["busy"] and
                status["layout_id"]==plan.layout and status["code"]==0 and
                not ack["record_sha256"],"持久提交任务状态不一致")
        return "wait"
    require(ack["state"]=="persisted" and status["state"]=="done" and not status["busy"] and
            status["code"]==0 and ack["record_sha256"]==plan.record_sha256,
            "持久记录未完成独立回读或摘要不匹配；保持设备状态，不重复提交")
    return "current"


def verified_layout(plan,status,device,kind):
    require(kind in ("current","recovered") and type(device) is dict and
            device.get("board")==BOARD and device.get("session_id")==status["session_id"] and
            device.get("layout_id")==status["layout_id"] and type(device.get("layout")) is dict,
            "持久记录回读后的恢复布局变化")
    after=device["layout"]
    require(after.get("provisioning_state")=="blocked" and after.get("system_upgrade_ready") is False,
            "持久记录未处于受保护状态")
    if kind=="current":
        compare=deepcopy(plan.before)
        compare["provisioning_state"]="blocked"
        compare["system_upgrade_ready"]=False
        require(after==compare,"持久提交外的布局发生变化")
    else:
        # Reboot may create an overlay if Linux started before interruption;
        # U-Boot has independently revalidated the complete exact payload.
        # Still require nonchanging board geometry and fixed image/identity
        # declarations. No new writes or auto boot based on this evidence.
        for field_name in ("board","soc","variant","variant_known","supported","nand","bl2","board_data"):
            require(after.get(field_name)==plan.before.get(field_name),"重启后固定硬件布局变化")
        for v in ("fip","fit","ubootenv","ubootenv2"):
            require(after.get("volumes",{}).get(v)==plan.before.get("volumes",{}).get(v),
                    "重启后固定卷几何变化")
        for k in ("offset","size","attached","read_only","leb_size","bad_pebs"):
            require(after.get("ubi",{}).get(k)==plan.before.get("ubi",{}).get(k),"重启后 UBI 几何变化")
    return True


def boot_payload(plan,status):
    require(classify(plan,status)=="current" and status["id"]<0xffffffff,
            "仅在原始会话的已验证持久提交后允许一次自动启动")
    return {"operation":BOOT,"session_id":status["session_id"],"board":BOARD,
            "layout_id":status["layout_id"],"record_sha256":plan.record_sha256}
