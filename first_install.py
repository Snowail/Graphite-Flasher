"""Standard MD first-install state machine; production transport is not enrolled.

Only a capture produced in the current authenticated session is eligible for
automatic installation. The offline import/review path is intentionally separate.
The tested lab bootstrap binary has fixed donor hashes and is NOT reusable here.
"""
from dataclasses import dataclass,field
from pathlib import Path
import hashlib,json,secrets,os,time
from flasher import FlasherError,digest_file
from migration_diagnostic import failure_detail,message as diagnostic_message
from migration_plan import local_capture, BOARD, LAYOUT
from release_manifest import verify_release,verify_asset
from handoff_auto import VOLATILE,DURABLE,ProofPending

CANDIDATE_PROFILE="standard-md-handoff-ee6bc518"
DURABLE_PROFILE="standard-md-handoff-durable-v2"
# Separate durable enrollment awaits exact tested component hashes,
# generated bootstrap image SHA and recovery version.
DURABLE_QUALIFICATION_PINS={}
DURABLE_BOOTSTRAP_SHA=None
DURABLE_RECOVERY_VERSION=None
VOLATILE_BOOTSTRAP_SHA="ea20275cdc6ce86dcf166fc494a322a152e36984c932e316782de2528ae75276"
VOLATILE_RECOVERY_VERSION="ee6bc518"

FIP_PIN=("0ace00a06b83c70e69c75434d02403a2db1eef9634535e45fc5ab8e07291549b",372736)
QUALIFICATION_PINS={"fip":FIP_PIN,
    "migration-bootstrap":("6c96f1a332246a9327955215337473c9714eec001270e638b283dfd6acdae0bf",131072),
    "migration-helper":("fcc2f930dd71baa48bc01937f434fa6c8b863aef6d631259287aaba1efea09bd",470056)}
MATCH=dict(board=BOARD,soc="airoha,an7581",variant="standard",
           nand_bytes=268435456,page=2048,erase=131072,oob=128,
           bl2_offset=0,bl2_size=131072,ubi_offset=131072,ubi_size=268304384)
STAGES=(("stock-backup","原厂备份及同机验证"),
        ("bootstrap","安装 Graphite U-Boot"),
        ("recovery","识别新恢复模式"),
        ("ubi-rebuild","初始化 UBI"),
        ("fip","恢复引导程序"),
        ("bosa","恢复校准分区"),
        ("ri","恢复身份分区"),
        ("fit","安装系统固件"),
        ("boot","验证系统启动"),
        ("handoff","交接首次配置向导"))
KINDS=("migration-helper","migration-bootstrap","fip","sysupgrade-itb")
def require(test,msg):
    if not test: raise FlasherError(msg)

@dataclass(frozen=True)
class LiveCapture:
    folder: Path
    session_id: str
    manifest_hash: str
    transaction: str
    source: str

    @classmethod
    def from_active_capture(cls,folder,session_id,source):
        require(source in ("authorized-telnet-stock-session","authenticated-ssh-stock-session"),"必须直接采集当前设备")
        p=Path(folder).resolve(strict=True)
        raw=(p/"manifest.json").read_bytes();m=json.loads(raw)
        local_capture(p)
        require(m["source"]==source,"采集来源不匹配")
        return cls(p,session_id,hashlib.sha256(raw).hexdigest(),m["transaction_id"],source)

    def check(self,session_id):
        require(self.session_id==session_id,"设备连接已改变，请重新备份")
        require(digest_file(self.folder/"manifest.json")==self.manifest_hash,"采集清单已改变")
        return local_capture(self.folder)

def qualification_for(protocol):
    import re
    if protocol==VOLATILE:
        return QUALIFICATION_PINS,VOLATILE_BOOTSTRAP_SHA,VOLATILE_RECOVERY_VERSION
    require(protocol==DURABLE,"不支持的签名交接协议")
    pins=DURABLE_QUALIFICATION_PINS
    require(set(pins)=={"fip","migration-bootstrap","migration-helper"} and
            all(isinstance(p,tuple) and len(p)==2 and isinstance(p[0],str) and re.fullmatch(r"[0-9a-f]{64}",p[0])
                and type(p[1]) is int and p[1]>0 for p in pins.values()) and
            isinstance(DURABLE_BOOTSTRAP_SHA,str) and re.fullmatch(r"[0-9a-f]{64}",DURABLE_BOOTSTRAP_SHA) and
            isinstance(DURABLE_RECOVERY_VERSION,str) and re.fullmatch(r"[0-9a-f]{8,40}",DURABLE_RECOVERY_VERSION),
            "等待独立验证的持久交接 FIP、预加载器及迁移工具")
    return pins,DURABLE_BOOTSTRAP_SHA,DURABLE_RECOVERY_VERSION

def release_protocol(catalog):
    for protocol,profile in ((VOLATILE,CANDIDATE_PROFILE),(DURABLE,DURABLE_PROFILE)):
        if catalog.get("first_install")=={"layout":LAYOUT,"profile":profile,"enabled":True,"handoff":protocol}:
            return protocol
    raise FlasherError("发布清单未授权原厂迁移")

class ProductionAssets(dict):
    """Exact independently enrolled artifacts; native helper pins remain authoritative."""
    pass

def assets_for(bundle, trusted_key):
    require(bundle is not None and trusted_key is not None,"等待可验证签名的发布包")
    root,raw,sig,_=bundle
    catalog=verify_release(raw,sig,trusted_key)
    from production_enrollment import PROFILE, validate
    if isinstance(catalog.get("first_install"),dict) and catalog["first_install"].get("profile")==PROFILE:
        return ProductionAssets(validate(root,raw,sig,trusted_key))
    protocol=release_protocol(catalog)
    pins,_,_=qualification_for(protocol)
    out={}
    for kind in KINDS:
        candidates=[a for a in catalog["assets"] if a["kind"]==kind and a["match"]==MATCH]
        require(len(candidates)==1,"缺少标准 MD 的唯一签名组件："+kind)
        a=candidates[0]
        if kind in pins:require((a["sha256"],a["size"])==pins[kind],"组件与新交接候选不匹配："+kind)
        if kind=="sysupgrade-itb":require(a.get("first_install_handoff")==protocol and a["size"]<=64*1024**2,"签名 FIT 协议或回读容量不匹配")
        out[kind]=(a,verify_asset(a,root/a["filename"]))
    return out

def review(capture,bundle,key,adapter=None):
    status={k:("tested" if k!="handoff" else "pending") for k,_ in STAGES}
    status["stock-backup"]="complete" if capture else "pending"
    blocker=None
    if not capture: blocker="请在当前连接中完成原厂备份"
    else:
        try: assets=assets_for(bundle,key)
        except (FlasherError,OSError,ValueError): blocker="等待标准 MD 的正式签名迁移组件"
    protocol=assets["sysupgrade-itb"][0].get("first_install_handoff") if not blocker else None
    if not blocker and adapter is None: blocker="正式迁移执行通道尚未接入；实机实验流程已验证"
    return {"candidate":"标准 MD 持久交接实验候选" if protocol==DURABLE else "标准 MD 新交接实验候选",
            "proof_retry":False,"enabled":not blocker,
            "blocker":blocker,"stages":[{"id":k,"label":v,"status":status[k]} for k,v in STAGES]}

@dataclass
class PendingProof:
    adapter: object=field(repr=False)
    transaction: str=field(repr=False)
    journal: Path=field(repr=False)
    capture: LiveCapture=field(repr=False)
    parts: dict=field(repr=False)
    active: bool=True
    phase: str="proof-pending"

def pending_message(phase):
    return {
        "commit-pending":"持久记录尚未确认。保持供电，可继续只读核对；不会重复提交。",
        "committed-await-boot":"持久记录已完成完整回读校验，可以安全复位或启动；然后继续只读等待证明。",
        "proof-pending":"尚未收到新系统交接证明。可再次等待，不会重复刷写。",
    }[phase]

def pending_state(phase):
    return {"commit-pending":"handoff-commit-pending:read-only",
            "committed-await-boot":"handoff-committed-await-boot:read-only",
            "proof-pending":"handoff-proof-pending:read-only"}[phase]

def write_journal(journal,tx,state,failure=None):
    tmp=journal.with_suffix(".tmp")
    with tmp.open("x",encoding="utf-8") as f:
        row={"transaction":tx,"state":state,"time":time.time()}
        if failure is not None:row["failure"]=failure
        json.dump(row,f)
        f.flush();os.fsync(f.fileno())
    os.replace(tmp,journal)

def retry_pending_proof(pending,report):
    require(type(pending) is PendingProof and pending.active,"没有当前会话中的持久交接等待")
    # No saved journal can create the original live adapter/nomination.
    try:
        e=pending.adapter.retry_durable_proof()
        require(isinstance(e,dict) and e.get("board")==BOARD and e.get("board_data_readback_verified") is True,
                "新系统交接证明缺失或不匹配")
        h=pending.adapter.step("handoff",transaction=pending.transaction,boot=e,
                              capture=pending.capture,parts=pending.parts)
        require(isinstance(h,dict) and h.get("transaction")==pending.transaction and
                h.get("verified") is True and h.get("skipped") is not True,"持久交接验证失败")
        pending.active=False
        write_journal(pending.journal,pending.transaction,"handoff:complete");report("boot","complete");report("handoff","complete")
        return True
    except ProofPending as e:
        pending.phase=e.phase
        write_journal(pending.journal,pending.transaction,pending_state(pending.phase))
        report("proof-pending",pending_message(pending.phase))
        return False
    except BaseException as exc:
        pending.active=False
        detail=failure_detail(exc,"handoff","proof")
        try:write_journal(pending.journal,pending.transaction,"stopped:no-auto-retry",detail)
        except OSError:pass
        report("failure",detail);report("stopped",diagnostic_message(detail))
        raise

def execute(capture, session_id, bundle, key, adapter, confirmation, report):
    """One-shot transition controller; injected adapter is tested via fake only.

    Adapter must keep exclusive physical-link continuity, validate immutable
    stock geometry and read back actual fixed regions before and after bootstrap,
    prove recovery continuity, and return verified stage evidence. No endpoint
    or browser input can supply that evidence.
    """
    require(adapter is not None,"正式迁移执行通道尚未接入")
    require(confirmation=="FIRST INSTALL STANDARD MD","请确认首次安装")
    parts=capture.check(session_id)
    artifacts=assets_for(bundle,key)
    tx=capture.transaction
    current_stage="precheck"
    def phase(k, **kw):
        nonlocal current_stage
        current_stage=k
        report(k,"running")
        evidence=adapter.step(k,transaction=tx, **kw)
        require(isinstance(evidence,dict) and evidence.get("transaction")==tx
                and evidence.get("verified") is True,"阶段验证失败："+k)
        return evidence
    journal=capture.folder/("migration-"+tx+".json")
    # One-shot journal in the owner-local backup directory; never a resume token.
    with journal.open("x",encoding="utf-8") as f:json.dump({"transaction":tx,"state":"precheck"},f);f.flush();os.fsync(f.fileno())
    def record(state,failure=None):
        write_journal(journal,tx,state,failure)
    def note(k,state):
        record(k+":"+state);report(k,state)
    try:
        proof=phase("stock-backup",capture=capture,parts=parts,match=MATCH)
        require(proof.get("same_device") is True and proof.get("physical_geometry_verified") is True
                and proof.get("rollback_ready") is True,"同机分区布局或救援路径未验证")
        note("stock-backup","complete")
        record("bootstrap:started");phase("bootstrap",proof=proof,artifacts=artifacts);note("bootstrap","complete")
        rec=phase("recovery",proof=proof);note("recovery","complete")
        nonce=rec.get("session_id")
        require(isinstance(nonce,str) and len(nonce)==32 and all(c in "0123456789abcdef" for c in nonce),"恢复会话无效")
        record("ubi-rebuild:started");phase("ubi-rebuild",session=nonce);note("ubi-rebuild","complete")
        for role,kind in (("fip","fip"),("bosa",None),("ri",None),("fit","sysupgrade-itb")):
            current_stage=role
            if kind:
                a,p=artifacts[kind]; wanted=a["sha256"];size=a["size"]
            else:
                p=capture.folder/(role+".bin");wanted=parts[role]["sha256"];size=parts[role]["bytes"]
            require(p.stat().st_size==size and digest_file(p)==wanted,"写入文件已改变")
            record(role+":started");e=phase(role,session=nonce,path=p,size=size,sha256=wanted)
            require(e.get("logical_sha256")==wanted and e.get("logical_bytes")==size
                    and e.get("padding_verified") is True,"独立回读不匹配："+role)
            note(role,"complete")
        try:
            e=phase("boot",session=nonce,expected_board=BOARD,parts=parts)
        except ProofPending as e:
            require(artifacts["sysupgrade-itb"][0].get("first_install_handoff")==DURABLE and callable(getattr(adapter,"retry_durable_proof",None)),
                    "只有持久交接支持当前会话的只读等待")
            record(pending_state(e.phase))
            report("proof-pending",pending_message(e.phase))
            return PendingProof(adapter,tx,journal,capture,parts,phase=e.phase)
        require(e.get("board")==BOARD and e.get("board_data_readback_verified") is True,"系统启动或分区校验失败")
        note("boot","complete")
        h=phase("handoff",boot=e,capture=capture,parts=parts);note("handoff","skipped" if h.get("skipped") is True else "complete")
    except BaseException as exc:
        detail=failure_detail(exc,current_stage)
        try:record("stopped:no-auto-retry",detail)
        except OSError:pass
        report(current_stage,"failed");report("failure",detail);report("stopped",diagnostic_message(detail))
        raise
