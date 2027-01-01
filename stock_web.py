"""Browser-native first-run stock Web management entrypoints.

The selected browser owns authentication. We never read its cookies, submit a
password, discover accounts or try alternative credentials. A model-specific
navigation target is available only after the owner confirms their admin session.
"""
import ipaddress
import socket
from flasher import FlasherError, PRIVATE

STANDARD_MD="nokia-md-mobile-standard"
GENERIC="other"

def begin(address,scheme,model,isolated):
    try: addr=ipaddress.IPv4Address(address)
    except (ValueError,TypeError): raise FlasherError("请填写光猫管理 IPv4 地址")
    if not any(addr in net for net in PRIVATE) or all(addr in (n.network_address,n.broadcast_address) for n in PRIVATE if addr in n):
        raise FlasherError("请使用直连光猫的私有管理地址")
    if scheme not in ("http","https") or model not in (STANDARD_MD,GENERIC) or isolated is not True:
        raise FlasherError("请确认机型与独立直连网络")
    url=scheme+"://"+str(addr)+"/"
    return {"address":str(addr),"scheme":scheme,"profile":model,"management_url":url,
            "stage":"web-login","admin_confirmed_by_owner":False,
            "adapter_status":"md-stock-5.4.55-lab-web-verified" if model==STANDARD_MD else "manual",
            "verified_device":False}

def management(state,admin_confirmed):
    if not isinstance(state,dict) or state.get("stage") not in ("web-login","existing-access","service-page","access-check"):
        raise FlasherError("请先打开原厂管理页面")
    if admin_confirmed is not True:
        raise FlasherError("请先在原厂网页使用已有的管理员账号登录")
    data=dict(state,stage="service-page",admin_confirmed_by_owner=True)
    # Confirmed in primary maintainers' MD install notes: the original admin
    # session opens the normal service-control page; no direct POST/enable
    # command and no firmware-specific form encryption are implemented here.
    # https://github.com/Ljzd-PRO/xg040g-openwrt-switch
    # https://github.com/Medvedolog/nokia-router-medveflasher/blob/main/docs/INSTRUCTION_EN.md
    url=state["management_url"]
    if state["profile"]==STANDARD_MD:
        url+="system.cgi?telnet"
    return data,url

def access_check(state,service,enabled_by_owner,connect=socket.create_connection):
    if (not isinstance(state,dict) or state.get("admin_confirmed_by_owner") is not True
            or enabled_by_owner is not True or service not in ("ssh","telnet")):
        raise FlasherError("请先在管理网页启用选定的本地维护服务")
    port={"ssh":22,"telnet":23}[service]
    reachable=False
    try:
        with connect((state["address"],port),timeout=3):
            reachable=True
    except OSError: pass
    return dict(state,stage="access-check",service=service,reachable=reachable)

def probe_existing(state,connect=socket.create_connection):
    """Check only TCP 22 and 23 on the selected, owner-confirmed direct device.

    A reachable service is not an authenticated login or model verification.
    """
    states={}
    for service,port in (("ssh",22),("telnet",23)):
        try:
            with connect((state["address"],port),timeout=2):states[service]=True
        except OSError: states[service]=False
    return dict(state,services=states,
                stage="existing-access" if any(states.values()) else "web-login",
                existing_terminal_authorized_by_owner=False)

def select_existing(state,service,authorized):
    if (not isinstance(state,dict) or authorized is not True or service not in ("ssh","telnet")
            or not state.get("services",{}).get(service)):
        raise FlasherError("请选择已开启且你有权限使用的维护服务")
    return dict(state,stage="access-check",service=service,reachable=True,existing_terminal_authorized_by_owner=True)
