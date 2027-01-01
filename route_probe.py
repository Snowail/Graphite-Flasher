"""Read-only isolated-interface selection and per-destination source binding.

Commands inspect the OS routing table only: no sockets, packets, or edits.
"""
import argparse,ipaddress,json,platform,re,subprocess
from flasher import FlasherError
STAGES=("192.168.0.1","10.0.0.1")
def require(ok,msg):
    if not ok:raise FlasherError(msg)
def ipv4(value):
    try:return str(ipaddress.IPv4Address(value))
    except (ValueError,TypeError) as e:raise FlasherError("无效 IPv4 地址") from e
def direct_prefix(prefix,target,source):
    try:
        n=ipaddress.IPv4Network(prefix,strict=False)
        # source may be on another assigned subnet than a /32 direct host route;
        # in that case OS already selected the local interface/source.
        return n.prefixlen>0 and ipaddress.IPv4Address(target) in n
    except (ValueError,TypeError):return False
def run(args):
    try:return subprocess.check_output(args,timeout=8,stderr=subprocess.DEVNULL).decode("utf-8","strict")
    except (OSError,subprocess.SubprocessError,UnicodeError) as e:raise FlasherError("无法读取平台网络路由") from e
def rows(value):
    return value if isinstance(value,list) else [value] if isinstance(value,dict) else []
def windows(address,runner=run,*,allow_default=False):
    # Canonical IPv4 parser above makes this constant PowerShell template safe.
    # Force UTF-8 JSON instead of default console locale encoding.
    script="""[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$ErrorActionPreference='Stop'
$r=@(Find-NetRoute -RemoteIPAddress '%s')
$route=@($r|Where-Object {$null -ne $_.DestinationPrefix})
$ip=@($r|Where-Object {$null -ne $_.IPAddress})
if($route.Count -ne 1 -or $ip.Count -ne 1){throw 'route selection not unique'}
$i=[uint32]$route[0].InterfaceIndex
$d=@(Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $i -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
$a=@(Get-NetAdapter -InterfaceIndex $i -ErrorAction Stop)
$ips=@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress ([string]$ip[0].IPAddress) -ErrorAction Stop)
[pscustomobject]@{index=$i;source=[string]$ip[0].IPAddress;ip_index=[uint32]$ip[0].InterfaceIndex;prefix=[string]$route[0].DestinationPrefix;next_hop=[string]$route[0].NextHop;defaults=$d.Count;adapter_count=$a.Count;status=[string]$a[0].Status;hardware=[bool]$a[0].HardwareInterface;source_count=$ips.Count;address_state=[string]$ips[0].AddressState}|ConvertTo-Json -Compress
"""%address
    x=json.loads(runner(["powershell.exe","-NoLogo","-NoProfile","-NonInteractive","-Command",script]))
    require(type(x.get("index")) is int and x["index"]>0 and x.get("ip_index")==x["index"] and x.get("adapter_count")==1 and x.get("hardware") is True and x.get("status")=="Up","目标未经过启用的独立物理网卡")
    require((allow_default or x.get("defaults")==0) and x.get("next_hop")=="0.0.0.0" and direct_prefix(x.get("prefix"),address,x.get("source")),"目标网卡存在默认网关或间接路由")
    require(x.get("source_count")==1 and x.get("address_state")=="Preferred","源地址重复、不可用或尚未就绪")
    return ("windows:"+str(x["index"]),ipv4(x["source"]))
def linux(address,runner=run,*,allow_default=False):
    def ip(*args):return json.loads(runner(["ip","-4","-j",*args]))
    r=ip("route","get",address)
    require(len(r)==1 and r[0].get("dev") not in (None,"lo") and not r[0].get("gateway") and r[0].get("prefsrc"),"目标不是直接连接的光猫")
    dev=r[0]["dev"];source=ipv4(r[0]["prefsrc"])
    require(allow_default or not any(p.get("dst")=="default" for p in ip("route","show","table","all","dev",dev)),"目标网卡存在默认路由")
    # Linux routing can select a locally assigned address on a different
    # interface. Require source ownership by the selected interface only.
    matches=[v.get("ifname") for v in ip("addr","show") for i in v.get("addr_info",[]) if i.get("local")==source]
    require(matches==[dev],"源地址重复或不属于选定网卡")
    return ("linux:"+dev,source)
def macos(address,runner=run,*,allow_default=False):
    x=runner(["/sbin/route","-n","get","-inet",address])
    def field(key):
        found=re.findall(r"(?m)^\s*"+re.escape(key)+r":\s*(\S+)\s*$",x)
        require(len(found)==1,"无法唯一识别 macOS 路由");return found[0]
    dev=field("interface");flags=field("flags")
    require(re.fullmatch(r"en[0-9]+",dev) and "GATEWAY" not in flags.split(",") and "GATEWAY" not in flags,"目标未经过直接连接的以太网接口")
    table=runner(["/usr/sbin/netstat","-rn","-f","inet"])
    # Netstat layout includes destination/gateway/flags/netif (and optional expire).
    for line in table.splitlines():
        cols=line.split()
        require(allow_default or not (len(cols)>=4 and cols[0] in ("default","0.0.0.0/0") and cols[3]==dev),"目标网卡存在默认路由")
    iface=runner(["/sbin/ifconfig",dev])
    require(re.search(r"(?m)^\s*status:\s*active\s*$",iface),"选定网卡未连接")
    # On-link addresses must be reachable from a unique interface-owned source
    # subnet. A /32 route on a differently addressed subnet is not yet qualified.
    candidates=[]
    for src,mask in re.findall(r"(?m)^\s*inet\s+(\S+)\s+netmask\s+(0x[0-9a-fA-F]+)",iface):
        try:n=ipaddress.IPv4Network((src,str(ipaddress.IPv4Address(int(mask,16)))),strict=False)
        except (ValueError,TypeError):continue
        if ipaddress.IPv4Address(address) in n:candidates.append(src)
    require(len(candidates)==1,"目标需有唯一、直接连接的源 IPv4 子网")
    source=ipv4(candidates[0])
    all_if=runner(["/sbin/ifconfig","-a"])
    require(len(re.findall(r"(?m)^\s*inet\s+"+re.escape(source)+r"\s+",all_if))==1,"源地址重复")
    return ("macos:"+dev,source)
def route(address,system=None,runner=run,*,allow_default=False):
    address=ipv4(address);system=system or platform.system()
    f={"Windows":windows,"Linux":linux,"Darwin":macos}.get(system)
    require(f is not None,"该平台尚未支持专网路由识别")
    dev,source=f(address,runner,allow_default=allow_default)
    require(address!=source,"目标地址与本地源地址冲突")
    return dev,source
def probe(stock,system=None,runner=run):
    routes={addr:route(addr,system,runner) for addr in dict.fromkeys((ipv4(stock),*STAGES))}
    devs={r[0] for r in routes.values()}
    require(len(devs)==1,"原厂、恢复和新系统地址没有经过同一专用网卡")
    return {"interface":next(iter(devs)),"sources":{a:r[1] for a,r in routes.items()},"read_only":True}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--stock",required=True);a=p.parse_args()
    try:print(json.dumps(probe(a.stock),ensure_ascii=False))
    except (FlasherError,ValueError,KeyError) as e:print(str(e));raise SystemExit(2)
