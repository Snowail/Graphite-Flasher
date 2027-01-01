"""Structure-only review of the Nokia MD stock archive. Never emits flash images.

The ranges are logical export file offsets confirmed against the known MD stock
view. See the sources in STOCK-LAYOUT.md. This is deliberately NOT a raw NAND
mapping, identity/calibration validation, or a vendor certificate verifier.
"""
import json
import struct
import zipfile
import hashlib
from stock_archive import inspect_checked
from flasher import FlasherError

SLOT_LENGTH=0x2880000
STOCK_EXPORT=0x0eba0000
BL33=bytes.fromhex("d6d0eea7fcead54b97829934f234b6e4")
FILES=[
("bootloader",0,0x80000,"boot-and-mutable-env"),
("romfile",0x80000,0xc0000,"device-specific"),
("nsb_master",0xc0000,0x2940000,"system-candidate"),
("nsb_slave",0x2940000,0x51c0000,"system-candidate"),
("bosa",0x51c0000,0x5200000,"device-specific"),
("ri",0x5200000,0x5240000,"device-specific"),
("flag",0x5240000,0x5280000,"mutable"),
("flagback",0x5280000,0x52c0000,"mutable"),
("config",0x52c0000,0x5cc0000,"private-config"),
("data",0x5cc0000,0xdda0000,"private-data"),
("oopsfs",0xdda0000,0xe1a0000,"private-logs"),
("log",0xe1a0000,0xeba0000,"private-logs"),
]

def fip_view(data):
    if len(data)<96 or data[:4]!=bytes.fromhex("010064aa"):
        raise FlasherError("NSB does not contain a recognized FIP")
    rows={}
    cursor=16
    end=None
    for _ in range(32):
        if cursor+40>len(data):break
        uid,off,n,flags=struct.unpack_from("<16sQQQ",data,cursor)
        cursor+=40
        if uid==bytes(16):
            if n!=0 or off<cursor or off>len(data):raise FlasherError("Invalid FIP terminator")
            end=off;break
        if uid in rows or n<=0 or off+n>len(data):raise FlasherError("Invalid FIP directory")
        rows[uid]=(off,n)
    if end is None or BL33 not in rows:
        raise FlasherError("FIP directory incomplete")
    spans=sorted((off,off+n) for off,n in rows.values())
    if spans[0][0]<cursor or spans[-1][1]>end or any(a[1]>b[0] for a,b in zip(spans,spans[1:])):
        raise FlasherError("Overlapping FIP ranges")
    off,n=rows[BL33]
    matches=[]
    p=off
    while (p:=data.find(b"hsqs",p,off+n))!=-1:
        if p+96<=off+n:
            inode,ts,block,frag,ctype,lg,fl,ids,mj,mn,root,size=struct.unpack_from("<IIIIHHHHHHQQ",data,p+4)
            if mj==4 and mn==0 and 0<inode<10**7 and block in [1<<i for i in range(12,21)] and block==1<<lg and 96<=size<=off+n-p:
                matches.append({"offset_in_slot":p,"bytes":size,"inode_count":inode,"compression_id":ctype})
        p+=4
    if len(matches)!=1:raise FlasherError("Expected one well-formed SquashFS header within BL33")
    return {"fip_total_bytes":end,"fip_entries":len(rows),"rootfs":matches[0],
            "structure_valid":True,"vendor_authentication_verified":False,"contains_device_data_unknown":True}

def review(path):
    basic=inspect_checked(path)
    if basic["archive_bytes"]!=STOCK_EXPORT:raise FlasherError("Unexpected OEM logical export length")
    observed={row["name"]:(row["file_offset"],row["bytes"]) for row in basic["partitions"]}
    for name,start,end,_ in FILES:
        if name in ("bootloader","bosa","ri") and observed.get(name)!=(start,end-start):
            raise FlasherError("Independent board file does not match reviewed stock export")
    # Read only the two system ranges. Don't export or print private partitions.
    with zipfile.ZipFile(path) as z:
        row=next(x for x in z.infolist() if x.filename.rsplit("/",1)[-1]=="all.bin")
        with z.open(row) as f:
            f.seek(0xc0000)
            primary=f.read(SLOT_LENGTH)
            secondary=f.read(SLOT_LENGTH)
            if len(primary)!=SLOT_LENGTH or len(secondary)!=SLOT_LENGTH:
                raise FlasherError("Short NSB section")
    a,b=fip_view(primary),fip_view(secondary)
    return {"schema":"graphite-stock-layout-review-v1","logical_export_bytes":STOCK_EXPORT,
            "expected_chip_bytes":268435456,"unrepresented_bytes":268435456-STOCK_EXPORT,
            "offset_space":"oem-logical-file","physical_mapping_verified":False,
            "factory_reset_supported":False,"donor_restore_supported":False,
            "slots_identical":primary==secondary,
            "slot_views":[dict(name="nsb_master",**a),dict(name="nsb_slave",**b)],
            "ranges":[{"name":name,"file_offset":start,"bytes":end-start,"classification":kind,
                        "copy_to_other_device":False} for name,start,end,kind in FILES]}

if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("archive");a=p.parse_args()
    try:print(json.dumps(review(a.archive),indent=2))
    except (FlasherError,OSError,ValueError,zipfile.BadZipFile) as e:p.exit(1,str(e)+"\n")
