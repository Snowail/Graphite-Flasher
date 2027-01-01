// SPDX-License-Identifier: GPL-2.0-only
//! Read-only inventory, independent of the MTD unlock and flash code.
use serde::Serialize;
use std::{fs, path::Path};

#[derive(Debug, Serialize)]
pub struct Entry {
    index: u32,
    name: String,
    bytes: u64,
    erase_bytes: u64,
    physical_offset: Option<u64>,
    page_bytes: Option<u64>,
    oob_bytes: Option<u64>,
    bad_blocks: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct Inventory {
    protocol: u32,
    kernel: String,
    model: Option<String>,
    compatible: Vec<String>,
    writes_enabled: bool,
    stock_kernel_match: bool,
    partitions: Vec<Entry>,
}

fn read_num(path: &Path) -> Option<u64> {
    let value = fs::read_to_string(path).ok()?;
    value.trim().strip_prefix("0x")
        .and_then(|v| u64::from_str_radix(v,16).ok())
        .or_else(|| value.trim().parse().ok())
}

fn dt_strings(path: &Path) -> Vec<String> {
    fs::read(path).ok().map(|v| {
        v.split(|c| *c == 0)
            .filter(|s| !s.is_empty() && s.len() < 160)
            .filter_map(|s| std::str::from_utf8(s).ok())
            .map(str::to_owned).take(16).collect()
    }).unwrap_or_default()
}

pub fn collect(proc: &Path, mtd: &Path, dt: &Path) -> Result<Inventory,String> {
    let kernel=fs::read_to_string(proc.join("sys/kernel/osrelease"))
        .map_err(|_| "Kernel release unavailable")?.trim().to_owned();
    let table=fs::read_to_string(proc.join("mtd")).map_err(|_| "MTD table unavailable")?;
    let mut entries=Vec::new();
    for line in table.lines().skip(1) {
        let (label, rest)=line.split_once(':').ok_or("Malformed MTD entry")?;
        let index=label.strip_prefix("mtd").and_then(|x| x.parse().ok()).ok_or("Invalid MTD index")?;
        if entries.iter().any(|x: &Entry| x.index==index) { return Err("Duplicate MTD index".into()); }
        let mut fields=rest.split_whitespace();
        let bytes=fields.next().and_then(|x|u64::from_str_radix(x,16).ok()).ok_or("Invalid MTD size")?;
        let erase_bytes=fields.next().and_then(|x|u64::from_str_radix(x,16).ok()).ok_or("Invalid MTD erase size")?;
        let name=fields.collect::<Vec<_>>().join(" ").trim_matches('"').to_owned();
        if bytes==0 || erase_bytes==0 || name.is_empty() || name.len()>80 {
            return Err("Invalid MTD geometry or name".into());
        }
        let p=mtd.join(format!("mtd{index}"));
        // Stock kernels expose image-length views such as kernel_slave that
        // need not occupy an integral eraseblock. Read-only inventory retains
        // them; only a selected export is checked for required alignment.
        if read_num(&p.join("size")).is_some_and(|v| v!=bytes) ||
            read_num(&p.join("erasesize")).is_some_and(|v| v!=erase_bytes) {
            return Err("MTD proc/sysfs geometry mismatch".into());
        }
        entries.push(Entry{index,name,bytes,erase_bytes,physical_offset:read_num(&p.join("offset")),
                           page_bytes:read_num(&p.join("writesize")),oob_bytes:read_num(&p.join("oobsize")),
                           bad_blocks:read_num(&p.join("bad_blocks"))});
        if entries.len()>128 { return Err("Too many MTD partitions".into()); }
    }
    if entries.is_empty() { return Err("No MTD partitions".into()); }
    entries.sort_by_key(|x|x.index);
    let model=dt_strings(&dt.join("model")).into_iter().next();
    let compatible=dt_strings(&dt.join("compatible"));
    Ok(Inventory{protocol:1,stock_kernel_match:kernel=="5.4.55",kernel,model,compatible,
                 writes_enabled:false,partitions:entries})
}

pub fn inspect() -> Result<(),String> {
    let dt=Path::new("/sys/firmware/devicetree/base");
    let dt=if dt.is_dir(){dt}else{Path::new("/proc/device-tree")};
    let data=collect(Path::new("/proc"),Path::new("/sys/class/mtd"),dt)?;
    println!("{}",serde_json::to_string(&data).map_err(|e|e.to_string())?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_invented_physical_offset() {
        let base=std::env::temp_dir().join(format!("graphite-stock-inventory-{}",std::process::id()));
        fs::create_dir(&base).unwrap();
        let result=(||{
            fs::create_dir_all(base.join("proc/sys/kernel")).unwrap();
            fs::create_dir_all(base.join("mtd/mtd0")).unwrap();
            fs::create_dir_all(base.join("dt")).unwrap();
            fs::write(base.join("proc/sys/kernel/osrelease"),"5.4.55\n").unwrap();
            fs::write(base.join("proc/mtd"),"dev: size erasesize name\nmtd0: 10000000 00020000 \"all_flash\"\n").unwrap();
            fs::write(base.join("dt/compatible"),b"nokia,test\0airoha,an7581\0").unwrap();
            let v=collect(&base.join("proc"),&base.join("mtd"),&base.join("dt")).unwrap();
            assert!(v.stock_kernel_match);
            assert!(!v.writes_enabled);
            assert!(v.partitions[0].physical_offset.is_none());
            assert_eq!(v.partitions[0].bytes,268435456);
            fs::write(base.join("mtd/mtd0/offset"),"0x0\n").unwrap();
            let v=collect(&base.join("proc"),&base.join("mtd"),&base.join("dt")).unwrap();
            assert_eq!(v.partitions[0].physical_offset,Some(0));
        })();
        fs::remove_dir_all(&base).unwrap();
        result
    }
}
