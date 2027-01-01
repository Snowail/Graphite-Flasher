// SPDX-License-Identifier: GPL-2.0-only
// Standalone stock-side collector. No listener, module loading, flash
// writer, transfer of credentials, or writable device handles.
#[path = "../inventory.rs"]
mod inventory;
use std::{fs, io::{self, Read, Write}, path::Path};
use serde_json::{json, Value};

fn err(s:&str)->io::Error{io::Error::other(s)}
fn catalog(table:&Value)->io::Result<Vec<(u64,String,u64)>>{
    if table["stock_kernel_match"]!=true {return Err(err("Unsupported stock kernel"))}
    let rows=table["partitions"].as_array().ok_or(err("Missing partition inventory"))?;
    let mut result=Vec::new();
    for role in ["all","bootloader","bosa","ri"] {
        let matches:Vec<_>=rows.iter().filter(|r|{
            let n=r["name"].as_str().unwrap_or("").to_ascii_lowercase();
            n==role || (role=="all" && matches!(n.as_str(),"all_flash"|"allflash"))
        }).collect();
        if matches.len()!=1 {return Err(err("Missing or ambiguous Nokia export partition"))}
        let r=matches[0];
        let size=r["bytes"].as_u64().ok_or(err("Invalid partition size"))?;
        // Permit nonaligned kernel/rootfs views in the inventory, but not in
        // the four reviewed Nokia logical exports.
        if r["erase_bytes"].as_u64()!=Some(131072) || size%131072!=0 {
            return Err(err("Unrecognized export erase geometry"));
        }
        let expected_offset=match role {"all"|"bootloader"=>0,"bosa"=>0x51c0000,_=>0x5200000};
        if let Some(reported)=r["physical_offset"].as_u64(){
            if reported!=expected_offset {return Err(err("Unexpected stock view offset"))}
        }
        if match role {"all"=>size!=0x0eba0000,
                         "bootloader"=>size!=524288,_=>size!=262144}{return Err(err("Unrecognized export sizes"))}
        result.push((r["index"].as_u64().ok_or(err("Invalid partition index"))?,role.to_owned(),size))
    }
    Ok(result)
}

fn capture(proc:&Path,sys:&Path,dt:&Path,dev:&Path,mut out:impl Write)->io::Result<()>{
    let snap=||->io::Result<Value>{
        let i=inventory::collect(proc,sys,dt).map_err(|s|err(&s))?;
        serde_json::to_value(i).map_err(io::Error::other)
    };
    let inv=snap()?;
    let parts=catalog(&inv)?;
    let boot_id=||fs::read_to_string(proc.join("sys/kernel/random/boot_id"));
    let boot=boot_id()?;
    if boot.trim().len()!=36 {return Err(err("Missing live boot ID"))}
    let files:Vec<_>=parts.iter().map(|(_,r,s)|json!({"name":r,"bytes":s})).collect();
    let header=serde_json::to_vec(&json!({"schema":"graphite-oem-stream-v1","files":files,
                                          "physical_geometry_verified":false,"restore_allowed":false}))?;
    out.write_all(b"GSTORE1\n")?;
    out.write_all(&(header.len() as u32).to_be_bytes())?;
    out.write_all(&header)?;
    // Two independent full reads, compared by the host before committing.
    for _ in 0..2 {
        for (idx,_role,size) in &parts {
            let mut f=fs::File::open(dev.join(format!("mtd{idx}")))?.take(*size);
            if io::copy(&mut f,&mut out)?!=*size {return Err(err("Short MTD read"))}
        }
    }
    if snap()?!=inv || boot_id()?!=boot {return Err(err("Source session changed"))}
    out.write_all(b"END-GSTORE1\n")?;
    out.flush()
}

fn main()->Result<(),Box<dyn std::error::Error>>{
    let args:Vec<_>=std::env::args().skip(1).collect();
    if args==["--inspect"] { inventory::inspect()?; return Ok(()) }
    if args!=["--stream"] {return Err("Usage: graphite-stock-inspect --inspect | --stream (SSH to a backup file)".into())}
    use std::io::IsTerminal;
    if io::stdout().is_terminal(){return Err("Capture the backup with Graphite Flasher over authenticated SSH".into())}
    let d=Path::new("/sys/firmware/devicetree/base");
    capture(Path::new("/proc"),Path::new("/sys/class/mtd"),if d.is_dir(){d}else{Path::new("/proc/device-tree")},
            Path::new("/dev"),io::stdout().lock())?;
    Ok(())
}

#[cfg(test)]
mod tests{
 use super::*;
 #[test] fn ambiguous_or_wrong_profile_refused(){
   let mut i=json!({"stock_kernel_match":true,"partitions":[{"index":0,"name":"all","bytes":247070720,"erase_bytes":131072},{"index":1,"name":"bootloader","bytes":524288,"erase_bytes":131072},{"index":2,"name":"BOSA","bytes":262144,"erase_bytes":131072},{"index":3,"name":"ri","bytes":262144,"erase_bytes":131072}]});
   assert_eq!(catalog(&i).unwrap()[0].2,247070720);
   let row=i["partitions"][0].clone();i["partitions"].as_array_mut().unwrap().push(row);
   assert!(catalog(&i).is_err());
 }
}

#[cfg(test)]
mod integration {
    use super::*;
    #[test]
    fn stock_fixture_capture_is_identical_across_two_passes() {
        let base=std::env::temp_dir().join(format!("graphite-collector-{}",std::process::id()));
        fs::create_dir(&base).unwrap();
        let _guard = Dir(base.clone());
        let p=base.join("proc"); let dev=base.join("dev"); let sys=base.join("sys"); let dt=base.join("dt");
        fs::create_dir_all(p.join("sys/kernel/random")).unwrap();
        for d in [&dev,&sys,&dt] {fs::create_dir(d).unwrap()}
        fs::write(p.join("sys/kernel/osrelease"),"5.4.55\n").unwrap();
        fs::write(p.join("sys/kernel/random/boot_id"),"00000000-0000-0000-0000-000000000000\n").unwrap();
        let mut table=String::from("dev: size erasesize name\n");
        let mut contents=Vec::new();
        for (i,(name,size)) in [("all",0x0eba0000),("bootloader",524288),("bosa",262144),("ri",262144)].iter().enumerate(){
            table+=&format!("mtd{i}: {size:08x} 00020000 \"{name}\"\n");
            let mut file=fs::File::create(dev.join(format!("mtd{i}"))).unwrap();
            file.set_len(*size as u64).unwrap(); // sparse zeros, no NAND-like disk allocation
            file.write_all(&[(31+i) as u8]).unwrap();
            contents.push((*size as u64,(31+i) as u8));
        }
        table+="mtd4: 003af742 00020000 \"kernel_slave\"\n";
        fs::write(p.join("mtd"),table).unwrap();
        struct Verify{prefix:Vec<u8>,seen:u64,total:u64,expected:Vec<(u64,u8)>,footer:Vec<u8>}
        impl Write for Verify {
            fn write(&mut self,b:&[u8])->io::Result<usize>{
                // Capture header first; then compare all bytes of both reads streaming.
                let mut i=0;
                while self.prefix.len()<12 || (self.prefix.len()>=12 &&
                    self.prefix.len()<12+u32::from_be_bytes(self.prefix[8..12].try_into().unwrap()) as usize) {
                    if i==b.len(){return Ok(b.len())} self.prefix.push(b[i]);i+=1;
                }
                while i<b.len() && self.seen<self.total*2 {
                    let mut at=self.seen%self.total;let mut run=None;
                    for (len,val) in &self.expected {if at<*len{run=Some((*len,*val));break}at-=*len}
                    let (len,val)=run.unwrap();let n=(len-at).min((b.len()-i) as u64) as usize;
                    let first=if at==0{assert_eq!(b[i],val);1}else{0};
                    assert!(b[i+first..i+n].iter().all(|v|*v==0));
                    self.seen+=n as u64;i+=n;
                }
                self.footer.extend_from_slice(&b[i..]);Ok(b.len())
            }
            fn flush(&mut self)->io::Result<()> {Ok(())}
        }
        let total=contents.iter().map(|(n,_)|*n).sum();
        let mut out=Verify{prefix:Vec::new(),seen:0,total,expected:contents,footer:Vec::new()};
        capture(&p,&sys,&dt,&dev,&mut out).unwrap();
        assert_eq!(&out.prefix[..8],b"GSTORE1\n");assert_eq!(out.seen,total*2);
        assert_eq!(&out.footer,b"END-GSTORE1\n");
        fs::write(dev.join("mtd2"),b"cut").unwrap();assert!(capture(&p,&sys,&dt,&dev,io::sink()).is_err());
    }
    struct Dir(std::path::PathBuf);impl Drop for Dir {fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
}
