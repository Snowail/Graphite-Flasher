// SPDX-License-Identifier: GPL-2.0-only
// Standard Nokia MD migration candidate; exact verified artifacts and same-current-unit capture only.
#[path="../mtd.rs"] mod mtd;
#[path="../unlock.rs"] mod unlock;
use an758x_stock2ubi::{fip,ubi};
use serde::Deserialize;
use serde_json::json;
use std::{fs,io::{Read,Write},path::Path,env};
const ERASE:usize=0x20000; const PAGE:usize=0x800; const SPAN:u64=0x0eba0000; const SEQ:u32=0x47524150;
const FIRST_SHA:&str="6c96f1a332246a9327955215337473c9714eec001270e638b283dfd6acdae0bf";
// Each exact qualification uses a separate static binary. No feature can
// silently accept another FIP or geometry, and old signed binaries remain
// byte-pinned by their own releases.
#[cfg(any(all(feature="durable-v2",any(feature="durable-explicit-v1",feature="durable-lan1-final",feature="durable-lan1-bootstrap-raw")),
          all(feature="durable-explicit-v1",any(feature="durable-lan1-final",feature="durable-lan1-bootstrap-raw")),
          all(feature="durable-lan1-final",feature="durable-lan1-bootstrap-raw")))]
compile_error!("Choose exactly one durable bootstrap profile");
#[cfg(not(any(feature="durable-v2",feature="durable-explicit-v1",feature="durable-lan1-final",feature="durable-lan1-bootstrap-raw")))]
const PROFILE:(&str,usize,usize,&str)=("0ace00a06b83c70e69c75434d02403a2db1eef9634535e45fc5ab8e07291549b",
    372736,3,"ea20275cdc6ce86dcf166fc494a322a152e36984c932e316782de2528ae75276");
#[cfg(all(feature="durable-v2",not(any(feature="durable-explicit-v1",feature="durable-lan1-final",feature="durable-lan1-bootstrap-raw"))))]
const PROFILE:(&str,usize,usize,&str)=("2d1b7c9bcf64ea9e1d063adc96e2bebe1c4177b44006fb6622e0a9cbdd9c6e3e",
    375808,3,"a683a4f52a1f3dda6917c2f3bc61d90f5f7258c0579bdbe2373b5db9626cc963");
#[cfg(all(feature="durable-explicit-v1",not(any(feature="durable-lan1-final",feature="durable-lan1-bootstrap-raw"))))]
const PROFILE:(&str,usize,usize,&str)=("3bfbc1430c7481dc96285052941a57f81167c8abe546729627f8107c59c767e7",
    528384,5,"36a78d788ce5a6af29db3e4c69f06728f054cc8148c06f91c60bcd5405df68e1");
#[cfg(all(feature="durable-lan1-final",not(feature="durable-lan1-bootstrap-raw")))]
const PROFILE:(&str,usize,usize,&str)=("bca1704e083721e6d5be0adcd28fe34d19513748709a1f364f5d6f4d42bff2c0",
    528384,5,"00a15952c255ab2437ec104e69ce45919c01f76d71c11347d5c77454808b485b");
#[cfg(feature="durable-lan1-bootstrap-raw")]
const PROFILE:(&str,usize,usize,&str)=("eacccaba9e365dc453a5dc159c9d98f65bd660c2fe9cf001c375d605592e3202",
    529408,5,"3b338c4a5e99cefcffa0f2ab8631737a37cd07be151f0214d30c057d7e63b050");
const FIP_SHA:&str=PROFILE.0;
const FIP_BYTES:usize=PROFILE.1;
const FIP_PEBS:usize=PROFILE.2;
const BOOTSTRAP_SHA:&str=PROFILE.3;
const TOTAL_PEBS:usize=FIP_PEBS+3;
const CONFIRM:&str="STANDARD-MD-STOCK-BOOTSTRAP-BL2-LAST";
const GEOMETRY:&[(u32,&str,u64,u64)]=&[
 (0,"bootloader",524288,0),(1,"romfile",262144,524288),
 (2,"kernel",3864354,786432),(3,"rootfs",30081024,4651040),
 (4,"kernel_slave",4718592,43253760),(5,"rootfs_slave",37748736,47972352),
 (6,"bosa",262144,85721088),(7,"ri",262144,85983232),(8,"flag",262144,86245376),
 (9,"flagback",262144,86507520),(10,"config",10485760,86769664),(11,"data",135135232,97255424),
 (12,"oopsfs",4194304,232390656),(13,"log",10485760,236584960),(14,"nsb_master",42467328,786432),
 (15,"nsb_slave",42467328,43253760),(16,"all_flash",247070720,0)];
// Standard SHA-256 (FIPS 180-4); no runtime external executable or dependency.
fn sha256(data:&[u8])->String {
 const K:[u32;64]=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
 let mut h:[u32;8]=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
 let mut padded=data.to_vec();padded.push(0x80);while padded.len()%64!=56 {padded.push(0);}padded.extend_from_slice(&((data.len() as u64)*8).to_be_bytes());
 for chunk in padded.chunks_exact(64) {let mut w=[0u32;64];for i in 0..16{w[i]=u32::from_be_bytes(chunk[i*4..i*4+4].try_into().unwrap());}for i in 16..64{let s0=w[i-15].rotate_right(7)^w[i-15].rotate_right(18)^(w[i-15]>>3);let s1=w[i-2].rotate_right(17)^w[i-2].rotate_right(19)^(w[i-2]>>10);w[i]=w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);}
  let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut j]=h;
  for i in 0..64{let s1=e.rotate_right(6)^e.rotate_right(11)^e.rotate_right(25);let ch=(e&f)^(!e&g);let t1=j.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);let s0=a.rotate_right(2)^a.rotate_right(13)^a.rotate_right(22);let maj=(a&b)^(a&c)^(b&c);let t2=s0.wrapping_add(maj);j=g;g=f;f=e;e=d.wrapping_add(t1);d=c;c=b;b=a;a=t1.wrapping_add(t2);}
  for (x,v) in h.iter_mut().zip([a,b,c,d,e,f,g,j]){*x=x.wrapping_add(v);}}
 h.iter().map(|x|format!("{x:08x}")).collect::<Vec<_>>().join("")
}
fn ioerr<E:std::fmt::Display>(e:E)->String{e.to_string()}
fn require(ok:bool,msg:&str)->Result<(),String>{if ok{Ok(())}else{Err(msg.into())}}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.as_bytes().iter().all(|x|x.is_ascii_digit()||(*x>=b'a'&&*x<=b'f'))}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt{schema:String,mode:String,capture_id:String,source_whole_bytes:u64,source_whole_sha256:String,source_bootloader_sha256:String,source_bosa_sha256:String,source_ri_sha256:String,source_fixed_two_pass_verified:bool,source_whole_snapshot_verification:String,same_current_stock:bool,firstblock_sha256:String,fip_sha256:String,bootstrap_sha256:String}
fn artifacts(first_path:&str,fip_path:&str)->Result<(Vec<u8>,Vec<u8>,ubi::BootstrapInfo),String>{
 let first=fs::read(first_path).map_err(ioerr)?;let fip_image=fs::read(fip_path).map_err(ioerr)?;
 require(first.len()==ERASE&&sha256(&first)==FIRST_SHA,"Firstblock not exact previously hardware-proven standard MD BL2")?;
 require(fip_image.len()==FIP_BYTES&&sha256(&fip_image)==FIP_SHA,"FIP not exact enrolled Graphite MD candidate")?;
 fip::prepare_first_block(&first,&first,ERASE)?;fip::validate_bl31_uboot(&fip_image)?;
 let bootstrap=ubi::build_bootstrap(&fip_image,ubi::Geometry{erase_size:ERASE,page_size:PAGE},SEQ)?;
 require(bootstrap.fip_pebs==FIP_PEBS&&bootstrap.total_pebs==TOTAL_PEBS&&
         bootstrap.image.len()==TOTAL_PEBS*ERASE&&sha256(&bootstrap.image)==BOOTSTRAP_SHA,
         "Unexpected dedicated bootstrap geometry or digest")?;
 Ok((first,fip_image,bootstrap))
}
fn validate_receipt(r:&Receipt,boot:&ubi::BootstrapInfo)->Result<(),String>{
 require(r.schema=="graphite-md-live-bootstrap-v1"&&r.mode=="isolated-current-stock-standard-md"&&r.same_current_stock,"Wrong scope; same live stock capture required")?;
 require(hex(&r.capture_id,32)&&r.source_whole_bytes==SPAN&&r.source_fixed_two_pass_verified&&matches!(r.source_whole_snapshot_verification.as_str(),"two-reads-identical"|"live-snapshot-nonatomic-transport-verified"),"No verified fixed board-data and complete current-stock snapshot")?;
 for h in [&r.source_whole_sha256,&r.source_bootloader_sha256,&r.source_bosa_sha256,&r.source_ri_sha256,&r.bootstrap_sha256]{require(hex(h,64),"Malformed receipt hash")?;}
 require(r.firstblock_sha256==FIRST_SHA&&r.fip_sha256==FIP_SHA&&r.bootstrap_sha256==sha256(&boot.image),"Receipt artifacts mismatch")
}
fn sys_num(i:u32,name:&str)->Result<u64,String>{let s=fs::read_to_string(format!("/sys/class/mtd/mtd{i}/{name}")).map_err(ioerr)?;let x=s.trim();if let Some(h)=x.strip_prefix("0x"){u64::from_str_radix(h,16).map_err(ioerr)}else{x.parse().map_err(ioerr)}}
fn read_raw(i:u32,n:usize)->Result<Vec<u8>,String>{let mut f=fs::File::open(format!("/dev/mtd{i}ro")).or_else(|_|fs::File::open(format!("/dev/mtd{i}"))).map_err(ioerr)?;let mut b=vec![0;n];f.read_exact(&mut b).map_err(ioerr)?;Ok(b)}
fn source_immutable(r:&Receipt)->Result<(),String>{
 for (i,n,h,name) in [(0,524288,&r.source_bootloader_sha256,"bootloader"),(6,262144,&r.source_bosa_sha256,"bosa"),(7,262144,&r.source_ri_sha256,"ri")]{require(sha256(&read_raw(i,n)?)==*h&&sha256(&read_raw(i,n)?)==*h,&format!("Current-stock {name} differs from authorized live capture"))?;} Ok(())
}
fn source_board_data(r:&Receipt)->Result<(),String>{for (i,h) in [(6,&r.source_bosa_sha256),(7,&r.source_ri_sha256)]{require(sha256(&read_raw(i,262144)?)==*h,"Board data changed during bootstrap")?;}Ok(())}
fn validate_device()->Result<mtd::Partition,String>{
 require(unsafe{libc::geteuid()}==0,"Authorized stock UID 0 required")?;
 require(fs::read_to_string("/proc/sys/kernel/osrelease").map_err(ioerr)?.trim()=="5.4.55","Expected exact stock kernel 5.4.55")?;
 let parts=mtd::discover_partitions().map_err(ioerr)?;require(parts.len()==GEOMETRY.len(),"Stock MTD count mismatch")?;
 for (p,(idx,name,size,off)) in parts.iter().zip(GEOMETRY){require(p.index==*idx&&p.name==*name&&p.size==*size&&p.erase_size==ERASE as u64&&p.offset==Some(*off),&format!("Stock MTD geometry mismatch at mtd{idx}"))?;require(sys_num(*idx,"bad_blocks")?==0,"Known-bad block found; migration stops")?;}
 require(sys_num(16,"writesize")?==PAGE as u64,"NAND page geometry mismatch")?;
 Ok(parts[16].clone())
}
fn execute(r:&Receipt,first:&[u8],boot:&ubi::BootstrapInfo,receipt_sha:&str)->Result<(),String>{
 // Exact live capture and geometry before invoking upstream unlock. No Web listener.
 let all=validate_device()?;source_immutable(r)?;
 require(unsafe{libc::mlockall(libc::MCL_CURRENT)}==0,"Cannot lock current process memory; no write")?;
 unlock::load()?;
 let dev=mtd::MtdDevice::open(all).map_err(ioerr)?;
 require(dev.erase_size==ERASE as u64&&dev.write_size==PAGE as u64,"MTD ioctl geometry differs")?;
 // Only the single known all_flash parent, no overlapping alias selection or bad-block relocation.
 for offset in (0..SPAN).step_by(ERASE){require(!dev.is_bad(offset).map_err(ioerr)?,"Unqualified bad block, no write")?;}
 source_immutable(r)?;
 for (i,expected) in boot.image.chunks_exact(ERASE).enumerate(){let offset=((i+1)*ERASE) as u64;
  println!("BOOTSTRAP_WRITE_STARTED physical=0x{offset:x}");std::io::stdout().flush().map_err(ioerr)?;
  dev.write_eraseblock(offset,expected).map_err(ioerr)?;require(!dev.is_bad(offset).map_err(ioerr)?,"Bad block during bootstrap, STOP, BL2 untouched")?;
  println!("BOOTSTRAP_READBACK_PASS physical=0x{offset:x}");}
 // Repeat raw verification; original board data far beyond staged extent stays unchanged.
 let mut actual=vec![0u8;boot.image.len()];dev.read_exact_at(ERASE as u64,&mut actual).map_err(ioerr)?;
 require(actual==boot.image,"Bootstrap full readback mismatch; BL2 untouched")?;source_board_data(r)?;
 require(!dev.is_bad(0).map_err(ioerr)?,"BL2 bad block; STOP")?;
 println!("BL2_LAST_WRITE_STARTED");std::io::stdout().flush().map_err(ioerr)?;
 dev.write_eraseblock(0,first).map_err(ioerr)?;let mut final_first=vec![0u8;ERASE];dev.read_exact_at(0,&mut final_first).map_err(ioerr)?;
 require(final_first==first,"BL2 second readback mismatch; stop in independent recovery path")?;source_board_data(r)?;unsafe{libc::sync()};
 println!("{}",json!({"schema":"graphite-md-live-bootstrap-result-v1","capture_id":r.capture_id,"source_receipt_sha256":receipt_sha,"state":"bootstrap-and-bl2-readback-verified-no-reboot","firstblock_sha256":FIRST_SHA,"fip_sha256":FIP_SHA,"bootstrap_sha256":sha256(&actual),"verified_board_data_unchanged":true,"same_current_stock":true,"original_identity_verified":false}));
 Ok(())
}
fn run()->Result<(),String>{let a:Vec<String>=env::args().skip(1).collect();match a.first().map(String::as_str){
 Some("--plan") if a.len()==4=>{let (_,_,b)=artifacts(&a[1],&a[2])?;fs::write(&a[3],&b.image).map_err(ioerr)?;println!("{}",json!({"bootstrap_sha256":sha256(&b.image),"bootstrap_bytes":b.image.len(),"total_pebs":b.total_pebs,"fip_pebs":b.fip_pebs,"physical_start":ERASE,"physical_end":ERASE+b.image.len(),"firstblock_sha256":FIRST_SHA,"fip_sha256":FIP_SHA,"writes_enabled":false}));Ok(())},
 Some("--execute") if a.len()==6=>{require(a[5]==CONFIRM,"Explicit same-unit migration confirmation required")?;let bytes=fs::read(Path::new(&a[1])).map_err(ioerr)?;require(hex(&a[2],64)&&sha256(&bytes)==a[2],"Host-authorized receipt digest mismatch")?;let r:Receipt=serde_json::from_slice(&bytes).map_err(ioerr)?;let (first,_,boot)=artifacts(&a[3],&a[4])?;validate_receipt(&r,&boot)?;execute(&r,&first,&boot,&a[2])},
 _=>Err("Usage: --plan FIRSTBLOCK FIP BOOTSTRAP_OUT | --execute RECEIPT RECEIPT_SHA FIRSTBLOCK FIP STANDARD-MD-STOCK-BOOTSTRAP-BL2-LAST".into())}}
fn main(){if let Err(e)=run(){eprintln!("STOP: {e}; do not retry or reset blindly");std::process::exit(1);}}
#[cfg(test)] mod tests{use super::*;#[test]fn sha_vectors(){assert_eq!(sha256(b""),"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");assert_eq!(sha256(b"abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");assert_eq!(sha256(&vec![b'a';1_000_000]),"cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");}#[test]fn no_unaligned_mtd_writes(){assert_eq!(GEOMETRY[16],(16,"all_flash",SPAN,0));assert_eq!(GEOMETRY[6].2,0x40000);assert_eq!(TOTAL_PEBS,FIP_PEBS+3);assert!(ERASE+TOTAL_PEBS*ERASE < GEOMETRY[6].3 as usize);}}