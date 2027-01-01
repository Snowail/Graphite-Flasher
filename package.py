"""Build a reproducible source-preview ZIP with a read-only collector."""
import argparse, hashlib, zipfile
from pathlib import Path
BASE = Path(__file__).resolve().parent
def build(collector, out):
    names = ('.gitignore', 'EXISTING-OPENWRT.md', 'GUIDE.zh-CN.md', 'Graphite-Flasher.cmd', 'HANDOFF.md', 'LICENSE', 'NOTICE.md', 'PRODUCTION-RELEASE.md', 'README.md', 'STOCK-LAYOUT.md', 'bootstrap-src/.cargo/config.toml', 'bootstrap-src/Cargo.lock', 'bootstrap-src/Cargo.toml', 'bootstrap-src/LICENSE-GPL-2.0', 'bootstrap-src/Makefile', 'bootstrap-src/README.md', 'bootstrap-src/an758x_mtd_rw.c', 'bootstrap-src/src/bin/graphite-md-bootstrap.rs', 'bootstrap-src/src/display.rs', 'bootstrap-src/src/fip.rs', 'bootstrap-src/src/lib.rs', 'bootstrap-src/src/mtd.rs', 'bootstrap-src/src/ubi.rs', 'bootstrap-src/src/unlock.rs', 'collector/BUILD.md', 'collector/LICENSE-GPL-2.0', 'collector/source/.cargo/config.toml', 'collector/source/Cargo.lock', 'collector/source/Cargo.toml', 'collector/source/src/bin/graphite-stock-inspect.rs', 'collector/source/src/inventory.rs', 'embedded_ssh.py', 'launch.py', 'existing_openwrt.py', 'existing_release.py', 'first_install.py', 'flasher.py', 'handoff.py', 'handoff_auto.py', 'handoff_commit.py', 'md_transport.py', 'migration_diagnostic.py', 'migration_plan.py', 'package.py', 'production_enrollment.py', 'qa/mock_web_preview.py', 'qa/test_commit_browser.py', 'qa/test_durable_browser.py', 'qa/test_embedded_browser.py', 'qa/test_range_failure_browser.py', 'qa/verify_bootstrap_phy.py', 'release-keys/README.md', 'release-keys/flasher-ed25519-public.raw', 'release_manifest.py', 'requirements-release.txt', 'route_probe.py', 'start.command', 'stock_archive.py', 'stock_capture.py', 'stock_http.py', 'stock_layout_review.py', 'stock_telnet.py', 'stock_web.py', 'tests/test_embedded_ssh.py', 'tests/test_capture.py', 'tests/test_durable_handoff.py', 'tests/test_execute.py', 'tests/test_existing_openwrt.py', 'tests/test_existing_release.py', 'tests/test_export.py', 'tests/test_first_install.py', 'tests/test_flasher.py', 'tests/test_handoff.py', 'tests/test_handoff_auto.py', 'tests/test_md_auto_transport.py', 'tests/test_md_transport.py', 'tests/test_migration_plan.py', 'tests/test_prepare.py', 'tests/test_production_enrollment.py', 'tests/test_range_diagnostics.py', 'tests/test_release_manifest.py', 'tests/test_route_probe.py', 'tests/test_stock_force_reboot.py', 'tests/test_stock_http.py', 'tests/test_stock_layout.py', 'tests/test_stock_live_snapshot.py', 'tests/test_stock_web.py', 'tests/test_v1.py', 'tests/test_wizard.py', 'tests/test_wizard_prepare.py', 'upgrade_uboot.py', 'wizard.html', 'wizard.py')
    inputs = {n:(BASE/n).read_bytes() for n in names}
    binary = collector.read_bytes()
    if binary[:6] != b"\x7fELF\x02\x01" or binary[18:20] != b"\xb7\x00":
        raise ValueError("Expected AArch64 ELF read-only collector")
    if hashlib.sha256(binary).hexdigest() != "1f3dde899c6740e4ade084ee018cdd0d2a3a1bc88301a3d14ffd2a4276dbfef1":
        raise ValueError("Collector SHA256 differs from the exact staged collector")
    inputs["collector/graphite-stock-inspect"] = binary
    inputs["SHA256SUMS"] = "".join(hashlib.sha256(inputs[n]).hexdigest()+"  "+n+"\n" for n in sorted(inputs)).encode()
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for n, data in sorted(inputs.items()):
            entry = zipfile.ZipInfo(n, (2026,1,1,0,0,0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.create_system = 3
            entry.external_attr = (0o100755 if n in ("start.command","collector/graphite-stock-inspect") else 0o100644) << 16
            z.writestr(entry,data)
    with zipfile.ZipFile(out) as z:
        if z.testzip(): raise ValueError("ZIP verification failed")
    digest=hashlib.sha256(out.read_bytes()).hexdigest()
    out.with_suffix(out.suffix+".sha256").write_text(digest+"  "+out.name+"\n",encoding="ascii")
    return digest
if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--collector",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    args=p.parse_args()
    print(build(args.collector,args.out))
