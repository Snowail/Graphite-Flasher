#!/usr/bin/env python3
"""Graphite Flasher core: recovery discovery and verified local backup.

The CLI provides read-only discovery and verified backups. System-upgrade lab
execution is separately gated in the wizard; no factory-rebuild API is provided.
"""
import argparse
import datetime as dt
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
import urllib.error
import urllib.request
import uuid

SCHEMA = 1
MAX_JSON = 1024 * 1024
MAX_IMAGE = 4 * 1024 ** 3
CHUNK = 1024 * 1024
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
PRIVATE = tuple(ipaddress.ip_network(x) for x in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


class FlasherError(RuntimeError):
    pass


class ProtocolUnavailable(FlasherError):
    pass


def safe_name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value) or ".." in value:
        raise FlasherError("Unexpected storage target name")
    return value


def positive_int(value, upper=MAX_IMAGE):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= upper:
        raise FlasherError("Unexpected image size")
    return value


def digest_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, url):
        raise FlasherError("Recovery endpoint redirected")


class Transport:
    def __init__(self, address):
        try:
            addr = ipaddress.IPv4Address(address)
        except ValueError as e:
            raise FlasherError("Enter the device IPv4 address, not a URL or hostname") from e
        if not any(addr in net for net in PRIVATE):
            raise FlasherError("Recovery is limited to a directly connected private IPv4 network")
        self.address = str(addr)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(self, path, payload=None, limit=MAX_JSON):
        if not path.startswith("/api/") or "://" in path:
            raise FlasherError("Invalid API path")
        binary = isinstance(payload, bytes)
        if binary and path != "/api/upload":
            raise FlasherError("Binary upload only permitted to RAM image buffer")
        data = payload if binary else (None if payload is None else json.dumps(payload, separators=(",", ":")).encode())
        req = urllib.request.Request("http://" + self.address + path, data=data,
                                     headers={"Content-Type": "application/octet-stream" if binary else "application/json",
                                              "Cache-Control": "no-store"})
        try:
            # A complete FIT POST is one bounded RAM transfer.  The socket
            # send timeout must cover the transfer, not just a small JSON call.
            timeout = max(120, len(data) // (256 * 1024)) if binary else 15
            with self.opener.open(req, timeout=timeout) as response:
                if response.status != 200:
                    raise FlasherError("Unexpected recovery status")
                raw = response.read(limit + 1)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise ProtocolUnavailable("Recovery endpoint unavailable") from e
            raise FlasherError("Recovery HTTP error %d" % e.code) from e
        except (OSError, urllib.error.URLError) as e:
            raise FlasherError("Recovery connection failed") from e
        if len(raw) > limit:
            raise FlasherError("Oversized recovery response")
        return raw


@dataclass(frozen=True)
class UpgradePlan:
    summary: dict
    request: dict
    archive: Path
    image_size: int


class RecoveryClient:
    def __init__(self, address, transport=None):
        self.transport = transport or Transport(address)

    def obj(self, path, payload=None):
        try:
            value = json.loads(self.transport.request(path, payload))
        except (UnicodeError, ValueError) as e:
            raise FlasherError("Not a recognized U-Boot recovery API") from e
        if not isinstance(value, dict) or value.get("error"):
            raise FlasherError("Recovery API rejected request")
        return value

    def inspect(self):
        try:
            caps = self.obj("/api/v1/capabilities")
        except ProtocolUnavailable:
            return self.inspect_legacy()
        if (caps.get("api") != 1 or caps.get("backup") != "physical-main-no-oob" or
                type(caps.get("backup_segment_max")) is not int or
                not CHUNK <= caps["backup_segment_max"] <= 4 * CHUNK):
            raise FlasherError("Unsupported Graphite recovery protocol")
        d = self.obj("/api/v1/device")
        layout = self.obj("/api/v1/layout")
        preflight = self.obj("/api/v1/preflight")
        common = {k: d.get(k) for k in ("session_id", "board", "layout_id")}
        if (not isinstance(common["session_id"], str) or
                not re.fullmatch("[0-9a-f]{32}", common["session_id"]) or
                not isinstance(common["layout_id"], str) or not DIGEST.fullmatch(common["layout_id"]) or
                not isinstance(common["board"], str) or len(common["board"]) > 160 or
                not common["board"] or not all(x.get("api") == 1 and
                all(x.get(k) == v for k, v in common.items()) for x in (d, layout, preflight))):
            raise FlasherError("Device session or layout changed")
        body = layout.get("layout")
        if not isinstance(body, dict) or body.get("board") != common["board"]:
            raise FlasherError("Invalid Graphite layout")
        nand = body.get("nand")
        if not isinstance(nand, dict) or nand.get("format") != "physical-main-no-oob":
            raise FlasherError("Unsupported NAND backup format")
        flash = positive_int(nand.get("bytes"))
        board_data = []
        if not isinstance(body.get("board_data"), list):
            raise FlasherError("Missing board-data layout")
        for row in body["board_data"]:
            if not isinstance(row, dict):
                raise FlasherError("Invalid board-data layout")
            board_data.append({"name":safe_name(row.get("name")),
                               "size":positive_int(row.get("declared_size"))})
        if not isinstance(d.get("model"), str) or not isinstance(d.get("version"), str):
            raise FlasherError("Missing Graphite device information")
        return {"model": d["model"], "version": d["version"], "flash_bytes": flash,
                "board_data": board_data, "whole_flash": {"kind":"mtd","name":"physical-nand","size":flash,"whole":True},
                "storage": [], "protocol":"graphite-v1", "v1":common,
                "backup_supported":preflight.get("backup_supported") is True,
                "system_upgrade_ready":preflight.get("system_upgrade_ready") is True and
                    (body.get("provisioning_state") in ("empty","absent") or
                    (body.get("provisioning_state") is None and caps.get("first_install_handoff")!="durable-v2")),
                "capabilities":caps, "layout":body}

    def inspect_legacy(self):
        d = self.obj("/api/device")
        if not isinstance(d.get("model"), str) or not d["model"] or len(d["model"]) > 160:
            raise FlasherError("Missing device model")
        if not isinstance(d.get("version"), str) or "U-Boot" not in d["version"]:
            raise FlasherError("Unrecognized bootloader")
        flash = positive_int(d.get("flash_bytes"))
        board = d.get("board_data")
        if not isinstance(board, list) or not board:
            raise FlasherError("Board-data catalog missing")
        entries = self.obj("/api/storage").get("targets")
        if not isinstance(entries, list) or not entries or len(entries) > 128:
            raise FlasherError("Invalid storage catalog")
        catalog = {}
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("kind") not in ("mtd", "ubi"):
                raise FlasherError("Invalid storage type")
            ident = (entry["kind"], safe_name(entry.get("name")))
            # Empty UBI volumes are legitimate, but contain nothing to back up.
            val = entry.get("size")
            if type(val) is not int or not 0 <= val <= MAX_IMAGE:
                raise FlasherError("Invalid storage size")
            if ident in catalog:
                raise FlasherError("Duplicate storage target")
            catalog[ident] = {"kind": ident[0], "name": ident[1],
                              "size": val, "whole": entry.get("whole") is True}
        critical = []
        for entry in board:
            if not isinstance(entry, dict):
                raise FlasherError("Invalid board-data entry")
            ident = (entry.get("kind"), safe_name(entry.get("target")))
            expected = positive_int(entry.get("size"))
            if ident not in catalog or not catalog[ident]["size"]:
                raise FlasherError("Board-data target not readable; cannot back it up")
            if ident in [tuple((x["kind"], x["name"])) for x in critical]:
                raise FlasherError("Duplicate board-data target")
            critical.append(dict(catalog[ident], declared_size=expected))
        whole = [v for v in catalog.values() if v["kind"] == "mtd" and v["whole"]]
        if len(whole) != 1 or whole[0]["size"] != flash:
            raise FlasherError("Physical NAND geometry is ambiguous")
        return {"model": d["model"], "version": d["version"], "flash_bytes": flash,
                "board_data": critical, "whole_flash": whole[0],
                "storage": list(catalog.values()), "protocol": "legacy-recovery-read-only"}

    def backup_target(self, target, path, progress=None):
        size = positive_int(target["size"])
        state = self.obj("/api/task")
        if state.get("busy") is not False:
            raise FlasherError("Device is busy; wait before starting backup")
        started = self.obj("/api/task", {"operation": "backup",
                                       "kind": target["kind"], "target": target["name"],
                                       "size": 0, "offset": 0})
        task = started.get("id")
        if type(task) is not int or task < 0:
            raise FlasherError("Missing task identifier")
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            state = self.obj("/api/task")
            if state.get("id") != task:
                raise FlasherError("Recovery task changed")
            if state.get("state") == "done" and state.get("code") != 0:
                raise FlasherError("Backup request failed")
            if state.get("download_id") == task and state.get("download_size") == size:
                if state.get("code") != 0:
                    raise FlasherError("Backup request failed")
                break
            if state.get("state") == "done":
                raise FlasherError("Device backup size differs from catalog")
            time.sleep(0.4)
        else:
            raise FlasherError("Backup task timed out")
        h = hashlib.sha256()
        with path.open("xb") as dest:
            for offset in range(0, size, CHUNK):
                length = min(CHUNK, size - offset)
                raw = self.transport.request("/api/download/%d/%d/%d" %
                                             (task, offset, length), limit=length)
                if len(raw) != length:
                    raise FlasherError("Incomplete backup segment")
                dest.write(raw)
                h.update(raw)
                if progress:
                    progress(target["name"], offset + length, size)
            dest.flush()
            os.fsync(dest.fileno())
        if path.stat().st_size != size or digest_file(path) != h.hexdigest():
            raise FlasherError("Local backup readback did not match")
        return h.hexdigest()

    def backup_v1(self, device, path, progress=None):
        if not device["backup_supported"]:
            raise FlasherError("Verified backup is unavailable for this layout")
        common = device["v1"]
        size = device["flash_bytes"]
        def status():
            value = self.obj("/api/v1/status")
            if any(value.get(k) != v for k,v in common.items()):
                raise FlasherError("Device session or layout changed")
            return value
        if status().get("busy") is not False:
            raise FlasherError("Recovery device busy")
        started = self.obj("/api/v1/task", dict(common, operation="backup"))
        task = started.get("id")
        if type(task) is not int or task <= 0:
            raise FlasherError("Missing Graphite backup task ID")
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            st = status()
            if st.get("id") != task:
                raise FlasherError("Recovery task changed")
            if st.get("state") == "done":
                if st.get("code") != 0 or st.get("download_id") != task or st.get("download_size") != size:
                    raise FlasherError("Graphite backup preparation failed")
                break
            time.sleep(.4)
        else:
            raise FlasherError("Backup preparation timed out")
        h = hashlib.sha256()
        # Negotiate the largest bounded segment offered by U-Boot.  This
        # cuts TCP connection churn during a complete NAND backup (64 rather
        # than 256 requests on a 256 MiB device).  Never replay an uncertain
        # segment: the device receipt hashes a single ordered stream.
        segment = device["capabilities"]["backup_segment_max"]
        with path.open("xb") as dest:
            for offset in range(0,size,segment):
                length = min(segment,size-offset)
                raw = self.transport.request("/api/v1/download/%d/%d/%d" % (task,offset,length),limit=length)
                if len(raw) != length:
                    raise FlasherError("Incomplete Graphite backup segment")
                dest.write(raw)
                h.update(raw)
                if progress:
                    progress("physical-nand",offset+length,size)
            dest.flush()
            os.fsync(dest.fileno())
        digest=h.hexdigest()
        if path.stat().st_size!=size or digest_file(path)!=digest:
            raise FlasherError("Local backup readback did not match")
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            st=status()
            if st.get("id")!=task:
                raise FlasherError("Backup receipt replaced")
            if st.get("busy") is False:
                break
            time.sleep(.2)
        else:
            raise FlasherError("Backup receipt timed out")
        if (st.get("backup_id") != task or st.get("backup_size") != size or
                st.get("backup_streamed") != size or st.get("backup_sha256") != digest or
                st.get("code") != 0):
            raise FlasherError("U-Boot backup receipt does not match local file")
        return dict(common,backup_id=task,backup_size=size,backup_sha256=digest)

    def prepare_upgrade(self, archive, image, catalog, signature, trusted_key, confirmed_variant=None):
        """Verified, non-writing RAM upload and system-upgrade preflight only."""
        return self.prepare_upgrade_plan(archive, image, catalog, signature, trusted_key,
                                         confirmed_variant).summary

    def prepare_upgrade_plan(self, archive, image, catalog, signature, trusted_key, confirmed_variant=None):
        """Internal single-session review. The execution token stays local."""
        from release_manifest import verify_release, select_asset, verify_asset
        saved = verify_backup(archive)
        dev = self.inspect()
        if dev["protocol"] != "graphite-v1" or not dev["system_upgrade_ready"]:
            raise FlasherError("Existing layout is not ready for system upgrade")
        common = dev["v1"]
        rec = saved.get("receipt")
        if not isinstance(rec, dict) or any(rec.get(k) != v for k,v in common.items()):
            raise FlasherError("Backup must be from the current recovery session")
        manifest = verify_release(catalog, signature, trusted_key)
        asset = select_asset(manifest, dev, "sysupgrade-itb", confirmed_variant)
        if asset["match"]["variant"] != "standard":
            raise FlasherError("This protocol accepts only standard system firmware")
        if asset["size"] > 128 * CHUNK:
            raise FlasherError("System image exceeds local preparation limit")
        path = verify_asset(asset, image)
        raw = path.read_bytes()
        if len(raw) != asset["size"] or hashlib.sha256(raw).hexdigest() != asset["sha256"]:
            raise FlasherError("Firmware changed after verification")
        def checked_status():
            value = self.obj("/api/v1/status")
            if any(value.get(k) != v for k,v in common.items()):
                raise FlasherError("Device session or layout changed")
            if (value.get("busy") is not False or value.get("backup_id") != rec["backup_id"] or
                value.get("backup_sha256") != rec["backup_sha256"] or
                value.get("backup_size") != rec["backup_size"]):
                raise FlasherError("Current recovery backup receipt is not valid")
            return value
        checked_status()
        upload = self.obj("/api/upload", raw)
        ident = upload.get("upload_id")
        st = checked_status()
        if (type(ident) is not int or ident <= 0 or st.get("upload_id") != ident or
            st.get("upload_size") != len(raw) or st.get("upload_sha256") != asset["sha256"]):
            raise FlasherError("RAM upload digest or ID does not match signed firmware")
        request = dict(common, operation="system-upgrade",
            backup_id=rec["backup_id"], backup_sha256=rec["backup_sha256"], backup_saved=1,
            acknowledge="erase-rootfs-data", upload_id=ident, upload_sha256=asset["sha256"],
            target_variant="standard")
        review = self.obj("/api/v1/preflight", request)
        token = review.get("preflight_id")
        if (type(token) is not int or token <= 0 or
            any(review.get(k) != v for k,v in common.items())):
            raise FlasherError("System upgrade preflight did not return a valid review")
        summary = {"ready":True,"operation":"preflight-only","release":manifest["release"],
                "image":asset["filename"],"sha256":asset["sha256"],"writes_performed":False,
                "note":"An actual upgrade would erase rootfs_data; no flash task was submitted."}
        return UpgradePlan(summary,dict(request,preflight_id=token),Path(archive),len(raw))

    def execute_upgrade(self, plan, confirmation, progress=None):
        """Consume a reviewed plan exactly once; never retry an uncertain write."""
        if not isinstance(plan, UpgradePlan) or confirmation != "ERASE SETTINGS":
            raise FlasherError("Explicit erase-settings confirmation required")
        req = plan.request
        common = {k:req[k] for k in ("session_id","board","layout_id")}
        if self.inspect().get("v1") != common:
            raise FlasherError("Device session or layout changed before execution")
        saved=verify_backup(plan.archive)
        rec=saved.get("receipt") or {}
        if (any(rec.get(k)!=v for k,v in common.items()) or
                rec.get("backup_id")!=req["backup_id"] or
                rec.get("backup_sha256")!=req["backup_sha256"]):
            raise FlasherError("Backup receipt changed before execution")
        def status():
            st=self.obj("/api/v1/status")
            if any(st.get(k)!=v for k,v in common.items()):
                raise FlasherError("Recovery session changed")
            return st
        st=status()
        if (st.get("busy") is not False or st.get("backup_id")!=req["backup_id"] or
                st.get("backup_sha256")!=req["backup_sha256"] or st.get("backup_size")!=rec["backup_size"] or
                st.get("upload_id")!=req["upload_id"] or st.get("upload_size")!=plan.image_size or
                st.get("upload_sha256")!=req["upload_sha256"] or st.get("preflight_id")!=req["preflight_id"]):
            raise FlasherError("Preflight expired or recovery data changed")
        previous=st.get("id")
        if (type(previous) is not int or not 0 < previous < 0xffffffff or
                previous != req["backup_id"]):
            raise FlasherError("Unexpected last recovery task")
        # Graphite v1 queues the next task as previous task_id + 1.
        # On the real MD, synchronous NAND operations can temporarily
        # stop HTTP responses, and successful FIT replacement changes layout_id.
        task=previous+1
        try:
            started=self.obj("/api/v1/task",req)  # the ONLY execution POST
            if started.get("id")!=task:
                return {"state":"uncertain","message":"Unexpected upgrade task ID"}
        except (FlasherError,OSError):
            # A missing reply is not proof of failure. Reconcile by GET only.
            pass
        deadline=time.monotonic()+600
        while time.monotonic()<deadline:
            try:
                st=self.obj("/api/v1/status")
            except (FlasherError,OSError):
                if progress:
                    progress("waiting-recovery","running")
                time.sleep(1)
                continue
            if (st.get("session_id")!=common["session_id"] or st.get("board")!=common["board"] or
                st.get("id") not in (previous,task)):
                return {"state":"uncertain","message":"Recovery session or task changed"}
            if st.get("id")==previous:
                # The task may still be queued, or the request may not have arrived.
                if progress:
                    progress("waiting-recovery","running")
                time.sleep(1)
                continue
            if (st.get("upload_id")!=req["upload_id"] or st.get("upload_size")!=plan.image_size or
                    st.get("upload_sha256")!=req["upload_sha256"] or st.get("preflight_id")!=0):
                return {"state":"uncertain","message":"Recovery task receipt changed"}
            terminal=st.get("state")=="done" and st.get("busy") is False
            if not terminal and st.get("layout_id")!=common["layout_id"]:
                return {"state":"uncertain","message":"Unexpected layout change during flash"}
            if progress:
                progress(st.get("phase",""),st.get("state",""))
            if terminal:
                if not isinstance(st.get("layout_id"),str) or not DIGEST.fullmatch(st["layout_id"]):
                    return {"state":"uncertain","message":"Invalid final layout"}
                if type(st.get("code")) is not int:
                    return {"state":"uncertain","message":"Missing final task result"}
                if st["code"]!=0:
                    return {"state":"failed","task":task,"code":st["code"],"phase":st.get("phase")}
                return {"state":"complete","task":task,"code":0,"sha256":req["upload_sha256"]}
            time.sleep(.4)
        return {"state":"uncertain","message":"Upgrade status timed out; keep recovery powered on"}

    def sidecar_targets(self, device):
        if device["capabilities"].get("board_backup") != "catalog-v1":
            return []
        if device["v1"]["board"] != "nokia,xg-040g-md-ubi":
            raise FlasherError("Unsupported protected data layout")
        legacy = self.inspect_legacy()
        if any(device[k] != legacy[k] for k in ("model","version","flash_bytes")):
            raise FlasherError("Recovery identity changed during inspection")
        records = device["layout"]["board_data"]
        if sorted(r["name"] for r in records) != ["bosa","ri"]:
            raise FlasherError("Ambiguous protected partition layout")
        expected = {r["name"]: r for r in records}
        result = legacy["board_data"]
        if sorted(t["name"] for t in result) != ["bosa","ri"]:
            raise FlasherError("Missing protected partition")
        for t in result:
            r = expected[t["name"]]
            actual = r.get("actual")
            if (t["kind"] != "ubi" or not isinstance(actual, dict)
                    or actual.get("type") != r.get("declared_type") or r.get("declared_type") != "dynamic"
                    or any(actual.get(k) is not False for k in ("corrupted","update_marker","updating"))
                    or r["declared_size"] != 262144 or t["declared_size"] != r["declared_size"]
                    or t["size"] != actual.get("used_bytes") or not 262144 <= t["size"] <= 1048576):
                raise FlasherError("Protected partition catalog disagrees with live UBI volume")
        return result

    def backup(self, dest, scope="full", progress=None):
        device = self.inspect()
        v1 = device["protocol"] == "graphite-v1"
        if v1:
            if scope != "full":
                raise FlasherError("Graphite v1 requires a complete physical backup")
            targets = self.sidecar_targets(device) + [device["whole_flash"]]
        else:
            targets = device["board_data"][:]
            if scope == "full":
                targets.insert(0, device["whole_flash"])
            elif scope != "board":
                raise FlasherError("Unknown backup scope")
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        if shutil.disk_usage(dest).free < sum(t["size"] for t in targets) + 1024 ** 2:
            raise FlasherError("Insufficient local storage")
        now = dt.datetime.now(dt.timezone.utc)
        uid = uuid.uuid4().hex
        folder = dest / ("Graphite-backup-" + now.strftime("%Y%m%dT%H%M%SZ") + "-" + uid[:8])
        folder.mkdir(mode=0o700)
        entries = []
        receipt = None
        for target in targets:
            name = safe_name(target["kind"] + "-" + target["name"]) + ".bin"
            if v1 and target["whole"]:
                if self.inspect() != device:
                    raise FlasherError("Session or layout changed before full NAND backup")
                receipt = self.backup_v1(device, folder / (name + ".partial"), progress)
                h = receipt["backup_sha256"]
            else:
                if v1 and self.inspect() != device:
                    raise FlasherError("Recovery session changed before protected backup")
                h = self.backup_target(target, folder / (name + ".partial"), progress)
                if v1:
                    check = folder / (name + ".readback.partial")
                    again = self.backup_target(target, check, progress)
                    if h != again or self.inspect() != device:
                        raise FlasherError("Protected partition readback changed")
                    check.unlink()
            (folder / (name + ".partial")).rename(folder / name)
            entries.append({"kind": target["kind"], "target": target["name"],
                            "filename": name, "size": target["size"], "sha256": h,
                            "layout": "physical-main-padbad" if target["kind"] == "mtd"
                                      else "ubi-logical"})
        metadata = {"schema": SCHEMA, "id": uid, "captured_at": now.isoformat(),
                    "scope": scope, "device": device, "files": entries,
                    "calibration_provenance": "unverified", "restore_allowed": False,
                    "receipt": receipt}
        if v1 and len(entries) > 1:
            metadata["board_export"] = {"schema":"graphite-board-backup-v1",
                "source":"recovery-live-ubi", "verified_by":"two-independent-reads",
                "automatic_restore":False}
        temp = folder / "manifest.json.partial"
        with temp.open("x", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        temp.rename(folder / "manifest.json")
        verify_backup(folder)
        return folder


def verify_backup(folder):
    folder = Path(folder)
    manifest = folder / "manifest.json"
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > MAX_JSON:
        raise FlasherError("No completed backup manifest")
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise FlasherError("Invalid backup manifest") from e
    if (not isinstance(data, dict) or data.get("schema") != SCHEMA or
            data.get("restore_allowed") is not False or
            data.get("scope") not in ("board", "full") or
            not isinstance(data.get("files"), list) or not data["files"]):
        raise FlasherError("Invalid backup manifest")
    seen = set()
    for entry in data["files"]:
        if not isinstance(entry, dict):
            raise FlasherError("Invalid file entry")
        name = entry.get("filename")
        if not isinstance(name, str) or not name.endswith(".bin"):
            raise FlasherError("Invalid backup filename")
        safe_name(name[:-4])
        if name in seen:
            raise FlasherError("Duplicate filename")
        seen.add(name)
        p = folder / name
        size = positive_int(entry.get("size"))
        digest = entry.get("sha256")
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
            raise FlasherError("Invalid checksum")
        if p.is_symlink() or not p.is_file() or p.stat().st_size != size:
            raise FlasherError("Missing or incomplete backup file: " + name)
        if digest_file(p) != digest:
            raise FlasherError("Checksum mismatch: " + name)
    device=data.get("device")
    if not isinstance(device,dict):
        raise FlasherError("Missing device metadata")
    if device.get("protocol") == "graphite-v1":
        receipt=data.get("receipt")
        common=device.get("v1")
        if (not isinstance(receipt,dict) or not isinstance(common,dict) or
                any(receipt.get(k)!=common.get(k) for k in ("session_id","board","layout_id")) or
                data["scope"]!="full"):
            raise FlasherError("Graphite backup receipt missing or inconsistent")
        rows=data["files"]
        whole=[r for r in rows if r.get("kind")=="mtd" and r.get("target")=="physical-nand"
               and r.get("filename")=="mtd-physical-nand.bin"]
        if len(whole)!=1:
            raise FlasherError("Missing physical NAND file")
        f=whole[0]
        if device.get("capabilities",{}).get("board_backup") == "catalog-v1":
            if data.get("board_export") != {"schema":"graphite-board-backup-v1",
                    "source":"recovery-live-ubi","verified_by":"two-independent-reads",
                    "automatic_restore":False} or common.get("board") != "nokia,xg-040g-md-ubi":
                raise FlasherError("Invalid protected export record")
            parts=[r for r in rows if r is not f]
            expected=device.get("layout",{}).get("board_data",[])
            if (not isinstance(expected,list) or len(expected)!=2
                    or len(parts)!=2 or {r.get("target") for r in parts if isinstance(r.get("target"),str)}!={"bosa","ri"}):
                raise FlasherError("Incomplete board export")
            for r in parts:
                matches=[x for x in expected if isinstance(x,dict) and x.get("name")==r["target"]]
                if (len(matches)!=1 or r.get("kind")!="ubi" or r.get("layout")!="ubi-logical"
                        or r.get("filename")!="ubi-"+r["target"]+".bin"
                        or r["size"]!=(matches[0].get("actual") or {}).get("used_bytes")):
                    raise FlasherError("Protected export metadata mismatch")
        elif len(rows)!=1 or "board_export" in data:
            raise FlasherError("Unexpected companion files")

        if (type(receipt.get("backup_id")) is not int or receipt["backup_id"]<=0 or
                f.get("sha256")!=receipt.get("backup_sha256") or
                f.get("size")!=receipt.get("backup_size") or
                f.get("size")!=device.get("flash_bytes") or f.get("layout")!="physical-main-padbad"):
            raise FlasherError("Graphite backup receipt does not match")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("inspect", help="Read recovery device and storage catalog")
    p.add_argument("address")
    p = sub.add_parser("backup", help="Download and verify a new unique backup")
    p.add_argument("address")
    p.add_argument("--dest", required=True)
    p.add_argument("--scope", choices=["full", "board"], default="full")
    p = sub.add_parser("verify", help="Recheck a local archive")
    p.add_argument("directory")
    p = sub.add_parser("stock-inspect", help="Read-only offline check of a Nokia MD factory backup ZIP")
    p.add_argument("zipfile")
    p = sub.add_parser("stock-capture", help="Save read-only OEM captures from the selected, trusted SSH alias")
    p.add_argument("alias"); p.add_argument("--dest", required=True)
    p = sub.add_parser("migration-plan",help="Review the evidence and remaining gates for standard Nokia MD; offline only")
    p.add_argument("source",help="OEM ZIP or verified stock-capture directory")
    p.add_argument("--standard-md",action="store_true",help="I checked the physical device is the standard MD")
    p = sub.add_parser("stock-import-stream",help="Verify and archive a stock collector's USB stream file")
    p.add_argument("streamfile");p.add_argument("--dest",required=True)
    args = parser.parse_args()
    try:
        if args.command == "stock-import-stream":
            from stock_capture import import_stream
            print(import_stream(args.streamfile,args.dest))
        elif args.command == "migration-plan":
            from migration_plan import plan
            print(json.dumps(plan(args.source,args.standard_md),indent=2,ensure_ascii=False))
        elif args.command == "stock-capture":
            from stock_capture import capture_alias
            print(capture_alias(args.alias,args.dest))
        elif args.command == "stock-inspect":
            from stock_archive import inspect_checked
            print(json.dumps(inspect_checked(args.zipfile), indent=2, ensure_ascii=False))
        elif args.command == "inspect":
            print(json.dumps(RecoveryClient(args.address).inspect(), indent=2, ensure_ascii=False))
        elif args.command == "backup":
            print(RecoveryClient(args.address).backup(args.dest, args.scope,
                  lambda n, a, b: print("%s %d/%d" % (n, a, b), file=sys.stderr)))
        else:
            data = verify_backup(args.directory)
            print("Verified %d files; calibration provenance remains unverified." %
                  len(data["files"]))
    except (FlasherError, OSError) as e:
        parser.exit(1, "Error: %s\n" % e)


if __name__ == "__main__":
    main()
