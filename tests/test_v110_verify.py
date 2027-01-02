"""Unit tests for v1.1.0 zero-SDK verification: __LINKEDIT, CS_SuperBlob, Entitlements,
@rpath linkage closure, nested bundle scan, Flat .pkg, .xcframework, actions/verify, and CLI.
"""

from __future__ import annotations

import os
import plistlib
import struct
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src import cli as action_cli
from src import local_cli
from src import verify_artifacts as va
from src.pkg_builder import build_flat_pkg
from src.xcframework_builder import build_xcframework


def _pad8(data: bytes) -> bytes:
    rem = len(data) % 8
    return data + (b"\x00" * (8 - rem) if rem else b"")


def _build_superblob(
    *,
    include_codedir: bool = True,
    entitlements: dict | None = None,
    superblob_magic: int = va.CSMAGIC_EMBEDDED_SIGNATURE,
    codedir_magic: int = va.CSMAGIC_CODEDIRECTORY,
    corrupt_offset: bool = False,
) -> bytes:
    """Build a valid (or intentionally malformed) big-endian Apple CS_SuperBlob."""
    blobs: list[tuple[int, bytes]] = []
    if include_codedir:
        cd_body = b"\x00" * 32
        cd_blob = struct.pack(">II", codedir_magic, 8 + len(cd_body)) + cd_body
        blobs.append((va.CSSLOT_CODEDIRECTORY, cd_blob))

    if entitlements is not None:
        ent_xml = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)
        ent_blob = (
            struct.pack(">II", va.CSMAGIC_EMBEDDED_ENTITLEMENTS, 8 + len(ent_xml))
            + ent_xml
        )
        blobs.append((va.CSSLOT_ENTITLEMENTS, ent_blob))

    header_len = 12 + 8 * len(blobs)
    total_len = header_len + sum(len(b) for _, b in blobs)

    out = bytearray(struct.pack(">III", superblob_magic, total_len, len(blobs)))
    cur_off = header_len
    for slot, blob in blobs:
        recorded_off = total_len + 64 if corrupt_offset else cur_off
        out.extend(struct.pack(">II", slot, recorded_off))
        cur_off += len(blob)
    for _, blob in blobs:
        out.extend(blob)
    return bytes(out)


def _build_macho64(
    *,
    cputype: int = va.CPU_TYPE_ARM64,
    filetype: int = va.MH_EXECUTE,
    platform: int | None = va.PLATFORM_MACOS,
    rpaths: list[str] | None = None,
    dylibs: list[tuple[int, str]] | None = None,
    include_segments: bool = True,
    include_linkedit: bool = True,
    segment_after_linkedit: bool = False,
    trailing_garbage: int = 0,
    include_codesign: bool = True,
    superblob_bytes: bytes | None = None,
    entitlements: dict | None = None,
) -> bytes:
    """Build a spec-accurate 64-bit Mach-O binary with segments, rpaths, dylibs, and SuperBlob."""
    rpaths = rpaths or []
    dylibs = dylibs or []

    # Build variable load commands first (everything except segments and LC_CODE_SIGNATURE).
    var_cmds = bytearray()
    ncmds = 0

    if platform is not None:
        minos = (13 << 16) | (0 << 8)
        sdk = (15 << 16) | (0 << 8)
        var_cmds.extend(
            struct.pack("<IIIIII", va.LC_BUILD_VERSION, 24, platform, minos, sdk, 0)
        )
        ncmds += 1

    for rp in rpaths:
        raw = rp.encode("utf-8") + b"\x00"
        cmd_body = _pad8(struct.pack("<I", 12) + raw)
        cmdsize = 8 + len(cmd_body)
        var_cmds.extend(struct.pack("<II", va.LC_RPATH, cmdsize) + cmd_body)
        ncmds += 1

    for dep_cmd, dep_path in dylibs:
        raw = dep_path.encode("utf-8") + b"\x00"
        # dylib_command: cmd(4), cmdsize(4), name.offset(4)=24, timestamp(4), cur(4), compat(4)
        cmd_body = _pad8(struct.pack("<IIII", 24, 2, 0x00010000, 0x00010000) + raw)
        cmdsize = 8 + len(cmd_body)
        var_cmds.extend(struct.pack("<II", dep_cmd, cmdsize) + cmd_body)
        ncmds += 1

    # Reserve exact byte counts for segments and LC_CODE_SIGNATURE.
    seg_count = 0
    if include_segments:
        seg_count += 1  # __TEXT
        if include_linkedit:
            seg_count += 1  # __LINKEDIT
        if segment_after_linkedit:
            seg_count += 1  # __DATA placed erroneously after __LINKEDIT
    cs_cmd_size = 16 if include_codesign else 0

    total_cmds_size = seg_count * 72 + len(var_cmds) + cs_cmd_size
    text_size = max(4096, ((32 + total_cmds_size + 15) // 16) * 16)

    if include_codesign:
        cs_blob = (
            superblob_bytes
            if superblob_bytes is not None
            else _build_superblob(include_codedir=True, entitlements=entitlements)
        )
    else:
        cs_blob = b""

    linkedit_off = text_size
    linkedit_size = len(cs_blob) if include_codesign else 64
    extra_seg_bytes = b"\xAA" * 64 if segment_after_linkedit else b""

    cmds = bytearray()
    if include_segments:
        # __TEXT segment (0..text_size)
        cmds.extend(
            struct.pack(
                "<II16sQQQQIIII",
                va.LC_SEGMENT_64,
                72,
                b"__TEXT".ljust(16, b"\x00"),
                0x100000000,
                text_size,
                0,
                text_size,
                5,
                5,
                0,
                0,
            )
        )
        ncmds += 1
        if include_linkedit:
            cmds.extend(
                struct.pack(
                    "<II16sQQQQIIII",
                    va.LC_SEGMENT_64,
                    72,
                    b"__LINKEDIT".ljust(16, b"\x00"),
                    0x100000000 + text_size,
                    max(4096, linkedit_size),
                    linkedit_off,
                    linkedit_size,
                    1,
                    1,
                    0,
                    0,
                )
            )
            ncmds += 1
        if segment_after_linkedit:
            cmds.extend(
                struct.pack(
                    "<II16sQQQQIIII",
                    va.LC_SEGMENT_64,
                    72,
                    b"__DATA".ljust(16, b"\x00"),
                    0x100000000 + text_size + 4096,
                    4096,
                    linkedit_off + linkedit_size,
                    len(extra_seg_bytes),
                    3,
                    3,
                    0,
                    0,
                )
            )
            ncmds += 1

    cmds.extend(var_cmds)

    if include_codesign:
        cmds.extend(
            struct.pack("<IIII", va.LC_CODE_SIGNATURE, 16, linkedit_off, len(cs_blob))
        )
        ncmds += 1

    header = struct.pack(
        "<IIIIIIII",
        va.MH_MAGIC_64,
        cputype,
        0,
        filetype,
        ncmds,
        len(cmds),
        0,
        0,
    )
    prefix = header + bytes(cmds)
    assert len(prefix) <= text_size
    body = (
        prefix
        + b"\x00" * (text_size - len(prefix))
        + (cs_blob if include_codesign else b"\x00" * linkedit_size)
        + extra_seg_bytes
        + (b"\xFF" * trailing_garbage)
    )
    return body


def _build_fat_macho(slices: list[tuple[int, bytes]]) -> bytes:
    header_size = 8 + 20 * len(slices)
    cur_off = (header_size + 15) & ~15
    fat_entries = bytearray()
    blobs = bytearray(b"\x00" * (cur_off - header_size))
    for cputype, blob in slices:
        fat_entries.extend(struct.pack(">IIIII", cputype, 0, cur_off, len(blob), 4))
        blobs.extend(blob)
        cur_off += len(blob)
        pad = ((cur_off + 15) & ~15) - cur_off
        if pad:
            blobs.extend(b"\x00" * pad)
            cur_off += pad
    return struct.pack(">II", va.FAT_MAGIC, len(slices)) + bytes(fat_entries) + bytes(blobs)


def _build_static_ar(cputype: int) -> bytes:
    """Build a minimal BSD `!<arch>\\n` static library containing one 64-bit Mach-O .o member."""
    obj = struct.pack("<IIIIIIII", va.MH_MAGIC_64, cputype, 0, va.MH_OBJECT, 0, 0, 0, 0)
    hdr = (
        f"{'member.o':<16}"
        f"{'0':<12}"
        f"{'0':<6}"
        f"{'0':<6}"
        f"{'100644':<8}"
        f"{len(obj):<10}"
        "`\n"
    ).encode("ascii")
    assert len(hdr) == 60
    pad = b"\n" if (len(obj) & 1) else b""
    return b"!<arch>\n" + hdr + obj + pad


def _build_synthetic_dmg() -> bytes:
    data_bytes = b"UDZO_DATA_BLOCK" * 16
    xml_bytes = b'<?xml version="1.0"?><plist version="1.0"><dict/></plist>\n'
    trailer = bytearray(512)
    trailer[0:4] = va.KOLY_SIGNATURE
    struct.pack_into(">III", trailer, 4, va.KOLY_VERSION, va.KOLY_HEADER_SIZE, 1)
    struct.pack_into(">QQQ", trailer, 16, 0, 0, len(data_bytes))
    struct.pack_into(">QQ", trailer, 216, len(data_bytes), len(xml_bytes))
    struct.pack_into(">Q", trailer, 492, 32)
    return data_bytes + xml_bytes + bytes(trailer)


# ---------------------------------------------------------------------------
# 1. __LINKEDIT & CS_SuperBlob / CodeDirectory Structural Verification
# ---------------------------------------------------------------------------


def test_verification_error_is_runtime_error() -> None:
    assert issubclass(va.VerificationError, RuntimeError)


def test_linkedit_and_superblob_verification(tmp_path: Path) -> None:
    good = tmp_path / "good-arm64"
    good.write_bytes(_build_macho64(cputype=va.CPU_TYPE_ARM64))
    res = va.verify_macho(good, expected_archs=["arm64"], strict_code_signature=True)
    assert res.slices[0].has_code_signature is True
    assert res.slices[0].has_code_directory is True

    # Missing __LINKEDIT when segments exist
    no_le = tmp_path / "no-linkedit"
    no_le.write_bytes(_build_macho64(include_linkedit=False))
    with pytest.raises(va.VerificationError, match="missing __LINKEDIT"):
        va.verify_macho(no_le, strict_code_signature=True)

    # Another segment after __LINKEDIT
    bad_order = tmp_path / "segment-after-linkedit"
    bad_order.write_bytes(_build_macho64(segment_after_linkedit=True))
    with pytest.raises(va.VerificationError, match="not the final segment"):
        va.verify_macho(bad_order, strict_code_signature=True)

    # Trailing unclaimed bytes after __LINKEDIT
    trailing = tmp_path / "trailing-bytes"
    trailing.write_bytes(_build_macho64(trailing_garbage=64))
    with pytest.raises(va.VerificationError, match="unclaimed trailing bytes"):
        va.verify_macho(trailing, strict_code_signature=True)

    # Invalid CS_SuperBlob magic
    bad_magic = tmp_path / "bad-sb-magic"
    bad_magic.write_bytes(
        _build_macho64(superblob_bytes=_build_superblob(superblob_magic=0xDEADBEEF))
    )
    with pytest.raises(va.VerificationError, match="CS_SuperBlob magic"):
        va.verify_macho(bad_magic, strict_code_signature=True)

    # Missing CodeDirectory inside SuperBlob
    no_cd = tmp_path / "no-codedir"
    no_cd.write_bytes(
        _build_macho64(superblob_bytes=_build_superblob(include_codedir=False))
    )
    with pytest.raises(va.VerificationError, match="CodeDirectory"):
        va.verify_macho(no_cd, strict_code_signature=True)

    # Out-of-bounds CS_BlobIndex offset
    bad_off = tmp_path / "bad-blob-offset"
    bad_off.write_bytes(
        _build_macho64(superblob_bytes=_build_superblob(corrupt_offset=True))
    )
    with pytest.raises(va.VerificationError, match="out of bounds"):
        va.verify_macho(bad_off, strict_code_signature=True)


# ---------------------------------------------------------------------------
# 2. Embedded XML Entitlements Slot (CSSLOT_ENTITLEMENTS = 5, 0xFADE7171)
# ---------------------------------------------------------------------------


def test_entitlements_slot_match_and_mismatch(tmp_path: Path) -> None:
    expected = {
        "com.apple.security.app-sandbox": True,
        "com.apple.security.network.client": True,
    }
    ent_plist = tmp_path / "entitlements.plist"
    ent_plist.write_bytes(plistlib.dumps(expected, fmt=plistlib.FMT_XML))

    # Universal binary with matching entitlements on both slices -> PASS
    arm = _build_macho64(cputype=va.CPU_TYPE_ARM64, entitlements=expected)
    x64 = _build_macho64(cputype=va.CPU_TYPE_X86_64, entitlements=expected)
    uni_bin = tmp_path / "uni-entitled"
    uni_bin.write_bytes(_build_fat_macho([(va.CPU_TYPE_ARM64, arm), (va.CPU_TYPE_X86_64, x64)]))

    report = va.verify_entitlements_slot(uni_bin, ent_plist)
    assert set(report["slices"]) == {"arm64", "x86_64"}
    assert report["entitlements"]["arm64"]["com.apple.security.app-sandbox"] is True

    # Missing CSSLOT_ENTITLEMENTS -> FAIL
    no_ent = tmp_path / "no-ent"
    no_ent.write_bytes(_build_macho64(cputype=va.CPU_TYPE_ARM64, entitlements=None))
    with pytest.raises(va.VerificationError, match="missing embedded entitlements slot"):
        va.verify_entitlements_slot(no_ent, ent_plist)

    # Value mismatch on x86_64 slice -> FAIL
    bad_x64 = _build_macho64(
        cputype=va.CPU_TYPE_X86_64,
        entitlements={"com.apple.security.app-sandbox": False, "com.apple.security.network.client": True},
    )
    mismatch_uni = tmp_path / "mismatch-uni"
    mismatch_uni.write_bytes(
        _build_fat_macho([(va.CPU_TYPE_ARM64, arm), (va.CPU_TYPE_X86_64, bad_x64)])
    )
    with pytest.raises(va.VerificationError, match="entitlement mismatch"):
        va.verify_entitlements_slot(mismatch_uni, ent_plist)


# ---------------------------------------------------------------------------
# 3. Dynamic Linkage & @rpath Closure Audit + Nested Bundle Scan
# ---------------------------------------------------------------------------


def _make_linked_bundle(
    root: Path,
    *,
    main_rpaths: list[str] | None = None,
    main_dylibs: list[tuple[int, str]] | None = None,
    dylib_universal: bool = True,
    nested_dylibs: list[tuple[int, str]] | None = None,
    nested_signed: bool = True,
    entitlements: dict | None = None,
) -> Path:
    app = root / "LinkedApp.app"
    macos_dir = app / "Contents" / "MacOS"
    fw_dir = app / "Contents" / "Frameworks"
    plugin_dir = app / "Contents" / "PlugIns" / "Sub.bundle" / "Contents" / "MacOS"
    macos_dir.mkdir(parents=True)
    fw_dir.mkdir(parents=True)
    plugin_dir.mkdir(parents=True)

    (app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleIdentifier": "com.example.linkedapp",
                "CFBundleExecutable": "LinkedApp",
                "CFBundlePackageType": "APPL",
            }
        )
    )

    # Create libdemo.dylib in Contents/Frameworks/
    lib_arm = _build_macho64(
        cputype=va.CPU_TYPE_ARM64,
        filetype=va.MH_DYLIB,
        dylibs=nested_dylibs or [(va.LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        include_codesign=nested_signed,
    )
    if dylib_universal:
        lib_x64 = _build_macho64(
            cputype=va.CPU_TYPE_X86_64,
            filetype=va.MH_DYLIB,
            dylibs=nested_dylibs or [(va.LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
            include_codesign=nested_signed,
        )
        (fw_dir / "libdemo.dylib").write_bytes(
            _build_fat_macho([(va.CPU_TYPE_ARM64, lib_arm), (va.CPU_TYPE_X86_64, lib_x64)])
        )
    else:
        (fw_dir / "libdemo.dylib").write_bytes(lib_arm)

    # Create nested plugin binary referencing @rpath/libdemo.dylib (inherited from main executable)
    plug_arm = _build_macho64(
        cputype=va.CPU_TYPE_ARM64,
        filetype=va.MH_BUNDLE,
        dylibs=[
            (va.LC_LOAD_DYLIB, "@rpath/libdemo.dylib"),
            (va.LC_REEXPORT_DYLIB, "/usr/lib/libSystem.B.dylib"),
            (va.LC_LAZY_LOAD_DYLIB, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"),
            (va.LC_LOAD_UPWARD_DYLIB, "/usr/lib/libobjc.A.dylib"),
            (va.LC_LOAD_WEAK_DYLIB, "@rpath/liboptional_missing.dylib"),
        ],
    )
    plug_x64 = _build_macho64(
        cputype=va.CPU_TYPE_X86_64,
        filetype=va.MH_BUNDLE,
        dylibs=[
            (va.LC_LOAD_DYLIB, "@rpath/libdemo.dylib"),
            (va.LC_LOAD_WEAK_DYLIB, "@rpath/liboptional_missing.dylib"),
        ],
    )
    (plugin_dir / "Sub").write_bytes(
        _build_fat_macho([(va.CPU_TYPE_ARM64, plug_arm), (va.CPU_TYPE_X86_64, plug_x64)])
    )

    # Create main executable
    rpaths = main_rpaths if main_rpaths is not None else ["@executable_path/../Frameworks"]
    deps = (
        main_dylibs
        if main_dylibs is not None
        else [
            (va.LC_LOAD_DYLIB, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"),
            (va.LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib"),
            (va.LC_LOAD_DYLIB, "@rpath/libdemo.dylib"),
            (va.LC_LOAD_DYLIB, "@executable_path/../Frameworks/libdemo.dylib"),
            (va.LC_LOAD_DYLIB, "@loader_path/../Frameworks/libdemo.dylib"),
            (va.LC_LOAD_WEAK_DYLIB, "@rpath/libweak_missing.dylib"),
        ]
    )
    main_arm = _build_macho64(
        cputype=va.CPU_TYPE_ARM64,
        rpaths=rpaths,
        dylibs=deps,
        entitlements=entitlements,
    )
    main_x64 = _build_macho64(
        cputype=va.CPU_TYPE_X86_64,
        rpaths=rpaths,
        dylibs=deps,
        entitlements=entitlements,
    )
    (macos_dir / "LinkedApp").write_bytes(
        _build_fat_macho([(va.CPU_TYPE_ARM64, main_arm), (va.CPU_TYPE_X86_64, main_x64)])
    )
    return app


def test_linkage_closure_and_nested_bundle_scan_pass(tmp_path: Path) -> None:
    ent = {"com.apple.security.app-sandbox": True}
    ent_file = tmp_path / "ent.plist"
    ent_file.write_bytes(plistlib.dumps(ent, fmt=plistlib.FMT_XML))

    app = _make_linked_bundle(tmp_path, entitlements=ent)
    results = va.verify_bundle(
        app,
        expected_arches=["arm64", "x86_64"],
        require_signed=True,
        check_linkage=True,
        check_nested=True,
        check_entitlements_path=ent_file,
        strict_code_signature=True,
    )
    assert len(results) == 3  # LinkedApp + libdemo.dylib + Sub


def test_linkage_closure_negative_controls(tmp_path: Path) -> None:
    # 1. Hardcoded Homebrew absolute dylib path rejected
    app_abs = _make_linked_bundle(
        tmp_path / "abs",
        main_dylibs=[(va.LC_LOAD_DYLIB, "/opt/homebrew/lib/libdemo.dylib")],
    )
    with pytest.raises(va.VerificationError, match="forbidden non-system absolute"):
        va.verify_bundle(app_abs, require_signed=True, check_linkage=True)

    # 2. Even LC_LOAD_WEAK_DYLIB rejects non-system absolute paths
    app_weak_abs = _make_linked_bundle(
        tmp_path / "weak_abs",
        main_dylibs=[(va.LC_LOAD_WEAK_DYLIB, "/usr/local/lib/libfoo.dylib")],
    )
    with pytest.raises(va.VerificationError, match="forbidden non-system absolute"):
        va.verify_bundle(app_weak_abs, require_signed=True, check_linkage=True)

    # 3. Forbidden LC_RPATH (/tmp/libs) rejected
    app_bad_rp = _make_linked_bundle(
        tmp_path / "bad_rp",
        main_rpaths=["/tmp/libs"],
    )
    with pytest.raises(va.VerificationError, match="forbidden LC_RPATH"):
        va.verify_bundle(app_bad_rp, require_signed=True, check_linkage=True)

    # 3b. Darwin standard Swift system rpath (/usr/lib/swift) allowed alongside @executable_path
    app_swift_rp = _make_linked_bundle(
        tmp_path / "swift_rp",
        main_rpaths=["/usr/lib/swift", "@executable_path/../Frameworks"],
    )
    va.verify_bundle(app_swift_rp, require_signed=True, check_linkage=True)
    va.verify_macho_linkage(
        app_swift_rp / "Contents/MacOS/LinkedApp",
        bundle_root=app_swift_rp,
        executable_dir=app_swift_rp / "Contents/MacOS",
    )

    # 4. LC_RPATH escaping top-level bundle root rejected
    app_escape = _make_linked_bundle(
        tmp_path / "escape",
        main_rpaths=["@executable_path/../../.."],
    )
    with pytest.raises(va.VerificationError, match="escaping bundle root"):
        va.verify_bundle(app_escape, require_signed=True, check_linkage=True)

    # 5. Missing non-weak @rpath dependency rejected
    app_missing = _make_linked_bundle(
        tmp_path / "missing",
        main_dylibs=[(va.LC_LOAD_DYLIB, "@rpath/libmissing.dylib")],
    )
    with pytest.raises(va.VerificationError, match="unresolved dylib dependency"):
        va.verify_bundle(app_missing, require_signed=True, check_linkage=True)

    # 6. Architecture mismatch: universal app linking arm64-only libdemo.dylib rejected
    app_arch_mismatch = _make_linked_bundle(
        tmp_path / "arch_mismatch",
        dylib_universal=False,
    )
    with pytest.raises(va.VerificationError, match="does not contain required slice"):
        va.verify_bundle(app_arch_mismatch, require_signed=True, check_linkage=True)

    # 7. Unsigned nested dylib caught when check_nested=True
    app_unsigned_nested = _make_linked_bundle(
        tmp_path / "unsigned_nested",
        nested_signed=False,
    )
    with pytest.raises(va.VerificationError, match="LC_CODE_SIGNATURE"):
        va.verify_bundle(app_unsigned_nested, require_signed=True, check_nested=True)


def test_standalone_verify_nested_helper_app_and_appex_rpath_closure(tmp_path: Path) -> None:
    host_ent = {"com.apple.security.app-sandbox": True}
    app = _make_linked_bundle(tmp_path / "deskfleet_host", entitlements=host_ent)

    helper_ent = {
        "com.apple.security.app-sandbox": True,
        "com.apple.security.cs.allow-jit": True,
    }
    helper_ent_plist = tmp_path / "helper_entitlements.plist"
    helper_ent_plist.write_bytes(plistlib.dumps(helper_ent, fmt=plistlib.FMT_XML))

    # Nested Electron/Chromium-style Helper.app inside Contents/Frameworks/
    helper_app = app / "Contents" / "Frameworks" / "DeskFleet Helper (Renderer).app"
    helper_macos = helper_app / "Contents" / "MacOS"
    helper_macos.mkdir(parents=True)
    (helper_app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleIdentifier": "com.example.deskfleet.helper.renderer",
                "CFBundleExecutable": "DeskFleet Helper (Renderer)",
                "CFBundlePackageType": "APPL",
            }
        )
    )
    helper_arm = _build_macho64(
        cputype=va.CPU_TYPE_ARM64,
        filetype=va.MH_EXECUTE,
        rpaths=["@executable_path/../../.."],
        dylibs=[(va.LC_LOAD_DYLIB, "@rpath/libdemo.dylib")],
        entitlements=helper_ent,
    )
    helper_x64 = _build_macho64(
        cputype=va.CPU_TYPE_X86_64,
        filetype=va.MH_EXECUTE,
        rpaths=["@executable_path/../../.."],
        dylibs=[(va.LC_LOAD_DYLIB, "@rpath/libdemo.dylib")],
        entitlements=helper_ent,
    )
    (helper_macos / "DeskFleet Helper (Renderer)").write_bytes(
        _build_fat_macho([(va.CPU_TYPE_ARM64, helper_arm), (va.CPU_TYPE_X86_64, helper_x64)])
    )

    # Nested macOS app extension inside Contents/PlugIns/ShareExt.appex
    appex = app / "Contents" / "PlugIns" / "ShareExt.appex"
    appex_macos = appex / "Contents" / "MacOS"
    appex_macos.mkdir(parents=True)
    (appex / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleIdentifier": "com.example.deskfleet.shareext",
                "CFBundleExecutable": "ShareExt",
                "CFBundlePackageType": "XPC!",
            }
        )
    )
    appex_arm = _build_macho64(
        cputype=va.CPU_TYPE_ARM64,
        filetype=va.MH_EXECUTE,
        rpaths=["@executable_path/../../../../Frameworks"],
        dylibs=[(va.LC_LOAD_DYLIB, "@rpath/libdemo.dylib")],
    )
    appex_x64 = _build_macho64(
        cputype=va.CPU_TYPE_X86_64,
        filetype=va.MH_EXECUTE,
        rpaths=["@executable_path/../../../../Frameworks"],
        dylibs=[(va.LC_LOAD_DYLIB, "@rpath/libdemo.dylib")],
    )
    (appex_macos / "ShareExt").write_bytes(
        _build_fat_macho([(va.CPU_TYPE_ARM64, appex_arm), (va.CPU_TYPE_X86_64, appex_x64)])
    )

    assert va._resolve_enclosing_bundle_root(helper_app) == app.resolve()
    assert va._resolve_enclosing_bundle_root(appex) == app.resolve()

    helper_res = va.verify_bundle(
        helper_app,
        require_signed=True,
        check_linkage=True,
        check_entitlements_path=helper_ent_plist,
    )
    assert len(helper_res) == 1

    appex_summary = va.verify_artifact_path(appex, require_signed=True, check_linkage=True)
    assert appex_summary["format"] == "bundle"
    assert appex_summary["verified_macho_count"] == 1

    assert (
        va.main(
            [
                "--path",
                str(helper_app),
                "--check-entitlements",
                str(helper_ent_plist),
            ]
        )
        == 0
    )

    # Explicit bundle_root override still enforces strict inner-bundle containment
    with pytest.raises(va.VerificationError, match="escaping bundle root"):
        va.verify_bundle(helper_app, bundle_root=helper_app, check_linkage=True)


# ---------------------------------------------------------------------------
# 4. Multi-Format Verification: Flat .pkg, .xcframework(.zip), .dmg, Auto-Detect
# ---------------------------------------------------------------------------


def test_verify_pkg_and_xcframework_and_auto_detect(tmp_path: Path) -> None:
    # Flat .pkg
    app = _make_linked_bundle(tmp_path / "src_app")
    pkg_out = tmp_path / "LinkedApp.pkg"
    build_flat_pkg(app, pkg_out, bundle_id="com.example.linkedapp", version="1.1.0")

    pkg_res = va.verify_artifact_path(pkg_out)
    assert pkg_res["format"] == "pkg"
    assert pkg_res["has_package_info"] is True
    assert pkg_res["has_bom"] is True
    assert pkg_res["has_payload"] is True

    bad_pkg = tmp_path / "bad.pkg"
    bad_pkg.write_bytes(b"NOPE" + b"\x00" * 64)
    with pytest.raises(va.VerificationError, match="invalid XAR magic"):
        va.verify_pkg(bad_pkg)

    # .xcframework (dir + .zip) with thin static archive + fat static archive
    ar_arm = tmp_path / "libcore_arm64.a"
    ar_arm.write_bytes(_build_static_ar(va.CPU_TYPE_ARM64))
    ar_uni = tmp_path / "libcore_uni.a"
    ar_uni.write_bytes(
        _build_fat_macho(
            [
                (va.CPU_TYPE_ARM64, _build_static_ar(va.CPU_TYPE_ARM64)),
                (va.CPU_TYPE_X86_64, _build_static_ar(va.CPU_TYPE_X86_64)),
            ]
        )
    )

    xcf_out = tmp_path / "xcf_out"
    built_xcf = build_xcframework(
        "CoreLib",
        f"ios-arm64={ar_arm},macos-arm64_x86_64={ar_uni}",
        xcf_out,
    )
    xcf_dir = Path(built_xcf["xcframework_dir"])
    xcf_zip = Path(built_xcf["xcframework_zip"])

    dir_res = va.verify_artifact_path(xcf_dir, expected_arches=["arm64", "x86_64"])
    assert dir_res["format"] == "xcframework"
    assert len(dir_res["slices"]) == 2

    zip_res = va.verify_artifact_path(xcf_zip, expected_arches=["arm64", "x86_64"])
    assert zip_res["format"] == "xcframework"
    assert set(zip_res["arches"]) == {"arm64", "x86_64"}

    # Mismatched static archive arch inside .xcframework -> FAIL
    bad_xcf = build_xcframework("BadLib", f"macos-x86_64={ar_arm}", tmp_path / "bad_xcf")
    with pytest.raises(va.VerificationError, match="architecture mismatch"):
        va.verify_xcframework(bad_xcf["xcframework_dir"])

    # UDIF .dmg auto-detect
    dmg_path = tmp_path / "LinkedApp.dmg"
    dmg_path.write_bytes(_build_synthetic_dmg())
    dmg_res = va.verify_artifact_path(dmg_path)
    assert dmg_res["format"] == "dmg"
    assert dmg_res["version"] == 4


# ---------------------------------------------------------------------------
# 5. actions/verify/action.yml, dist/verify-main.mjs, src/cli.py, src/local_cli.py
# ---------------------------------------------------------------------------


def test_verify_action_manifest_and_cli_and_local_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest_path = REPO_ROOT / "actions" / "verify" / "action.yml"
    assert manifest_path.is_file()
    raw = manifest_path.read_bytes()
    assert b"\r" not in raw, "actions/verify/action.yml must use pure LF"

    manifest = yaml.safe_load(raw.decode("utf-8"))
    assert manifest["author"] == "ShintoKosei"
    assert 1 <= len(manifest["description"]) <= 125
    assert manifest["runs"]["using"] == "node24"
    assert manifest["runs"]["main"] == "../../dist/verify-main.mjs"
    assert manifest["runs"]["post"] == "../../dist/post.mjs"

    inputs = manifest["inputs"]
    assert inputs["path"]["required"] is True
    assert inputs["arches"]["default"] == ""
    assert inputs["require-signed"]["default"] == "true"
    assert inputs["check-linkage"]["default"] == "true"
    assert inputs["check-nested"]["default"] == "true"
    assert inputs["entitlements-path"]["default"] == ""

    mjs_path = REPO_ROOT / "dist" / "verify-main.mjs"
    assert mjs_path.is_file()
    assert 'runMode("verify")' in mjs_path.read_text(encoding="utf-8")

    # End-to-end src.cli `verify` mode
    ent = {"com.apple.security.app-sandbox": True}
    ent_file = tmp_path / "ent.plist"
    ent_file.write_bytes(plistlib.dumps(ent, fmt=plistlib.FMT_XML))
    app = _make_linked_bundle(tmp_path / "cli_app", entitlements=ent)

    monkeypatch.setenv("INPUT_PATH", str(app))
    monkeypatch.setenv("INPUT_ARCHES", "arm64,x86_64")
    monkeypatch.setenv("INPUT_REQUIRE-SIGNED", "true")
    monkeypatch.setenv("INPUT_CHECK-LINKAGE", "true")
    monkeypatch.setenv("INPUT_CHECK-NESTED", "true")
    monkeypatch.setenv("INPUT_ENTITLEMENTS-PATH", str(ent_file))
    assert action_cli.main(["verify"]) == 0

    # Negative src.cli `verify` mode (wrong expected arch)
    monkeypatch.setenv("INPUT_ARCHES", "arm64")
    assert action_cli.main(["verify"]) == 1

    # End-to-end src.local_cli `verify` subcommand
    rc_ok = local_cli.main(
        [
            "verify",
            str(app),
            "--arches",
            "arm64,x86_64",
            "--require-signed",
            "--check-linkage",
            "--check-nested",
            "--entitlements-path",
            str(ent_file),
        ]
    )
    assert rc_ok == 0

    rc_fail = local_cli.main(["verify", str(app), "--arches", "arm64", "--require-signed"])
    assert rc_fail == 1

    # End-to-end python -m src.verify_artifacts CLI with new flags
    assert (
        va.main(
            [
                "--path",
                str(app),
                "--arches",
                "arm64,x86_64",
                "--check-linkage",
                "--check-nested",
                "--check-entitlements",
                str(ent_file),
            ]
        )
        == 0
    )
