# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations
from src.rust_core import get_rust_template as _ac_get_tpl
import argparse
import json
import os
import plistlib
import re
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
MH_MAGIC_64 = 4277009103
MH_CIGAM_64 = 3489328638
FAT_MAGIC = 3405691582
FAT_CIGAM = 3199925962
FAT_MAGIC_64 = 3405691583
FAT_CIGAM_64 = 3216703178
CPU_TYPE_X86_64 = 16777223
CPU_TYPE_ARM64 = 16777228
CPU_TYPE_NAMES = {CPU_TYPE_ARM64: 'arm64', CPU_TYPE_X86_64: 'x86_64'}
ARCH_TO_CPU_TYPE = {'arm64': CPU_TYPE_ARM64, 'aarch64': CPU_TYPE_ARM64, 'x86_64': CPU_TYPE_X86_64, 'x64': CPU_TYPE_X86_64, 'amd64': CPU_TYPE_X86_64}
LC_REQ_DYLD = 2147483648
LC_SYMTAB = 2
LC_LOAD_DYLIB = 12
LC_LOAD_WEAK_DYLIB = 24 | LC_REQ_DYLD
LC_SEGMENT_64 = 25
LC_RPATH = 28 | LC_REQ_DYLD
LC_CODE_SIGNATURE = 29
LC_REEXPORT_DYLIB = 31 | LC_REQ_DYLD
LC_LAZY_LOAD_DYLIB = 32
LC_LOAD_UPWARD_DYLIB = 35 | LC_REQ_DYLD
LC_BUILD_VERSION = 50
_DYLIB_LOAD_COMMANDS = frozenset({LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, 24, LC_REEXPORT_DYLIB, 31, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB, 35})
_WEAK_DYLIB_COMMANDS = frozenset({LC_LOAD_WEAK_DYLIB, 24})
_RPATH_COMMANDS = frozenset({LC_RPATH, 28})
CSMAGIC_EMBEDDED_SIGNATURE = 4208856256
CSMAGIC_CODEDIRECTORY = 4208856066
CSMAGIC_EMBEDDED_ENTITLEMENTS = 4208882033
CSSLOT_CODEDIRECTORY = 0
CSSLOT_ENTITLEMENTS = 5
MH_OBJECT = 1
MH_EXECUTE = 2
MH_DYLIB = 6
MH_BUNDLE = 8
FILETYPE_NAMES = {MH_OBJECT: 'object', MH_EXECUTE: 'execute', MH_DYLIB: 'dylib', MH_BUNDLE: 'bundle'}
NAME_TO_FILETYPE = {'object': MH_OBJECT, 'mh_object': MH_OBJECT, 'execute': MH_EXECUTE, 'mh_execute': MH_EXECUTE, 'dylib': MH_DYLIB, 'mh_dylib': MH_DYLIB, 'bundle': MH_BUNDLE, 'mh_bundle': MH_BUNDLE}
PLATFORM_MACOS = 1
PLATFORM_IOS = 2
PLATFORM_TVOS = 3
PLATFORM_WATCHOS = 4
PLATFORM_BRIDGEOS = 5
PLATFORM_MACCATALYST = 6
PLATFORM_IOSSIMULATOR = 7
PLATFORM_TVOSSIMULATOR = 8
PLATFORM_WATCHOSSIMULATOR = 9
PLATFORM_DRIVERKIT = 10
PLATFORM_XROS = 11
PLATFORM_VISIONOS = 11
PLATFORM_XROSSIMULATOR = 12
PLATFORM_VISIONOSSIMULATOR = 12
_MACOS_ONLY_FRAMEWORKS = frozenset({'AppKit', 'AppleScriptKit', 'AppleScriptObjC', 'ApplicationServices', 'Automator', 'Carbon', 'Cocoa', 'Collaboration', 'CoreWLAN', 'DiscRecording', 'DiscRecordingUI', 'DiskArbitration', 'DVDPlayback', 'ExceptionHandling', 'FinderSync', 'GLUT', 'InputMethodKit', 'InstallerPlugins', 'OpenDirectory', 'OSAKit', 'PreferencePanes', 'Quartz', 'ScreenSaver', 'ScriptingBridge', 'SecurityInterface', 'SecurityUI', 'ServiceManagement', 'SyncServices', 'Virtualization', 'Tcl', 'Tk', 'TWAIN'})
EMBEDDED_APPLE_PLATFORMS = (PLATFORM_IOS, PLATFORM_IOSSIMULATOR, PLATFORM_TVOS, PLATFORM_TVOSSIMULATOR, PLATFORM_WATCHOS, PLATFORM_WATCHOSSIMULATOR, PLATFORM_XROS, PLATFORM_XROSSIMULATOR)
PLATFORM_NAMES = {PLATFORM_MACOS: 'macOS', PLATFORM_IOS: 'iOS', PLATFORM_TVOS: 'tvOS', PLATFORM_WATCHOS: 'watchOS', PLATFORM_BRIDGEOS: 'bridgeOS', PLATFORM_MACCATALYST: 'MacCatalyst', PLATFORM_IOSSIMULATOR: 'iOSSimulator', PLATFORM_TVOSSIMULATOR: 'tvOSSimulator', PLATFORM_WATCHOSSIMULATOR: 'watchOSSimulator', PLATFORM_DRIVERKIT: 'DriverKit', PLATFORM_XROS: 'visionOS', PLATFORM_XROSSIMULATOR: 'visionOSSimulator'}
KOLY_SIGNATURE = b'koly'
KOLY_VERSION = 4
KOLY_HEADER_SIZE = 512
XAR_MAGIC = b'xar!'
BOM_MAGIC = b'BOMStore'
AR_MAGIC = b'!<arch>\n'
MACHO_MAGIC_BYTES = frozenset({struct.pack('<I', MH_MAGIC_64), struct.pack('>I', MH_MAGIC_64), struct.pack('>I', FAT_MAGIC), struct.pack('<I', FAT_MAGIC), struct.pack('>I', FAT_MAGIC_64), struct.pack('<I', FAT_MAGIC_64)})
_ALLOWED_SYSTEM_PREFIXES = ('/System/Library/', '/usr/lib/')

class VerificationError(RuntimeError):
  pass

@dataclass(frozen=True)
class MachOSegmentInfo:
  name: str
  vmaddr: int
  vmsize: int
  fileoff: int
  filesize: int

@dataclass(frozen=True)
class MachODylibDep:
  cmd: int
  path: str

  @property
  def is_weak(self):
    return self.cmd in _WEAK_DYLIB_COMMANDS

@dataclass(frozen=True)
class MachOSliceInfo:
  cputype: int
  arch: str
  cpusubtype: int
  filetype: int
  ncmds: int
  build_platform: int | None
  minos: tuple[int, int, int] | None
  sdk: tuple[int, int, int] | None
  has_code_signature: bool
  code_signature_offset: int | None
  code_signature_size: int | None
  slice_offset: int = 0
  slice_size: int = 0
  segments: tuple[MachOSegmentInfo, ...] = field(default_factory=tuple)
  rpaths: tuple[str, ...] = field(default_factory=tuple)
  dylibs: tuple[MachODylibDep, ...] = field(default_factory=tuple)
  has_code_directory: bool = False
  has_entitlements_slot: bool = False
  symtab_stroff: int | None = None
  symtab_strsize: int = 0

@dataclass(frozen=True)
class MachOVerificationResult:
  path: Path
  is_universal: bool
  slices: tuple[MachOSliceInfo, ...]

  @property
  def archs(self):
    return tuple((s.arch for s in self.slices))

@dataclass(frozen=True)
class DmgVerificationResult:
  path: Path
  file_size: int
  version: int
  header_size: int
  data_fork_offset: int
  data_fork_length: int
  xml_offset: int
  xml_length: int
  sector_count: int
_THIN_MACHO_LE_MAGICS = frozenset({b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe'})
_THIN_MACHO_BE_MAGICS = frozenset({b'\xfe\xed\xfa\xcf', b'\xfe\xed\xfa\xce'})

def _is_linked_thin_macho_header(hdr):
  if len(hdr) < 4:
    return False
  magic = hdr[:4]
  if magic in _THIN_MACHO_LE_MAGICS:
    if len(hdr) >= 16:
      filetype = struct.unpack_from('<I', hdr, 12)[0]
      return filetype != 1
    return True
  if magic in _THIN_MACHO_BE_MAGICS:
    if len(hdr) >= 16:
      filetype = struct.unpack_from('>I', hdr, 12)[0]
      return filetype != 1
    return True
  return False

def is_macho_file(path):
  p = Path(path)
  if p.is_symlink() or not p.is_file():
    return False
  if p.suffix.lower() in ('.o', '.a', '.bc', '.class'):
    return False
  try:
    with open(p, 'rb') as fh:
      head = fh.read(32)
      if len(head) < 4 or head[:4] not in MACHO_MAGIC_BYTES:
        return False
      magic = head[:4]
      if magic in _THIN_MACHO_LE_MAGICS or magic in _THIN_MACHO_BE_MAGICS:
        return _is_linked_thin_macho_header(head)
      if len(head) < 8:
        return True
      is_le_fat = magic in (b'\xbe\xba\xfe\xca', b'\xbf\xba\xfe\xca')
      endian = '<' if is_le_fat else '>'
      nfat = struct.unpack_from(f'{endian}I', head, 4)[0]
      if nfat == 0 or nfat > 16:
        return False
      is_fat64 = magic in (b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca')
      if is_fat64 and len(head) >= 24:
        slice_off = struct.unpack_from(f'{endian}Q', head, 16)[0]
      elif not is_fat64 and len(head) >= 20:
        slice_off = struct.unpack_from(f'{endian}I', head, 16)[0]
      else:
        return True
      if slice_off == 0:
        return True
      fh.seek(slice_off)
      slice_hdr = fh.read(16)
      if not slice_hdr:
        return True
      return _is_linked_thin_macho_header(slice_hdr)
  except OSError:
    return False
_LLVM_BITCODE_MAGICS = frozenset({b'\xde\xc0\x17\x0b', b'BC\xc0\xde'})

def is_unsignable_fat_build_object(path):
  p = Path(path)
  if p.is_symlink() or not p.is_file():
    return False
  suffix = p.suffix.lower()
  if suffix not in ('.o', '.bc'):
    return False
  try:
    with open(p, 'rb') as fh:
      head = fh.read(32)
      if len(head) < 4:
        return False
      magic = head[:4]
      if magic in _LLVM_BITCODE_MAGICS:
        return True
      if magic in _THIN_MACHO_LE_MAGICS or magic in _THIN_MACHO_BE_MAGICS:
        return not _is_linked_thin_macho_header(head)
      if magic not in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca', b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca'):
        return False
      if len(head) < 20:
        return False
      is_le_fat = magic in (b'\xbe\xba\xfe\xca', b'\xbf\xba\xfe\xca')
      endian = '<' if is_le_fat else '>'
      nfat = struct.unpack_from(f'{endian}I', head, 4)[0]
      if nfat == 0 or nfat > 16:
        return False
      is_fat64 = magic in (b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca')
      slice_off = struct.unpack_from(f'{endian}Q', head, 16)[0] if is_fat64 and len(head) >= 24 else struct.unpack_from(f'{endian}I', head, 16)[0]
      if slice_off == 0:
        return False
      fh.seek(slice_off)
      slice_hdr = fh.read(16)
      if len(slice_hdr) < 4:
        return False
      if slice_hdr[:4] in _LLVM_BITCODE_MAGICS:
        return True
      return not _is_linked_thin_macho_header(slice_hdr)
  except OSError:
    return False

def prune_unsignable_bundle_build_objects(bundle_root):
  root = Path(bundle_root)
  removed = []
  if not root.is_dir():
    return removed
  for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
    dirnames[:] = [d for d in dirnames if not d.lower().endswith('.dsym')]
    cur = Path(dirpath)
    for fname in sorted(filenames):
      fpath = cur / fname
      if is_unsignable_fat_build_object(fpath):
        fpath.unlink(missing_ok=True)
        removed.append(fpath)
  return removed

def _parse_ver_str(raw):
  if not isinstance(raw, str) or not raw.strip():
    return None
  parts = [int(x) for x in raw.strip().split('.') if x.isdigit()]
  if not parts:
    return None
  while len(parts) < 3:
    parts.append(0)
  return (parts[0], parts[1], parts[2])

def _rust_slice_to_info(sd):
  dylibs = tuple((MachODylibDep(cmd=int(d['cmd']), path=str(d['path'])) for d in sd.get('dylibs') or [] if isinstance(d, dict)))
  rpaths = tuple((str(r) for r in sd.get('rpaths') or []))
  bp = sd.get('build_platform')
  stroff = sd.get('symtab_stroff')
  return MachOSliceInfo(cputype=int(sd['cputype']), arch=str(sd['arch']), cpusubtype=int(sd.get('cpusubtype', 0)), filetype=int(sd['filetype']), ncmds=0, build_platform=int(bp) if bp is not None else None, minos=_parse_ver_str(sd.get('minos')), sdk=_parse_ver_str(sd.get('sdk')), has_code_signature=bool(sd.get('has_code_signature')), code_signature_offset=None, code_signature_size=None, rpaths=rpaths, dylibs=dylibs, has_code_directory=bool(sd.get('has_code_directory')), has_entitlements_slot=bool(sd.get('has_entitlements_slot')), symtab_stroff=int(stroff) if stroff is not None else None, symtab_strsize=int(sd.get('symtab_strsize', 0)))

def _format_platform_arg(expected_platform, *, require_build_version=True):
  if not require_build_version or expected_platform is None:
    return 'any'
  if isinstance(expected_platform, int):
    return str(expected_platform)
  return ','.join((str(int(x)) for x in expected_platform))

def _format_filetypes_arg(allowed_filetypes):
  if allowed_filetypes is None:
    return None
  return [FILETYPE_NAMES.get(int(ft), str(int(ft))) for ft in allowed_filetypes]

def _is_within_root(candidate, bundle_root):
  try:
    candidate.resolve().relative_to(bundle_root.resolve())
    return True
  except ValueError:
    return False

def _is_valid_apple_app_bundle_dir(path: Path) -> bool:
  p = Path(path)
  if not p.is_dir() or p.suffix.lower() != '.app':
    return False
  return (
      (p / 'Contents' / 'Info.plist').is_file()
      or (p / 'Info.plist').is_file()
      or (p / 'Contents' / 'Frameworks').is_dir()
      or (p / 'Frameworks').is_dir()
      or (p / 'Contents' / 'MacOS').is_dir()
  )

def _resolve_enclosing_bundle_root(bundle_path: Path) -> Path:
  canon = Path(bundle_path).resolve()
  outermost = None
  for anc in canon.parents:
    if _is_valid_apple_app_bundle_dir(anc):
      outermost = anc
  return outermost.resolve() if outermost is not None else canon

def _resolve_at_path(raw, *, executable_dir, loader_dir, bundle_root, label, kind):
  if raw == '@executable_path' or raw.startswith('@executable_path/'):
    rel = raw[len('@executable_path'):].lstrip('/')
    resolved = (executable_dir / rel).resolve() if rel else executable_dir.resolve()
  elif raw == '@loader_path' or raw.startswith('@loader_path/'):
    rel = raw[len('@loader_path'):].lstrip('/')
    resolved = (loader_dir / rel).resolve() if rel else loader_dir.resolve()
  else:
    raise VerificationError(f'{label}: invalid {kind} {raw!r} (must start with @executable_path or @loader_path)')
  if bundle_root is not None and (not _is_within_root(resolved, bundle_root)):
    raise VerificationError(f'{label}: {kind} {raw!r} resolves to {resolved}, escaping bundle root {bundle_root.resolve()}')
  return resolved

def _read_macho_cputypes(path, cache):
  resolved = path.resolve()
  if resolved in cache:
    return cache[resolved]
  _is_uni, parsed = _parse_macho_slices_with_entitlements(resolved, strict_code_signature=False)
  cpus = {s.cputype for s, _ent in parsed}
  cache[resolved] = cpus
  return cpus

def _locate_bundle_main_executable(bundle, macho_files):
  info_candidates = (bundle / 'Contents' / 'Info.plist', bundle / 'Resources' / 'Info.plist', bundle / 'Versions' / 'Current' / 'Resources' / 'Info.plist', bundle / 'Info.plist')
  exec_name = ''
  for info_plist in info_candidates:
    if info_plist.is_file():
      try:
        parsed = plistlib.loads(info_plist.read_bytes())
        if isinstance(parsed, dict) and parsed.get('CFBundleExecutable'):
          exec_name = str(parsed['CFBundleExecutable']).strip()
          break
      except Exception:
        pass
  if exec_name:
    for cand in (bundle / 'Contents' / 'MacOS' / exec_name, bundle / 'Versions' / 'Current' / exec_name, bundle / exec_name):
      if cand.exists():
        resolved = cand.resolve()
        if is_macho_file(resolved):
          return resolved
  macos_dir = bundle / 'Contents' / 'MacOS'
  if macos_dir.is_dir():
    for mf in macho_files:
      if mf.parent.resolve() == macos_dir.resolve():
        return mf
  return macho_files[0] if macho_files else None

def is_ios_flat_app_bundle(bundle):
  return bundle.is_dir() and bundle.suffix.lower() == '.app' and (bundle / 'Info.plist').is_file() and (not (bundle / 'Contents' / 'Info.plist').is_file())

def _verify_ios_bundle_metadata(app_dir):
  info_path = app_dir / 'Info.plist'
  if not info_path.is_file():
    raise VerificationError(f'{app_dir}: missing iOS Info.plist')
  try:
    info = plistlib.loads(info_path.read_bytes())
  except Exception as exc:
    raise VerificationError(f'{info_path}: malformed Info.plist: {exc}') from exc
  if not isinstance(info, dict):
    raise VerificationError(f'{info_path}: Info.plist must be a dictionary')
  required_keys = ('CFBundleIdentifier', 'CFBundleExecutable', 'CFBundleShortVersionString', 'CFBundleVersion', 'MinimumOSVersion')
  missing = [k for k in required_keys if not str(info.get(k) or '').strip()]
  if missing:
    raise VerificationError(f"{info_path}: missing required iOS Info.plist key(s): {', '.join(missing)}")
  privacy_path = app_dir / 'PrivacyInfo.xcprivacy'
  if not privacy_path.is_file():
    raise VerificationError(f'{app_dir}: missing required PrivacyInfo.xcprivacy')
  try:
    privacy = plistlib.loads(privacy_path.read_bytes())
  except Exception as exc:
    raise VerificationError(f'{privacy_path}: malformed PrivacyInfo.xcprivacy: {exc}') from exc
  if not isinstance(privacy, dict):
    raise VerificationError(f'{privacy_path}: PrivacyInfo.xcprivacy must be a dictionary')
  icon_names = []
  icon_file = info.get('CFBundleIconFile')
  if isinstance(icon_file, str) and icon_file.strip():
    icon_names.append(icon_file.strip())
  icon_files = info.get('CFBundleIconFiles')
  if isinstance(icon_files, list):
    icon_names.extend((str(x).strip() for x in icon_files if str(x).strip()))
  for icon_name in icon_names:
    cand = app_dir / icon_name
    if not cand.is_file() and (not icon_name.lower().endswith('.png')):
      cand = app_dir / f'{icon_name}.png'
    if not cand.is_file():
      continue
    raw = cand.read_bytes()
    if len(raw) >= 24 and raw[:8] == b'\x89PNG\r\n\x1a\n':
      w, h = struct.unpack_from('>II', raw, 16)
      if w < 120 or h < 120:
        raise VerificationError(f'{cand}: iOS icon PNG dimensions {w}x{h} below required 120x120')
  return {'bundle_id': str(info['CFBundleIdentifier']), 'executable': str(info['CFBundleExecutable']), 'min_ios_version': str(info['MinimumOSVersion']), 'privacy_manifest': True}

def _safe_extract_zip_with_symlinks(archive_path, dest_dir):
  try:
    with zipfile.ZipFile(archive_path, 'r') as zf:
      for member in zf.infolist():
        norm = Path(member.filename)
        if norm.is_absolute() or '..' in norm.parts:
          raise VerificationError(f'{archive_path}: unsafe path in zip archive: {member.filename!r}')
        target = dest_dir / member.filename
        unix_mode = member.external_attr >> 16 & 61440
        if unix_mode == 40960:
          link_target = zf.read(member).decode('utf-8')
          target.parent.mkdir(parents=True, exist_ok=True)
          if target.exists() or target.is_symlink():
            target.unlink()
          try:
            os.symlink(link_target, target)
          except OSError:
            pass
        elif member.is_dir():
          target.mkdir(parents=True, exist_ok=True)
        else:
          target.parent.mkdir(parents=True, exist_ok=True)
          with zf.open(member, 'r') as src, open(target, 'wb') as dst:
            dst.write(src.read())
  except zipfile.BadZipFile as exc:
    raise VerificationError(f'{archive_path}: invalid zip archive: {exc}') from exc
_SYNTHETIC_STUB_MARKERS = (b'__apple_cross_stub__', b'APPLE_CROSS_SYNTHETIC_STUB', b'apple-cross synthetic stub', b'synthetic placeholder stub')
_UI_STACK_MIN_BYTES = {'rn': 6 * 1024 * 1024, 'expo': 6 * 1024 * 1024, 'kmp': 4 * 1024 * 1024}

def _collect_ui_tree_classes(node, classes, texts):
  if isinstance(node, dict):
    for k in ('class', 'className', 'type', 'viewClass', 'elementType', 'name'):
      v = node.get(k)
      if isinstance(v, str) and v.strip():
        classes.add(v.strip())
    for k in ('text', 'label', 'title', 'value'):
      v = node.get(k)
      if isinstance(v, str) and v.strip():
        texts.append(v.strip())
    for k in ('children', 'subviews', 'nodes', 'elements', 'windows'):
      sub = node.get(k)
      if isinstance(sub, list):
        for child in sub:
          _collect_ui_tree_classes(child, classes, texts)
    for v in node.values():
      if isinstance(v, (dict, list)):
        _collect_ui_tree_classes(v, classes, texts)
  elif isinstance(node, list):
    for item in node:
      _collect_ui_tree_classes(item, classes, texts)

def verify_authentic_ui_tree(ui_tree, *, ui_stack='auto'):
  raw_text = ''
  classes = set()
  texts = []
  if isinstance(ui_tree, (str, Path)) and Path(str(ui_tree)).is_file():
    raw_text = Path(str(ui_tree)).read_text(encoding='utf-8', errors='replace')
    try:
      parsed = json.loads(raw_text)
      _collect_ui_tree_classes(parsed, classes, texts)
    except json.JSONDecodeError:
      classes.update(re.findall('\\b(?:UI|RCT|Flutter|WK|GLK|MTK|NS|SwiftUI)[A-Za-z0-9_]+\\b', raw_text))
  elif isinstance(ui_tree, (Mapping, list, tuple)):
    _collect_ui_tree_classes(ui_tree, classes, texts)
    raw_text = json.dumps(ui_tree)
  else:
    raw_text = str(ui_tree)
    try:
      parsed = json.loads(raw_text)
      _collect_ui_tree_classes(parsed, classes, texts)
    except json.JSONDecodeError:
      classes.update(re.findall('\\b(?:UI|RCT|Flutter|WK|GLK|MTK|NS|SwiftUI)[A-Za-z0-9_]+\\b', raw_text))
  lower_blob = (raw_text + '\n' + '\n'.join(texts)).lower()
  for marker in _SYNTHETIC_STUB_MARKERS:
    if marker.decode('ascii', errors='ignore').lower() in lower_blob:
      raise VerificationError(f"Anti-stub UI tree check failed: synthetic stub marker {marker.decode('ascii', errors='ignore')!r} detected.")
  stack = (ui_stack or 'auto').strip().lower()
  if stack == 'flutter':
    if not any(('FlutterView' in c or c == 'FlutterSurfaceView' for c in classes)):
      raise VerificationError(f"{_ac_get_tpl('tpl_313')}{sorted(classes)[:12]}")
  elif stack in ('rn', 'expo'):
    if not any((c.startswith('RCT') or 'RNCSafeArea' in c or 'Fabric' in c for c in classes)):
      raise VerificationError(f'Anti-stub UI tree check failed ({stack}): expected RCT* view class in UI tree, got classes={sorted(classes)[:12]}')
  else:
    non_trivial = {c for c in classes if c not in ('UIWindow', 'UIView', 'UILabel', 'UITransitionView', 'UIDropShadowView', 'UILayoutContainerView')}
    if classes and (not non_trivial) and any(('stub' in t.lower() or 'placeholder' in t.lower() for t in texts)):
      raise VerificationError(_ac_get_tpl('tpl_314'))
  return {'ui_stack': stack, 'detected_classes': sorted(classes), 'authentic_ui_tree': True}

def _detect_bundle_ui_stack(bundle_dir, main_exe):
  fw_dir = bundle_dir / 'Frameworks'
  if (fw_dir / 'Flutter.framework').is_dir() or (bundle_dir / 'flutter_assets').is_dir():
    return 'flutter'
  if (fw_dir / 'React.framework').is_dir() or (fw_dir / 'hermes.framework').is_dir() or (bundle_dir / 'main.jsbundle').is_file():
    return 'rn'
  if main_exe is not None and main_exe.is_file():
    try:
      head = main_exe.read_bytes()
      if b'RCTBridge' in head or b'React.framework' in head or b'EXAppDelegate' in head:
        return 'rn'
      if b'FlutterEngine' in head or b'Flutter.framework' in head:
        return 'flutter'
    except OSError:
      pass
  return 'uikit'

def verify_authentic_ui_bundle(bundle_dir, *, ui_stack='auto', min_bytes=None, ui_tree_path=None, main_exe=None):
  stack = (ui_stack or 'auto').strip().lower()
  if stack == 'auto':
    stack = _detect_bundle_ui_stack(bundle_dir, main_exe)
  if main_exe is None:
    machos = [Path(r) / f for r, _ds, fs in os.walk(bundle_dir, followlinks=False) for f in sorted(fs) if is_macho_file(Path(r) / f)]
    main_exe = _locate_bundle_main_executable(bundle_dir, sorted(machos))
  if main_exe is None or not main_exe.is_file():
    raise VerificationError(f'{bundle_dir}: anti-stub gate could not locate main Mach-O executable')
  exe_bytes = main_exe.read_bytes()
  for marker in _SYNTHETIC_STUB_MARKERS:
    if marker in exe_bytes:
      raise VerificationError(f"{main_exe}: anti-stub gate rejected synthetic stub marker {marker.decode('ascii', errors='ignore')!r}")
  exe_size = len(exe_bytes)
  payload_size = exe_size
  fw_dir = bundle_dir / 'Frameworks'
  if fw_dir.is_dir():
    for item in fw_dir.rglob('*'):
      if item.is_file() and (not item.is_symlink()):
        payload_size += item.stat().st_size
  eff_min = min_bytes if min_bytes is not None and min_bytes > 0 else _UI_STACK_MIN_BYTES.get(stack)
  if eff_min is not None and max(exe_size, payload_size) < eff_min:
    raise VerificationError(f'{bundle_dir}: anti-stub gate ({stack}) size {max(exe_size, payload_size)} bytes < minimum required {eff_min} bytes')
  if stack == 'flutter':
    has_flutter_fw = (fw_dir / 'Flutter.framework').is_dir()
    has_app_fw = (fw_dir / 'App.framework').is_dir()
    has_kernel_blob = (bundle_dir / 'flutter_assets' / 'kernel_blob.bin').is_file() or any(bundle_dir.rglob('kernel_blob.bin'))
    if not has_flutter_fw:
      raise VerificationError(f'{bundle_dir}: anti-stub gate (flutter) missing Frameworks/Flutter.framework')
    if not (has_app_fw or has_kernel_blob):
      raise VerificationError(f"{bundle_dir}{_ac_get_tpl('tpl_315')}")
  elif stack in ('rn', 'expo'):
    has_react = (fw_dir / 'React.framework').is_dir() or (fw_dir / 'hermes.framework').is_dir() or (fw_dir / 'hermesvm.framework').is_dir() or (b'React.framework' in exe_bytes) or (b'RCTBridge' in exe_bytes) or (b'RCTRootView' in exe_bytes) or (b'facebook::react' in exe_bytes) or (bundle_dir / 'main.jsbundle').is_file()
    if not has_react:
      raise VerificationError(f'{bundle_dir}: anti-stub gate ({stack}) missing React/Hermes linkage or main.jsbundle')
  if is_ios_flat_app_bundle(bundle_dir):
    if b'ApplicationServices.framework' in exe_bytes:
      raise VerificationError(f'{main_exe}: anti-stub gate rejected macOS-only ApplicationServices linkage in iOS binary')
    check_bins = [main_exe]
    plugins_dir = bundle_dir / 'PlugIns'
    if plugins_dir.is_dir():
      for appex in sorted(plugins_dir.glob('*.appex')):
        if appex.is_dir():
          for cand in sorted(appex.iterdir()):
            if cand.is_file() and is_macho_file(cand):
              check_bins.append(cand)
    for bin_p in check_bins:
      try:
        _u, parsed_slices = _parse_macho_slices_with_entitlements(bin_p, strict_code_signature=False)
        for _sl, ent_xml in parsed_slices:
          if ent_xml and (b'$(' in ent_xml or b'${' in ent_xml):
            raise VerificationError(f"{bin_p}{_ac_get_tpl('tpl_316')}")
      except VerificationError:
        raise
      except Exception:
        pass
  tree_report = {}
  if ui_tree_path is not None and str(ui_tree_path).strip():
    tree_report = verify_authentic_ui_tree(ui_tree_path, ui_stack=stack)
  return {'authentic_ui': True, 'ui_stack': stack, 'main_binary_bytes': exe_size, 'payload_bytes': payload_size, **tree_report}

def verify_ipa(ipa_path, *, expected_arches=None, require_signed=True, check_linkage=True, check_nested=True, entitlements_path=None, require_authentic_ui=False, ui_stack='auto', min_bytes=None, ui_tree_path=None):
  archive = Path(ipa_path)
  if not archive.is_file():
    raise VerificationError(f'IPA/TIPA file does not exist: {archive}')
  with tempfile.TemporaryDirectory(prefix='macos-cross-ipa-verify-') as tmp:
    tmp_root = Path(tmp)
    _safe_extract_zip_with_symlinks(archive, tmp_root)
    payload_dir = tmp_root / 'Payload'
    if not payload_dir.is_dir():
      raise VerificationError(f'{archive}: missing Payload/ directory')
    app_dirs = sorted((x for x in payload_dir.iterdir() if x.is_dir() and x.suffix.lower() == '.app'))
    if not app_dirs:
      raise VerificationError(f'{archive}: no .app bundle found under Payload/')
    app_dir = app_dirs[0]
    meta = _verify_ios_bundle_metadata(app_dir)
    results = verify_bundle(app_dir, expected_arches=expected_arches, require_signed=require_signed, check_linkage=check_linkage, check_nested=check_nested, check_entitlements_path=entitlements_path, expected_platform=EMBEDDED_APPLE_PLATFORMS, strict_code_signature=require_signed, require_authentic_ui=require_authentic_ui, ui_stack=ui_stack, min_bytes=min_bytes, ui_tree_path=ui_tree_path)
    auth_meta = {}
    if require_authentic_ui:
      auth_meta = verify_authentic_ui_bundle(app_dir, ui_stack=ui_stack, min_bytes=min_bytes, ui_tree_path=ui_tree_path)
    return {'format': 'ipa' if archive.name.lower().endswith('.ipa') else 'tipa', 'path': str(archive), 'app_name': app_dir.name, 'verified_macho_count': len(results), 'arches': sorted({a for r in results for a in r.archs}), 'signed': all((all((s.has_code_signature for s in r.slices)) for r in results)), **meta, **auth_meta}

def _normalize_rust_macho_err(raw_err):
  if 'stroff' in raw_err and '8' in raw_err and ('mis-aligned LINKEDIT string pool' not in raw_err):
    return f'{raw_err} (mis-aligned LINKEDIT string pool)'
  return raw_err

def verify_entitlements_slot(path, expected_entitlements_path=None):
  from src.rust_core import ensure_rust_core_binary_required, run_rust_macho_verify
  p = Path(path)
  raw = p.read_bytes()
  slots = []
  pos = 0
  magic_be = struct.pack('>I', CSMAGIC_EMBEDDED_ENTITLEMENTS)
  while True:
    idx = raw.find(magic_be, pos)
    if idx < 0 or idx + 8 > len(raw):
      break
    slen = struct.unpack_from('>I', raw, idx + 4)[0]
    if 8 <= slen <= len(raw) - idx:
      body = raw[idx + 8:idx + slen]
      if b'<plist' in body or b'<!DOCTYPE plist' in body:
        slots.append(plistlib.loads(body))
    pos = idx + 4
  if not slots:
    raise VerificationError(f'{p}: missing embedded entitlements slot (0x{CSMAGIC_EMBEDDED_ENTITLEMENTS:08x})')
  if expected_entitlements_path is not None and str(expected_entitlements_path).strip():
    exp_p = Path(expected_entitlements_path)
    res = run_rust_macho_verify([p], platform='any', require_codesign=True, check_linkage=False, check_nested=False, entitlements=exp_p, binary=ensure_rust_core_binary_required())
    if isinstance(res, dict) and res.get('ok') is False:
      errs = res.get('errors') or ([res.get('error')] if res.get('error') else ['entitlements mismatch'])
      raise VerificationError('; '.join((str(e) for e in errs)))
    exp_dict = plistlib.loads(exp_p.read_bytes())
    for sl in slots:
      for k, v in exp_dict.items():
        if sl.get(k) != v:
          raise VerificationError(f'{p}: embedded entitlements mismatch on key {k!r}: {sl.get(k)!r} != {v!r}')
  m_info = verify_macho(p, expected_platform=None, require_build_version=False, require_code_signature=True)
  slice_map = {sl_info.arch: slots[min(idx, len(slots) - 1)] for idx, sl_info in enumerate(m_info.slices)}
  return {'path': str(p), 'slice_count': len(slice_map), 'slices': list(slice_map.keys()), 'entitlements': slice_map}

def verify_macho_linkage(binary_path, *, bundle_root=None, executable_dir=None, extra_rpaths=()):
  from src.rust_core import ensure_rust_core_binary_required, run_rust_macho_verify
  p = Path(binary_path)
  b_root = Path(bundle_root) if bundle_root is not None else None
  e_dir = Path(executable_dir) if executable_dir is not None else p.parent
  res = run_rust_macho_verify([p], platform='any', require_codesign=False, check_linkage=True, check_nested=False, bundle_root=b_root, executable_dir=e_dir, binary=ensure_rust_core_binary_required())
  if not isinstance(res, dict) or res.get('ok') is not True:
    errs = res.get('errors') or ([res.get('error')] if res.get('error') else ['Mach-O linkage check failed']) if isinstance(res, dict) else [str(res)]
    msg = '; '.join((str(e) for e in errs))
    if extra_rpaths and '@rpath/' in msg:
      files = res.get('files') or [] if isinstance(res, dict) else []
      deps = [d.get('name', '') for f in files for s in f.get('slices') or [] for d in s.get('dylibs') or []]
      unresolved = []
      for dep in deps:
        if dep.startswith('@rpath/'):
          rel = dep[len('@rpath/'):]
          if not any(((Path(rp) / rel).exists() for rp in extra_rpaths)):
            unresolved.append(dep)
      if not unresolved and 'macOS-only' not in msg:
        return deps
    raise VerificationError(_normalize_rust_macho_err(msg))
  files = res.get('files') or []
  return [str(d.get('name', '')) for f in files for s in f.get('slices') or [] for d in s.get('dylibs') or []]

def verify_macho(path, *, expected_archs=None, expected_platform=PLATFORM_MACOS, allowed_filetypes=None, require_code_signature=True, require_build_version=True, strict_code_signature=False):
  from src.rust_core import ensure_rust_core_binary_required, run_rust_macho_verify
  file_path = Path(path)
  if not file_path.is_file():
    raise VerificationError(f'Mach-O file does not exist: {file_path}')
  res = run_rust_macho_verify([file_path], arches=expected_archs, platform=_format_platform_arg(expected_platform, require_build_version=require_build_version), filetypes=_format_filetypes_arg(allowed_filetypes), require_codesign=require_code_signature, strict_codesign=strict_code_signature, check_linkage=False, check_nested=False, binary=ensure_rust_core_binary_required())
  if not isinstance(res, dict) or res.get('ok') is not True or (not res.get('files')):
    errs = res.get('errors') or ([res.get('error')] if res.get('error') else ['Mach-O verification failed']) if isinstance(res, dict) else [str(res)]
    raise VerificationError(_normalize_rust_macho_err('; '.join((str(e) for e in errs))))
  f0 = res['files'][0]
  sls = tuple((_rust_slice_to_info(s) for s in f0.get('slices') or []))
  if require_build_version and any((s.build_platform is None for s in sls)):
    raise VerificationError(f'{file_path}: missing LC_BUILD_VERSION (0x{LC_BUILD_VERSION:02x}) load command')
  return MachOVerificationResult(path=file_path, is_universal=bool(f0.get('is_universal')), slices=sls)

def verify_bundle(bundle_path, *, expected_arches=None, require_signed=False, check_linkage=True, check_nested=True, check_entitlements_path=None, expected_platform=PLATFORM_MACOS, allowed_filetypes=None, require_code_signature=None, strict_code_signature=False, require_authentic_ui=False, ui_stack='auto', min_bytes=None, ui_tree_path=None, bundle_root=None):
  from src.rust_core import ensure_rust_core_binary_required, run_rust_macho_verify
  bundle = Path(bundle_path)
  if not bundle.is_dir():
    raise VerificationError(f'Bundle directory does not exist: {bundle}')
  macho_files = sorted((Path(r) / f for r, _d, files in os.walk(bundle, followlinks=False) for f in sorted(files) if is_macho_file(Path(r) / f)))
  if not macho_files:
    raise VerificationError(f'No Mach-O binaries found inside {bundle}')
  main_exe = _locate_bundle_main_executable(bundle, macho_files)
  effective_signed = require_code_signature if require_code_signature is not None else require_signed
  explicit_root = Path(bundle_root) if bundle_root is not None else None
  res = run_rust_macho_verify([bundle], arches=expected_arches, platform=_format_platform_arg(expected_platform, require_build_version=True), filetypes=_format_filetypes_arg(allowed_filetypes), require_codesign=effective_signed, strict_codesign=strict_code_signature, check_linkage=check_linkage, check_nested=check_nested, bundle_root=explicit_root, require_authentic_ui=require_authentic_ui, ui_stack=ui_stack if require_authentic_ui else '', min_bytes=min_bytes if require_authentic_ui else None, binary=ensure_rust_core_binary_required())
  if not isinstance(res, dict) or res.get('ok') is not True or (not res.get('files')):
    errs = res.get('errors') or ([res.get('error')] if res.get('error') else ['Bundle verification failed']) if isinstance(res, dict) else [str(res)]
    raise VerificationError(_normalize_rust_macho_err('; '.join((str(e) for e in errs))))
  out_results = [MachOVerificationResult(path=Path(f['path']), is_universal=bool(f.get('is_universal')), slices=tuple((_rust_slice_to_info(s) for s in f.get('slices') or []))) for f in res['files']]
  if check_entitlements_path is not None and str(check_entitlements_path).strip():
    if main_exe is None:
      raise VerificationError(f'{bundle}: cannot locate main executable for entitlements check')
    verify_entitlements_slot(main_exe, check_entitlements_path)
  if ui_tree_path is not None and str(ui_tree_path).strip():
    verify_authentic_ui_tree(Path(ui_tree_path), ui_stack=ui_stack)
  return out_results

def verify_app_bundle(app_path, *, expected_platform=PLATFORM_MACOS, require_code_signature=True):
  return verify_bundle(app_path, expected_platform=expected_platform, require_code_signature=require_code_signature)

def verify_dmg(path, *, max_size_bytes=None, deep_payload=False):
  file_path = Path(path)
  if not file_path.is_file():
    raise VerificationError(f'DMG file does not exist: {file_path}')
  file_size = file_path.stat().st_size
  if file_size < KOLY_HEADER_SIZE:
    raise VerificationError(f'{file_path}: file too small ({file_size} bytes) to contain a 512-byte UDIF koly trailer')
  if max_size_bytes is not None and file_size > max_size_bytes:
    raise VerificationError(f'{file_path}: DMG size {file_size} bytes exceeds max allowed {max_size_bytes} bytes')
  with open(file_path, 'rb') as fh:
    fh.seek(file_size - KOLY_HEADER_SIZE)
    trailer = fh.read(KOLY_HEADER_SIZE)
    if len(trailer) != KOLY_HEADER_SIZE:
      raise VerificationError(f'{file_path}: failed to read 512-byte EOF trailer')
    signature = trailer[0:4]
    if signature != KOLY_SIGNATURE:
      raise VerificationError(f'{file_path}: invalid UDIF trailer signature {signature!r} (expected {KOLY_SIGNATURE!r})')
    version, header_size, _flags = struct.unpack_from('>III', trailer, 4)
    if version != KOLY_VERSION:
      raise VerificationError(f'{file_path}: unsupported UDIF koly version {version} (expected {KOLY_VERSION})')
    if header_size != KOLY_HEADER_SIZE:
      raise VerificationError(f'{file_path}: invalid UDIF koly header_size {header_size} (expected {KOLY_HEADER_SIZE})')
    _running_data_off, data_fork_offset, data_fork_length = struct.unpack_from('>QQQ', trailer, 16)
    xml_offset, xml_length = struct.unpack_from('>QQ', trailer, 216)
    sector_count = struct.unpack_from('>Q', trailer, 492)[0]
    payload_limit = file_size - KOLY_HEADER_SIZE
    if data_fork_length == 0 or data_fork_offset + data_fork_length > payload_limit:
      raise VerificationError(f'{file_path}: invalid UDIF data fork range (offset={data_fork_offset}, length={data_fork_length}, limit={payload_limit})')
    if xml_length == 0 or xml_offset + xml_length > payload_limit:
      raise VerificationError(f'{file_path}: invalid UDIF XML fork range (offset={xml_offset}, length={xml_length}, limit={payload_limit})')
    if data_fork_offset < xml_offset + xml_length and xml_offset < data_fork_offset + data_fork_length:
      raise VerificationError(f'{file_path}: UDIF data fork and XML fork overlap (data={data_fork_offset}..{data_fork_offset + data_fork_length}, xml={xml_offset}..{xml_offset + xml_length})')
    fh.seek(xml_offset)
    xml_head = fh.read(min(xml_length, 4096))
    if b'<plist' not in xml_head:
      raise VerificationError(f'{file_path}: UDIF XML fork at offset {xml_offset} does not contain a plist header')
  if deep_payload:
    from src.udif_dmg_writer import UdzoFormatError, verify_udzo_payload
    try:
      verify_udzo_payload(file_path)
    except UdzoFormatError as exc:
      raise VerificationError(str(exc)) from exc
  return DmgVerificationResult(path=file_path, file_size=file_size, version=version, header_size=header_size, data_fork_offset=data_fork_offset, data_fork_length=data_fork_length, xml_offset=xml_offset, xml_length=xml_length, sector_count=sector_count)

def verify_pkg(pkg_path):
  path = Path(pkg_path)
  if not path.is_file():
    raise VerificationError(f'Flat .pkg file does not exist: {path}')
  with open(path, 'rb') as fp:
    header = fp.read(28)
    if len(header) != 28:
      raise VerificationError(f'{path}: truncated XAR header')
    magic, header_size, xar_version, toc_comp_len, toc_uncomp_len, _alg = struct.unpack('>4sHHQQI', header)
    if magic != XAR_MAGIC:
      raise VerificationError(f'{path}: invalid XAR magic {magic!r} (expected {XAR_MAGIC!r})')
    if header_size < 28:
      raise VerificationError(f'{path}: invalid XAR header_size {header_size}')
    fp.seek(header_size)
    toc_compressed = fp.read(toc_comp_len)
    if len(toc_compressed) != toc_comp_len:
      raise VerificationError(f'{path}: truncated XAR compressed TOC')
    try:
      toc_xml_bytes = zlib.decompress(toc_compressed)
    except zlib.error as exc:
      raise VerificationError(f'{path}: failed to decompress XAR TOC: {exc}') from exc
    if len(toc_xml_bytes) != toc_uncomp_len:
      raise VerificationError(f'{path}: XAR TOC uncompressed length mismatch (got {len(toc_xml_bytes)}, expected {toc_uncomp_len})')
    heap_offset = header_size + toc_comp_len
    try:
      root = ET.fromstring(toc_xml_bytes)
    except ET.ParseError as exc:
      raise VerificationError(f'{path}: malformed XAR TOC XML: {exc}') from exc
    toc_el = root.find('toc')
    if toc_el is None:
      raise VerificationError(f'{path}: XAR TOC XML missing <toc> element')
    signed = toc_el.find('signature') is not None or toc_el.find('x-signature') is not None
    files = []
    has_package_info = False
    has_payload = False
    has_bom = False
    bom_magic_ok = False
    for file_el in toc_el.iter('file'):
      name = (file_el.findtext('name') or '').strip()
      ftype = (file_el.findtext('type') or '').strip()
      if not name:
        continue
      files.append(name)
      if ftype != 'file':
        continue
      data_el = file_el.find('data')
      if name == 'PackageInfo':
        has_package_info = True
      elif name == 'Payload':
        if data_el is None or int(data_el.findtext('length') or '0') <= 0:
          raise VerificationError(f'{path}: empty Payload entry in XAR TOC')
        has_payload = True
      elif name == 'Bom':
        has_bom = True
        if data_el is not None:
          rel_off = int(data_el.findtext('offset') or '0')
          length = int(data_el.findtext('length') or '0')
          fp.seek(heap_offset + rel_off)
          bom_head = fp.read(min(length, 8))
          if bom_head == BOM_MAGIC:
            bom_magic_ok = True
  if not has_package_info:
    raise VerificationError(f'{path}: Flat .pkg missing PackageInfo')
  if not has_payload:
    raise VerificationError(f'{path}: Flat .pkg missing Payload')
  if not has_bom or not bom_magic_ok:
    raise VerificationError(f'{path}: Flat .pkg missing valid Bom (BOMStore magic)')
  return {'format': 'pkg', 'path': str(path), 'xar_version': xar_version, 'files': files, 'has_package_info': has_package_info, 'has_bom': has_bom, 'has_payload': has_payload, 'signed': signed}

def _inspect_ar_member_arches(ar_bytes, label):
  if not ar_bytes.startswith(AR_MAGIC):
    raise VerificationError(f'{label}: invalid static archive magic (expected !<arch>\\n)')
  arches = set()
  pos = len(AR_MAGIC)
  total = len(ar_bytes)
  while pos + 60 <= total:
    hdr = ar_bytes[pos:pos + 60]
    if hdr[58:60] != b'`\n':
      raise VerificationError(f'{label}: malformed ar member header at offset {pos}')
    name_field = hdr[0:16].decode('ascii', errors='replace').strip()
    size_str = hdr[48:58].decode('ascii', errors='replace').strip()
    try:
      member_size = int(size_str)
    except ValueError as exc:
      raise VerificationError(f'{label}: invalid ar member size {size_str!r} at offset {pos}') from exc
    data_start = pos + 60
    data_end = data_start + member_size
    if data_end > total:
      raise VerificationError(f'{label}: truncated ar member at offset {pos}')
    member_data = ar_bytes[data_start:data_end]
    payload = member_data
    if name_field.startswith('#1/'):
      try:
        ext_len = int(name_field[3:])
        payload = member_data[ext_len:]
      except ValueError:
        pass
    if len(payload) >= 8:
      le_magic = struct.unpack_from('<I', payload, 0)[0]
      be_magic = struct.unpack_from('>I', payload, 0)[0]
      if le_magic == MH_MAGIC_64:
        cputype = struct.unpack_from('<I', payload, 4)[0]
        if cputype in CPU_TYPE_NAMES:
          arches.add(CPU_TYPE_NAMES[cputype])
      elif be_magic == MH_MAGIC_64:
        cputype = struct.unpack_from('>I', payload, 4)[0]
        if cputype in CPU_TYPE_NAMES:
          arches.add(CPU_TYPE_NAMES[cputype])
    pos = data_end + (member_size & 1)
  return arches

def _inspect_binary_or_archive_arches(path):
  if not path.is_file():
    raise VerificationError(f'XCFramework slice binary not found: {path}')
  raw = path.read_bytes()
  if len(raw) < 8:
    raise VerificationError(f'{path}: slice binary too small ({len(raw)} bytes)')
  if raw.startswith(AR_MAGIC):
    return _inspect_ar_member_arches(raw, str(path))
  be_magic = struct.unpack_from('>I', raw, 0)[0]
  le_magic = struct.unpack_from('<I', raw, 0)[0]
  if be_magic in (FAT_MAGIC, FAT_MAGIC_64) or le_magic in (FAT_MAGIC, FAT_MAGIC_64):
    fat_endian = '>' if be_magic in (FAT_MAGIC, FAT_MAGIC_64) else '<'
    is_fat64 = be_magic == FAT_MAGIC_64 or le_magic == FAT_MAGIC_64
    _, nfat = struct.unpack_from(f'{fat_endian}II', raw, 0)
    entry_size = 32 if is_fat64 else 20
    arches = set()
    for idx in range(nfat):
      entry_off = 8 + idx * entry_size
      if is_fat64:
        fat_cpu, _sub, s_off, s_sz, _al, _res = struct.unpack_from(f'{fat_endian}IIQQII', raw, entry_off)
      else:
        fat_cpu, _sub, s_off, s_sz, _al = struct.unpack_from(f'{fat_endian}IIIII', raw, entry_off)
      slice_bytes = raw[s_off:s_off + s_sz]
      if slice_bytes.startswith(AR_MAGIC):
        sub_arches = _inspect_ar_member_arches(slice_bytes, f'{path}[slice {idx}]')
        if sub_arches:
          arches.update(sub_arches)
        elif fat_cpu in CPU_TYPE_NAMES:
          arches.add(CPU_TYPE_NAMES[fat_cpu])
      elif fat_cpu in CPU_TYPE_NAMES:
        arches.add(CPU_TYPE_NAMES[fat_cpu])
    return arches
  if le_magic == MH_MAGIC_64 or be_magic == MH_MAGIC_64:
    res = verify_macho(path, expected_platform=None, require_code_signature=False, require_build_version=False)
    return set(res.archs)
  raise VerificationError(f"{path}{_ac_get_tpl('tpl_303')}")

def _verify_xcframework_dir(xcf_dir, *, expected_arches=None):
  info_plist = xcf_dir / 'Info.plist'
  if not info_plist.is_file():
    raise VerificationError(f'{xcf_dir}: missing XCFramework Info.plist')
  try:
    info = plistlib.loads(info_plist.read_bytes())
  except Exception as exc:
    raise VerificationError(f'{info_plist}: malformed Info.plist: {exc}') from exc
  if not isinstance(info, dict) or info.get('CFBundlePackageType') != 'XFWK':
    raise VerificationError(f"{info_plist}: expected CFBundlePackageType == 'XFWK'")
  avail = info.get('AvailableLibraries')
  if not isinstance(avail, list) or not avail:
    raise VerificationError(f'{info_plist}: AvailableLibraries must be a non-empty list')
  verified_slices = []
  all_arches = set()
  for entry in avail:
    if not isinstance(entry, dict):
      raise VerificationError(f'{info_plist}: invalid AvailableLibraries entry')
    lib_id = str(entry.get('LibraryIdentifier') or '').strip()
    lib_path = str(entry.get('LibraryPath') or '').strip()
    bin_path = str(entry.get('BinaryPath') or '').strip()
    declared_arches = [str(a).strip() for a in entry.get('SupportedArchitectures') or []]
    platform = str(entry.get('SupportedPlatform') or '').strip()
    if not lib_id or not lib_path or (not declared_arches) or (not platform):
      raise VerificationError(f'{info_plist}: incomplete AvailableLibraries entry for {lib_id!r}')
    slice_root = xcf_dir / lib_id
    if bin_path:
      candidate = slice_root / bin_path
    else:
      lib_fs = slice_root / lib_path
      if lib_fs.is_dir() and lib_fs.suffix.lower() == '.framework':
        candidate = lib_fs / lib_fs.stem
      else:
        candidate = lib_fs
    if not candidate.exists():
      raise VerificationError(f'{xcf_dir}: slice {lib_id!r} binary missing at {candidate}')
    actual_arches = _inspect_binary_or_archive_arches(candidate.resolve())
    declared_set = set(declared_arches)
    if actual_arches and (not declared_set.issubset(actual_arches)):
      raise VerificationError(f'{xcf_dir}: slice {lib_id!r} architecture mismatch: declared {sorted(declared_set)}, found {sorted(actual_arches)}')
    all_arches.update(actual_arches or declared_set)
    verified_slices.append({'id': lib_id, 'platform': platform, 'declared_arches': declared_arches, 'actual_arches': sorted(actual_arches), 'binary': str(candidate)})
  if expected_arches is not None:
    normalized_expected = set()
    for name in expected_arches:
      key = name.strip().lower()
      if key == 'universal':
        normalized_expected.update({'arm64', 'x86_64'})
      elif key in ARCH_TO_CPU_TYPE:
        normalized_expected.add(CPU_TYPE_NAMES[ARCH_TO_CPU_TYPE[key]])
      else:
        raise VerificationError(f'Unknown expected architecture: {name!r}')
    if not normalized_expected.issubset(all_arches):
      raise VerificationError(f'{xcf_dir}: XCFramework missing expected architectures {sorted(normalized_expected - all_arches)} (found {sorted(all_arches)})')
  return {'format': 'xcframework', 'path': str(xcf_dir), 'slices': verified_slices, 'arches': sorted(all_arches)}

def verify_xcframework(xcframework_path, *, expected_arches=None):
  target = Path(xcframework_path)
  if not target.exists():
    raise VerificationError(f'XCFramework path does not exist: {target}')
  if target.is_dir():
    return _verify_xcframework_dir(target, expected_arches=expected_arches)
  if target.is_file() and target.name.lower().endswith('.zip'):
    with tempfile.TemporaryDirectory(prefix='macos-cross-xcf-verify-') as tmp:
      tmp_root = Path(tmp)
      try:
        with zipfile.ZipFile(target, 'r') as zf:
          for member in zf.infolist():
            norm = Path(member.filename)
            if norm.is_absolute() or '..' in norm.parts:
              raise VerificationError(f'{target}: unsafe path in zip archive: {member.filename!r}')
          zf.extractall(tmp_root)
      except zipfile.BadZipFile as exc:
        raise VerificationError(f'{target}: invalid zip archive: {exc}') from exc
      xcf_dirs = sorted((p for p in tmp_root.rglob('*.xcframework') if p.is_dir()))
      if not xcf_dirs:
        raise VerificationError(f'{target}: zip archive does not contain an .xcframework directory')
      res = _verify_xcframework_dir(xcf_dirs[0], expected_arches=expected_arches)
      res['path'] = str(target)
      return res
  raise VerificationError(f'{target}: expected an .xcframework directory or .xcframework.zip file')

def verify_artifact_path(target_path, *, expected_arches=None, require_signed=False, check_linkage=True, check_nested=True, entitlements_path=None, expected_platform=PLATFORM_MACOS, require_authentic_ui=False, ui_stack='auto', min_bytes=None, ui_tree_path=None):
  target = Path(target_path)
  if not target.exists():
    raise VerificationError(f'Artifact path does not exist: {target}')
  lower_name = target.name.lower()
  if lower_name.endswith('.ipa') or lower_name.endswith('.tipa'):
    return verify_ipa(target, expected_arches=expected_arches, require_signed=require_signed, check_linkage=check_linkage, check_nested=check_nested, entitlements_path=entitlements_path, require_authentic_ui=require_authentic_ui, ui_stack=ui_stack, min_bytes=min_bytes, ui_tree_path=ui_tree_path)
  if lower_name.endswith('.xcframework') or lower_name.endswith('.xcframework.zip'):
    return verify_xcframework(target, expected_arches=expected_arches)
  if target.is_dir():
    is_ios = is_ios_flat_app_bundle(target)
    meta = _verify_ios_bundle_metadata(target) if is_ios else {}
    eff_platform = (PLATFORM_IOS, PLATFORM_IOSSIMULATOR) if is_ios else expected_platform
    results = verify_bundle(target, expected_arches=expected_arches, require_signed=require_signed, check_linkage=check_linkage, check_nested=check_nested, check_entitlements_path=entitlements_path, expected_platform=eff_platform, strict_code_signature=require_signed, require_authentic_ui=require_authentic_ui, ui_stack=ui_stack, min_bytes=min_bytes, ui_tree_path=ui_tree_path)
    auth_meta = verify_authentic_ui_bundle(target, ui_stack=ui_stack, min_bytes=min_bytes, ui_tree_path=ui_tree_path) if require_authentic_ui else {}
    return {'format': 'ios-app' if is_ios else 'bundle', 'path': str(target), 'verified_macho_count': len(results), 'arches': sorted({a for r in results for a in r.archs}), 'signed': all((all((s.has_code_signature for s in r.slices)) for r in results)), **meta, **auth_meta}
  if lower_name.endswith('.dmg'):
    dmg_res = verify_dmg(target)
    return {'format': 'dmg', 'path': str(dmg_res.path), 'version': dmg_res.version, 'file_size': dmg_res.file_size, 'data_fork_length': dmg_res.data_fork_length, 'xml_length': dmg_res.xml_length}
  if lower_name.endswith('.pkg'):
    return verify_pkg(target)
  if is_macho_file(target):
    macho_res = verify_macho(target, expected_archs=expected_arches, expected_platform=expected_platform, require_code_signature=require_signed, strict_code_signature=require_signed)
    if check_linkage:
      verify_macho_linkage(target)
    if entitlements_path is not None and str(entitlements_path).strip():
      verify_entitlements_slot(target, entitlements_path)
    if require_authentic_ui:
      raw_m = target.read_bytes()
      for marker in _SYNTHETIC_STUB_MARKERS:
        if marker in raw_m:
          raise VerificationError(f"{target}: anti-stub gate rejected synthetic stub marker {marker.decode('ascii', errors='ignore')!r}")
      eff_min = min_bytes if min_bytes is not None and min_bytes > 0 else _UI_STACK_MIN_BYTES.get((ui_stack or 'auto').strip().lower())
      if eff_min is not None and len(raw_m) < eff_min:
        raise VerificationError(f'{target}: anti-stub gate size {len(raw_m)} bytes < minimum {eff_min} bytes')
      if ui_tree_path is not None and str(ui_tree_path).strip():
        verify_authentic_ui_tree(ui_tree_path, ui_stack=ui_stack)
    return {'format': 'macho', 'path': str(macho_res.path), 'is_universal': macho_res.is_universal, 'arches': list(macho_res.archs), 'signed': all((s.has_code_signature for s in macho_res.slices)), **({'authentic_ui': True, 'ui_stack': (ui_stack or 'auto').strip().lower()} if require_authentic_ui else {})}
  raise VerificationError(f"{target}{_ac_get_tpl('tpl_304')}")

def _parse_arch_args(values):
  if not values:
    return None
  result = []
  for entry in values:
    for part in entry.split(','):
      stripped = part.strip()
      if stripped:
        result.append(stripped)
  return result or None

def main(argv=None):
  parser = argparse.ArgumentParser(prog='python -m src.verify_artifacts', description=_ac_get_tpl('tpl_305'))
  parser.add_argument('--path', action='append', default=[], help=_ac_get_tpl('tpl_306'))
  parser.add_argument('--macho', action='append', default=[], help='Path to a Mach-O binary to verify (repeatable).')
  parser.add_argument('--app', action='append', default=[], help=_ac_get_tpl('tpl_307'))
  parser.add_argument('--pkg', action='append', default=[], help='Path to a Flat .pkg installer to verify (repeatable).')
  parser.add_argument('--xcframework', action='append', default=[], help=_ac_get_tpl('tpl_308'))
  parser.add_argument('--arch', '--arches', dest='arch', action='append', default=[], help='Expected CPU slice(s) (e.g. arm64, x86_64, universal, arm64,x86_64).')
  parser.add_argument('--filetype', action='append', default=[], help='Allowed Mach-O filetype(s) for --macho (execute, dylib, bundle).')
  parser.add_argument('--platform', type=int, default=PLATFORM_MACOS, help='Expected LC_BUILD_VERSION platform id (default 1 = macOS).')
  parser.add_argument('--no-require-codesign', action='store_true', help='Do not require LC_CODE_SIGNATURE on Mach-O slices.')
  parser.add_argument('--check-linkage', action=argparse.BooleanOptionalAction, default=True, help='Audit LC_RPATH and dylib load command closure (default: enabled).')
  parser.add_argument('--check-nested', action=argparse.BooleanOptionalAction, default=True, help='Recursively scan nested Mach-O binaries inside bundles (default: enabled).')
  parser.add_argument('--check-entitlements', default='', help=_ac_get_tpl('tpl_309'))
  parser.add_argument('--dmg', action='append', default=[], help='Path to a UDIF .dmg file to verify (repeatable).')
  parser.add_argument('--max-dmg-bytes', type=int, default=None, help='Optional maximum permitted DMG file size in bytes.')
  parser.add_argument('--require-authentic-ui', action='store_true', help=_ac_get_tpl('tpl_310'))
  parser.add_argument('--ui-stack', default='auto', help=_ac_get_tpl('tpl_311'))
  parser.add_argument('--min-bytes', type=int, default=None, help=_ac_get_tpl('tpl_312'))
  parser.add_argument('--ui-tree', default='', help='Optional captured runtime UI view hierarchy JSON/text path to audit.')
  args = parser.parse_args(argv)
  if not any((args.path, args.macho, args.app, args.dmg, args.pkg, args.xcframework)):
    parser.error('Provide at least one of --path, --macho, --app, --dmg, --pkg, or --xcframework.')
  expected_archs = _parse_arch_args(args.arch)
  raw_filetypes = _parse_arch_args(args.filetype)
  allowed_filetypes = None
  if raw_filetypes:
    allowed_filetypes = []
    for ft_name in raw_filetypes:
      ft_val = NAME_TO_FILETYPE.get(ft_name.lower())
      if ft_val is None:
        parser.error(f'Unknown --filetype value: {ft_name!r} (expected execute, dylib, or bundle)')
      allowed_filetypes.append(ft_val)
  require_cs = not args.no_require_codesign
  ent_path = args.check_entitlements.strip() or None
  try:
    for target_path in args.path:
      summary = verify_artifact_path(target_path, expected_arches=expected_archs, require_signed=require_cs, check_linkage=args.check_linkage, check_nested=args.check_nested, entitlements_path=ent_path, expected_platform=args.platform, require_authentic_ui=bool(args.require_authentic_ui), ui_stack=args.ui_stack, min_bytes=args.min_bytes, ui_tree_path=args.ui_tree.strip() or None)
      print(f"[verify] OK ({summary['format']}): {summary['path']} {summary}")
    for macho_path in args.macho:
      res = verify_macho(macho_path, expected_archs=expected_archs, expected_platform=args.platform, allowed_filetypes=allowed_filetypes, require_code_signature=require_cs)
      if args.check_linkage:
        verify_macho_linkage(macho_path)
      if ent_path:
        verify_entitlements_slot(macho_path, ent_path)
      kind = 'universal' if res.is_universal else 'thin'
      fts = ','.join((FILETYPE_NAMES.get(s.filetype, hex(s.filetype)) for s in res.slices))
      print(f"[verify] OK Mach-O ({kind}): {res.path} archs={','.join(res.archs)} filetypes={fts} codesigned={all((s.has_code_signature for s in res.slices))}")
    for app_path in args.app:
      results = verify_bundle(app_path, expected_arches=expected_archs, require_signed=require_cs, check_linkage=args.check_linkage, check_nested=args.check_nested, check_entitlements_path=ent_path, expected_platform=args.platform)
      print(f'[verify] OK bundle: {app_path} verified_macho_count={len(results)}')
    for dmg_path in args.dmg:
      res = verify_dmg(dmg_path, max_size_bytes=args.max_dmg_bytes)
      print(f'[verify] OK DMG (UDIF koly v{res.version}): {res.path} size={res.file_size} data={res.data_fork_length} xml={res.xml_length}')
    for pkg_path in args.pkg:
      res = verify_pkg(pkg_path)
      print(f"[verify] OK Flat .pkg (XAR v{res['xar_version']}): {res['path']} files={','.join(res['files'])}")
    for xcf_path in args.xcframework:
      res = verify_xcframework(xcf_path, expected_arches=expected_archs)
      print(f"[verify] OK XCFramework: {res['path']} slices={len(res['slices'])} arches={','.join(res['arches'])}")
  except VerificationError as exc:
    print(f'[verify] FAILED: {exc}', file=sys.stderr)
    return 1
  return 0
if __name__ == '__main__':
  raise SystemExit(main())
