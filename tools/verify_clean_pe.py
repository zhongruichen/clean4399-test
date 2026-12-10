#!/usr/bin/env python3
"""
Clean4399Launcher Automated PE Security & Purity Audit Tool
Scans one or more compiled Windows PE executables using `pefile` and verifies:
  1. Valid 32-bit x86 Windows GUI PE structure
  2. No UPX or common packer signatures / section names
  3. Normal overall Shannon entropy (< 7.0) and per-section entropy (<= 7.2; non-executable .rsrc <= 7.8),
     plus no writable+executable (RWX) PE sections
  4. No unauthenticated PE overlay data (validating Authenticode WIN_CERTIFICATE headers & DER SEQUENCE)
  5. No Cheat Engine / speedhack / ESPI11 / WinSock2 / mimalloc / Ruffle artifacts
  6. No banned DLLs (speedhack, ESPI11, mimalloc, WS2_32.dll, etc.) in IAT or delay imports
  7. No dangerous cross-process injection, service, or autorun APIs/strings
     (SetWindowsHookEx, CreateRemoteThread, WriteProcessMemory, ReadProcessMemory,
      VirtualAllocEx, VirtualProtectEx, NtWriteVirtualMemory, ZwWriteVirtualMemory,
      NtCreateThreadEx, RtlCreateUserThread, QueueUserAPC, SetThreadContext,
      NtUnmapViewOfSection, CreateService, OpenSCManager, StartService,
      timeBeginPeriod, CurrentVersion\\Run, CurrentVersion\\RunOnce,
      StartupApproved, Image File Execution Options, schtasks)
  8. Embedded UAC RT_MANIFEST (all language entries under resource ID == 1) parsed via XML
     ElementTree strictly validates assembly/trustInfo/security/requestedPrivileges/
     requestedExecutionLevel with exact SxS namespaces and case-sensitive
     level="asInvoker" and uiAccess="false" (or omitted)
  9. PE security/hardening flags set (IMAGE_FILE_LARGE_ADDRESS_AWARE,
     IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE without IMAGE_FILE_RELOCS_STRIPPED
     and with non-empty IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DLLCHARACTERISTICS_NX_COMPAT)
 10. Optional (--expect-version X.Y.Z.W) version consistency across VS_FIXEDFILEINFO
     (FileVersion & ProductVersion), every StringFileInfo StringTable
     (FileVersion & ProductVersion), and RT_MANIFEST ID=1 assemblyIdentity/@version
"""

import argparse
import hashlib
import json
import math
import os
import re
import struct
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

try:
    import pefile
except ImportError:
    print("[ERROR] Python package 'pefile' is not installed. Run: pip install pefile", file=sys.stderr)
    sys.exit(2)


# ---------------------------------------------------------------------------
# Audit Rules & Signatures
# ---------------------------------------------------------------------------

MAX_OVERALL_ENTROPY = 7.0
MAX_SECTION_ENTROPY = 7.2
MAX_RSRC_SECTION_ENTROPY = 7.8

IMAGE_FILE_RELOCS_STRIPPED = 0x0001
IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

WIN_CERT_REVISION_2_0 = 0x0200
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002

ASM_V1_NS = "urn:schemas-microsoft-com:asm.v1"
TRUST_INFO_NAMESPACES = (
    "urn:schemas-microsoft-com:asm.v2",
    "urn:schemas-microsoft-com:asm.v3",
)

PACKER_SECTION_PATTERNS = [
    "upx0", "upx1", "upx2", "upx!", ".upx",
    ".aspack", "aspack", ".adata",
    ".mpress", "mpress1", "mpress2",
    ".vmp0", ".vmp1", ".themida", ".enigma",
]

UPX_RAW_MARKERS = [
    b"UPX!",
    b"UPX0",
    b"UPX1",
    b"UPX2",
    b"$Info: This file is packed with the UPX",
]

FORBIDDEN_ARTIFACT_PATTERNS = [
    ("Cheat Engine", re.compile(rb"cheat\s*engine", re.IGNORECASE)),
    ("speedhack", re.compile(rb"speedhack", re.IGNORECASE)),
    ("ESPI11", re.compile(rb"ESPI11", re.IGNORECASE)),
    ("WinSock2", re.compile(rb"WinSock2", re.IGNORECASE)),
    ("mimalloc", re.compile(rb"mimalloc", re.IGNORECASE)),
    ("Ruffle", re.compile(rb"ruffle", re.IGNORECASE)),
]

BANNED_IMPORT_DLL_SUBSTRINGS = [
    "speedhack",
    "espi11",
    "mimalloc",
    "ruffle",
    "cheatengine",
    "ws2_32",
    "wsock32",
]

DANGEROUS_API_AND_STRINGS = [
    # Cross-process injection / remote memory / hook / hijacking APIs
    "SetWindowsHookEx",
    "CreateRemoteThread",
    "WriteProcessMemory",
    "ReadProcessMemory",
    "VirtualAllocEx",
    "VirtualProtectEx",
    "NtWriteVirtualMemory",
    "ZwWriteVirtualMemory",
    "NtCreateThreadEx",
    "RtlCreateUserThread",
    "QueueUserAPC",
    "SetThreadContext",
    "NtUnmapViewOfSection",
    # Autorun / service / persistence / timer-hack APIs & registry strings
    "CreateService",
    "OpenSCManager",
    "StartService",
    "timeBeginPeriod",
    r"CurrentVersion\Run",
    r"CurrentVersion\RunOnce",
    "StartupApproved",
    "Image File Execution Options",
    "schtasks",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def calc_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 - 8.0 bits/byte) of a byte sequence."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def search_ascii_and_utf16le(data: bytes, needle: str, ignore_case: bool = True) -> List[Tuple[str, int]]:
    """Search raw bytes for both ASCII and UTF-16LE encodings of `needle`."""
    hits: List[Tuple[str, int]] = []
    flags = re.IGNORECASE if ignore_case else 0

    ascii_pat = re.compile(re.escape(needle.encode("ascii")), flags)
    for m in ascii_pat.finditer(data):
        hits.append(("ASCII", m.start()))
        if len(hits) >= 5:
            break

    utf16_bytes = needle.encode("utf-16le")
    utf16_pat = re.compile(re.escape(utf16_bytes), flags)
    for m in utf16_pat.finditer(data):
        hits.append(("UTF-16LE", m.start()))
        if len(hits) >= 10:
            break

    return hits


def _build_utf16le_regex_bytes(raw_pat: str, use_atomic: bool) -> bytes:
    """Convert a simple ASCII regex into a backtracking-safe UTF-16LE byte pattern."""
    utf16_tokens: List[str] = []
    i = 0
    while i < len(raw_pat):
        if raw_pat[i] == "\\" and i + 1 < len(raw_pat):
            seq = raw_pat[i:i + 2]
            if seq == r"\s":
                atom = r"(?:\x20\x00|\x09\x00)"
            else:
                atom = r"(?:" + re.escape(raw_pat[i + 1]) + r"\x00)"
            i += 2
        elif raw_pat[i] in "*+?":
            # Guard against standalone or chained quantifiers
            if not utf16_tokens:
                i += 1
                continue
            q = raw_pat[i]
            prev = utf16_tokens.pop()
            if use_atomic:
                utf16_tokens.append(f"(?>{prev}{q})")
            else:
                bound = "{0,64}" if q == "*" else ("{1,64}" if q == "+" else "?")
                utf16_tokens.append(f"{prev}{bound}")
            i += 1
            continue
        else:
            atom = re.escape(raw_pat[i]) + r"\x00"
            if i + 1 < len(raw_pat) and raw_pat[i + 1] in "*+?":
                atom = r"(?:" + atom + r")"
            i += 1
        utf16_tokens.append(atom)
    return "".join(utf16_tokens).encode("ascii")


def search_regex_ascii_and_utf16le(data: bytes, pattern_ascii: re.Pattern) -> List[Tuple[str, int]]:
    """Search raw bytes for regex in ASCII, plus a backtracking-safe UTF-16LE variant."""
    hits: List[Tuple[str, int]] = []
    for m in pattern_ascii.finditer(data):
        hits.append(("ASCII", m.start()))
        if len(hits) >= 5:
            break

    raw_pat = pattern_ascii.pattern.decode("ascii", errors="ignore")
    use_atomic = sys.version_info >= (3, 11)
    utf16_pat_bytes = _build_utf16le_regex_bytes(raw_pat, use_atomic=use_atomic)
    try:
        utf16_re = re.compile(utf16_pat_bytes, pattern_ascii.flags)
        for m in utf16_re.finditer(data):
            hits.append(("UTF-16LE", m.start()))
            if len(hits) >= 10:
                break
    except re.error:
        pass

    return hits


def decode_manifest_bytes(manifest_bytes: bytes) -> str:
    """Decode RT_MANIFEST bytes handling UTF-8 BOM, UTF-16LE/BE BOM, and BOM-less UTF-16LE."""
    if not manifest_bytes:
        return ""
    if manifest_bytes.startswith(b"\xff\xfe") or manifest_bytes.startswith(b"\xfe\xff"):
        text = manifest_bytes.decode("utf-16", errors="replace")
    elif manifest_bytes.startswith(b"\xef\xbb\xbf"):
        text = manifest_bytes.decode("utf-8-sig", errors="replace")
    elif len(manifest_bytes) >= 4 and (
        manifest_bytes.startswith(b"<\x00")
        or (manifest_bytes[1] == 0 and manifest_bytes[3] == 0)
    ):
        text = manifest_bytes.decode("utf-16le", errors="replace")
    else:
        text = manifest_bytes.decode("utf-8-sig", errors="replace")
    return text.strip("\ufeff\x00 \r\n\t")


def extract_all_manifests(pe: pefile.PE) -> Tuple[List[Dict[str, Any]], List[int]]:
    """Extract ALL language entries under RT_MANIFEST (resource type 24) ID=1.

    Returns (id1_entries, other_res_ids). Never stops at the first parseable entry so
    multi-language RT_MANIFEST ID=1 resources are all validated. Does not fall back to
    raw-byte scanning so spoofed strings outside the PE resource table cannot pass.
    """
    rt_manifest = pefile.RESOURCE_TYPE.get("RT_MANIFEST", 24)
    id1_entries: List[Dict[str, Any]] = []
    other_res_ids: List[int] = []

    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if res_type.id == rt_manifest and hasattr(res_type, "directory"):
                for res_id in res_type.directory.entries:
                    if not hasattr(res_id, "directory"):
                        continue
                    if res_id.id != 1:
                        if res_id.id is not None:
                            other_res_ids.append(int(res_id.id))
                        continue
                    for res_lang in res_id.directory.entries:
                        lang_id = getattr(res_lang, "id", None)
                        if (
                            getattr(res_lang, "data", None) is None
                            or getattr(res_lang.data, "struct", None) is None
                        ):
                            id1_entries.append({
                                "lang_id": lang_id,
                                "xml": None,
                                "error": "Missing resource data descriptor",
                            })
                            continue
                        data_rva = res_lang.data.struct.OffsetToData
                        size = res_lang.data.struct.Size
                        if size <= 0:
                            id1_entries.append({
                                "lang_id": lang_id,
                                "xml": None,
                                "error": "Empty RT_MANIFEST resource (size <= 0)",
                            })
                            continue
                        try:
                            manifest_bytes = pe.get_data(data_rva, size)
                        except Exception as exc:
                            id1_entries.append({
                                "lang_id": lang_id,
                                "xml": None,
                                "error": f"Failed to read manifest bytes: {exc}",
                            })
                            continue
                        xml_text = decode_manifest_bytes(manifest_bytes) if manifest_bytes else ""
                        if not xml_text:
                            id1_entries.append({
                                "lang_id": lang_id,
                                "xml": None,
                                "error": "Decoded RT_MANIFEST XML is empty",
                            })
                            continue
                        id1_entries.append({
                            "lang_id": lang_id,
                            "xml": xml_text,
                            "error": None,
                        })

    return id1_entries, other_res_ids


def extract_manifest_xml(pe: pefile.PE) -> Tuple[Optional[str], Optional[int]]:
    """Compatibility helper returning the first RT_MANIFEST ID=1 XML entry (if any)."""
    id1_entries, other_ids = extract_all_manifests(pe)
    for entry in id1_entries:
        if entry["xml"] is not None:
            return entry["xml"], 1
    if other_ids:
        return None, other_ids[0]
    return None, None


def _xml_local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _xml_namespace(tag: str) -> str:
    if tag.startswith("{") and "}" in tag:
        return tag[1:tag.index("}")]
    return ""


def parse_manifest_uac_root(root: ET.Element) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Strictly validate a pre-parsed RT_MANIFEST ElementTree root for UAC settings.

    Validates exact XML hierarchy:
      {asm.v1}assembly / {asm.v2|asm.v3}trustInfo / security / requestedPrivileges / requestedExecutionLevel
    with strict case-sensitive attribute names ('level', optional 'uiAccess').
    """

    if root.tag != f"{{{ASM_V1_NS}}}assembly":
        return None, None, f"Invalid root element '{root.tag}' (expected '{{{ASM_V1_NS}}}assembly')"

    all_req_elems = [
        elem for elem in root.iter()
        if _xml_local_name(elem.tag) == "requestedExecutionLevel"
    ]
    if len(all_req_elems) == 0:
        return None, None, "No <requestedExecutionLevel> element found"
    if len(all_req_elems) > 1:
        return None, None, f"Multiple <requestedExecutionLevel> elements found ({len(all_req_elems)})"

    valid_trust_tags = {f"{{{ns}}}trustInfo" for ns in TRUST_INFO_NAMESPACES}
    all_trust_children = [c for c in root if _xml_local_name(c.tag) == "trustInfo"]
    if len(all_trust_children) != 1:
        return None, None, f"Expected exactly 1 <trustInfo> child of <assembly>, found {len(all_trust_children)}"

    trust_info = all_trust_children[0]
    if trust_info.tag not in valid_trust_tags:
        return None, None, f"Invalid <trustInfo> namespace '{_xml_namespace(trust_info.tag)}' (expected asm.v2 or asm.v3)"
    trust_ns = _xml_namespace(trust_info.tag)

    sec_children = [c for c in trust_info if c.tag == f"{{{trust_ns}}}security"]
    if len(sec_children) != 1:
        return None, None, f"Expected exactly 1 <security> child in namespace '{trust_ns}', found {len(sec_children)}"

    priv_children = [c for c in sec_children[0] if c.tag == f"{{{trust_ns}}}requestedPrivileges"]
    if len(priv_children) != 1:
        return None, None, f"Expected exactly 1 <requestedPrivileges> child in namespace '{trust_ns}', found {len(priv_children)}"

    req_children = [c for c in priv_children[0] if c.tag == f"{{{trust_ns}}}requestedExecutionLevel"]
    if len(req_children) != 1 or req_children[0] is not all_req_elems[0]:
        return None, None, (
            f"Expected <requestedExecutionLevel> at exact path "
            f"assembly/trustInfo/security/requestedPrivileges in namespace '{trust_ns}'"
        )

    elem = req_children[0]
    allowed_attrs = {"level", "uiAccess"}
    unexpected_attrs = [k for k in elem.attrib.keys() if k not in allowed_attrs]
    if unexpected_attrs:
        return None, None, f"Unexpected or miscased attributes on <requestedExecutionLevel>: {unexpected_attrs}"
    if "level" not in elem.attrib:
        return None, None, "Missing exact case-sensitive 'level' attribute on <requestedExecutionLevel>"

    uac_level = elem.attrib["level"]
    uac_ui_access = elem.attrib.get("uiAccess")
    return uac_level, uac_ui_access, None


def parse_manifest_uac(manifest_xml: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Strictly parse RT_MANIFEST XML using ElementTree and validate UAC settings."""
    try:
        root = ET.fromstring(manifest_xml)
    except ET.ParseError as exc:
        return None, None, f"XML parse error: {exc}"
    return parse_manifest_uac_root(root)


def _format_fixed_version(ms: int, ls: int) -> str:
    return f"{(ms >> 16) & 0xFFFF}.{ms & 0xFFFF}.{(ls >> 16) & 0xFFFF}.{ls & 0xFFFF}"


def _decode_ver_str(val: Any) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace").rstrip("\x00")
    return str(val).rstrip("\x00")


def extract_version_info(pe: pefile.PE) -> Dict[str, Any]:
    """Extract VS_FIXEDFILEINFO and per-StringTable FileVersion/ProductVersion values."""
    fixed_file_versions: List[str] = []
    fixed_product_versions: List[str] = []
    string_file_versions: List[str] = []
    string_product_versions: List[str] = []
    string_tables: List[Dict[str, Any]] = []

    raw_fixed = getattr(pe, "VS_FIXEDFILEINFO", None)
    if raw_fixed is not None:
        fixed_list = raw_fixed if isinstance(raw_fixed, list) else [raw_fixed]
        for ffi in fixed_list:
            if ffi is None:
                continue
            f_ms = getattr(ffi, "FileVersionMS", None)
            f_ls = getattr(ffi, "FileVersionLS", None)
            p_ms = getattr(ffi, "ProductVersionMS", None)
            p_ls = getattr(ffi, "ProductVersionLS", None)
            if f_ms is not None and f_ls is not None:
                fixed_file_versions.append(_format_fixed_version(int(f_ms), int(f_ls)))
            if p_ms is not None and p_ls is not None:
                fixed_product_versions.append(_format_fixed_version(int(p_ms), int(p_ls)))

    raw_fileinfo = getattr(pe, "FileInfo", None) or []
    for entry_group in raw_fileinfo:
        entries = entry_group if isinstance(entry_group, list) else [entry_group]
        for info in entries:
            key = _decode_ver_str(getattr(info, "Key", b""))
            if key != "StringFileInfo":
                continue
            for st in (getattr(info, "StringTable", None) or []):
                lang_id = _decode_ver_str(getattr(st, "LangID", b"")) or "<unknown>"
                st_entries = getattr(st, "entries", None) or {}
                st_file_vers: List[str] = []
                st_prod_vers: List[str] = []
                for k, v in st_entries.items():
                    k_str = _decode_ver_str(k)
                    v_str = _decode_ver_str(v)
                    if k_str == "FileVersion":
                        st_file_vers.append(v_str)
                        string_file_versions.append(v_str)
                    elif k_str == "ProductVersion":
                        st_prod_vers.append(v_str)
                        string_product_versions.append(v_str)
                string_tables.append({
                    "lang_id": lang_id,
                    "file_versions": st_file_vers,
                    "product_versions": st_prod_vers,
                })

    return {
        "fixed_file_versions": fixed_file_versions,
        "fixed_product_versions": fixed_product_versions,
        "string_file_versions": string_file_versions,
        "string_product_versions": string_product_versions,
        "string_tables": string_tables,
    }


def parse_manifest_version_root(root: ET.Element) -> Tuple[Optional[str], Optional[str]]:
    """Extract assembly/assemblyIdentity/@version from a pre-parsed RT_MANIFEST ElementTree root."""

    if root.tag != f"{{{ASM_V1_NS}}}assembly":
        return None, f"Invalid root element '{root.tag}'"

    all_identities = [
        c for c in root
        if _xml_local_name(c.tag) == "assemblyIdentity"
    ]
    if len(all_identities) != 1:
        return None, f"Expected exactly 1 direct <assemblyIdentity> child of <assembly>, found {len(all_identities)}"

    identity = all_identities[0]
    if identity.tag != f"{{{ASM_V1_NS}}}assemblyIdentity":
        return None, (
            f"Invalid <assemblyIdentity> namespace '{_xml_namespace(identity.tag)}' "
            f"(expected '{ASM_V1_NS}')"
        )

    ver = identity.attrib.get("version")
    if not ver:
        return None, "Missing 'version' attribute on <assemblyIdentity>"
    return ver, None


def parse_manifest_version(manifest_xml: str) -> Tuple[Optional[str], Optional[str]]:
    """Extract assembly/assemblyIdentity/@version from RT_MANIFEST XML."""
    try:
        root = ET.fromstring(manifest_xml)
    except ET.ParseError as exc:
        return None, f"XML parse error: {exc}"
    return parse_manifest_version_root(root)


def validate_expected_version_arg(ver: str) -> str:
    """Validate --expect-version X.Y.Z.W where each component is a 16-bit unsigned integer."""
    m = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)", ver.strip(), re.ASCII)
    if not m:
        raise argparse.ArgumentTypeError(
            f"Invalid --expect-version {ver!r}: expected 4-part dotted version X.Y.Z.W (e.g. 1.2.3.4)"
        )
    parts = [int(g) for g in m.groups()]
    if any(p < 0 or p > 65535 for p in parts):
        raise argparse.ArgumentTypeError(
            f"Invalid --expect-version {ver!r}: each version component must be in 0..65535"
        )
    return ".".join(str(p) for p in parts)


def collect_imports(pe: pefile.PE) -> Tuple[List[str], List[str], Dict[str, List[str]]]:
    """Return regular imported DLLs, delay-loaded DLLs, and combined DLL -> functions map."""
    regular_dlls: List[str] = []
    delay_dlls: List[str] = []
    imports_map: Dict[str, List[str]] = {}

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = (entry.dll or b"<unknown>").decode("utf-8", errors="replace")
            regular_dlls.append(dll_name)
            funcs = imports_map.setdefault(dll_name, [])
            for imp in entry.imports:
                if imp.name:
                    funcs.append(imp.name.decode("utf-8", errors="replace"))
                else:
                    funcs.append(f"ordinal_{imp.ordinal}")

    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
            dll_name = (entry.dll or b"<unknown>").decode("utf-8", errors="replace")
            delay_dlls.append(dll_name)
            funcs = imports_map.setdefault(dll_name, [])
            for imp in entry.imports:
                if imp.name:
                    funcs.append(imp.name.decode("utf-8", errors="replace"))
                else:
                    funcs.append(f"ordinal_{imp.ordinal}")

    return regular_dlls, delay_dlls, imports_map


def is_valid_win_certificate_table(raw_data: bytes, sec_offset: int, sec_size: int) -> bool:
    """Validate WIN_CERTIFICATE header(s), ASN.1 DER SEQUENCE envelope, and 8-byte alignment zero padding."""
    if sec_size <= 8 or sec_offset < 0 or sec_offset + sec_size > len(raw_data):
        return False

    pos = 0
    cert_count = 0
    while pos < sec_size:
        if sec_size - pos <= 8:
            return False
        dw_length, w_revision, w_cert_type = struct.unpack_from("<IHH", raw_data, sec_offset + pos)
        if dw_length <= 8 or pos + dw_length > sec_size:
            return False
        if w_revision != WIN_CERT_REVISION_2_0 or w_cert_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA:
            return False

        # Validate bCertificate starts with a well-formed ASN.1 DER SEQUENCE (tag 0x30)
        # whose total length fits within (dw_length - 8) with at most 7 zero padding bytes.
        cert_start = sec_offset + pos + 8
        cert_body_len = dw_length - 8
        if cert_body_len < 2 or raw_data[cert_start] != 0x30:
            return False

        len_byte = raw_data[cert_start + 1]
        if len_byte < 0x80:
            der_header_len = 2
            der_content_len = len_byte
        elif len_byte == 0x80:
            # Indefinite-length BER encoding is forbidden in DER.
            return False
        else:
            num_len_bytes = len_byte & 0x7F
            if num_len_bytes == 0 or num_len_bytes > 4 or 2 + num_len_bytes > cert_body_len:
                return False
            # Enforce minimal DER length encoding (no leading zero byte, value >= 0x80).
            if raw_data[cert_start + 2] == 0x00:
                return False
            der_content_len = int.from_bytes(
                raw_data[cert_start + 2 : cert_start + 2 + num_len_bytes], "big"
            )
            if der_content_len < 0x80:
                return False
            der_header_len = 2 + num_len_bytes

        der_total_len = der_header_len + der_content_len
        if der_content_len == 0 or der_total_len > cert_body_len:
            return False

        # Verify trailing bytes from end of DER SEQUENCE through the 8-byte alignment boundary
        # are strictly 0x00 padding (at most 7 bytes).
        aligned_len = (dw_length + 7) & ~7
        entry_end = min(pos + aligned_len, sec_size)
        pad_start = cert_start + der_total_len
        pad_end = sec_offset + entry_end
        pad_len = pad_end - pad_start
        if pad_len < 0 or pad_len > 7:
            return False
        if any(b != 0 for b in raw_data[pad_start:pad_end]):
            return False

        cert_count += 1
        pos += aligned_len

    return cert_count > 0


def analyze_overlay_and_security_dir(pe: pefile.PE, raw_data: bytes) -> Dict[str, Any]:
    """Distinguish Authenticode IMAGE_DIRECTORY_ENTRY_SECURITY from unauthenticated PE overlay."""
    file_size = len(raw_data)
    overlay_offset = pe.get_overlay_data_start_offset()
    raw_overlay_size = 0 if overlay_offset is None else max(0, file_size - overlay_offset)

    sec_dir_idx = pefile.DIRECTORY_ENTRY.get("IMAGE_DIRECTORY_ENTRY_SECURITY", 4)
    sec_offset = 0
    sec_size = 0
    if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > sec_dir_idx:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[sec_dir_idx]
        sec_offset = int(sec_dir.VirtualAddress)
        sec_size = int(sec_dir.Size)

    has_valid_authenticode = (
        overlay_offset is not None
        and sec_offset > 0
        and sec_size > 0
        and sec_offset >= overlay_offset
        and sec_offset + sec_size <= file_size
        and is_valid_win_certificate_table(raw_data, sec_offset, sec_size)
    )

    if overlay_offset is None or raw_overlay_size == 0:
        unauth_overlay_bytes = 0
        authenticode_bytes = 0
    elif has_valid_authenticode:
        authenticode_bytes = sec_size
        gap_before_sig = sec_offset - overlay_offset
        trailing_after_sig = file_size - (sec_offset + sec_size)
        # Authenticode certificate tables are 8-byte aligned; allow <= 7 zero padding bytes.
        is_align_pad = (
            gap_before_sig <= 7
            and all(b == 0 for b in raw_data[overlay_offset:sec_offset])
        )
        unauth_overlay_bytes = trailing_after_sig if is_align_pad else (gap_before_sig + trailing_after_sig)
    else:
        authenticode_bytes = 0
        unauth_overlay_bytes = raw_overlay_size

    return {
        "overlay_offset": overlay_offset,
        "raw_overlay_bytes": raw_overlay_size,
        "authenticode_offset": sec_offset if has_valid_authenticode else None,
        "authenticode_bytes": authenticode_bytes,
        "unauthenticated_overlay_bytes": unauth_overlay_bytes,
    }


# ---------------------------------------------------------------------------
# Main Audit Logic
# ---------------------------------------------------------------------------

def audit_pe(filepath: str, expect_version: Optional[str] = None) -> Dict[str, Any]:
    if not os.path.isfile(filepath):
        raise FileNotFoundError(f"Target PE file not found: {filepath}")

    with open(filepath, "rb") as f:
        raw_data = f.read()

    pe = pefile.PE(data=raw_data, fast_load=False)
    try:
        file_size = len(raw_data)
        file_sha256 = sha256_bytes(raw_data)
        overall_entropy = calc_shannon_entropy(raw_data)

        # 1. PE Architecture & Subsystem
        machine = pe.FILE_HEADER.Machine
        is_pe32 = (machine == pefile.MACHINE_TYPE.get("IMAGE_FILE_MACHINE_I386", 0x014C)) and (
            pe.OPTIONAL_HEADER.Magic == 0x10B
        )
        subsystem = pe.OPTIONAL_HEADER.Subsystem
        is_windows_gui = subsystem == pefile.SUBSYSTEM_TYPE.get("IMAGE_SUBSYSTEM_WINDOWS_GUI", 2)

        sections_info = []
        packer_section_hits = []
        high_entropy_sections = []
        rwx_sections = []
        for sec in pe.sections:
            sec_name = sec.Name.decode("utf-8", errors="replace").rstrip("\x00")
            sec_entropy = sec.get_entropy()
            sec_chars = int(sec.Characteristics)
            sec_is_exec = bool(sec_chars & IMAGE_SCN_MEM_EXECUTE)
            sec_is_write = bool(sec_chars & IMAGE_SCN_MEM_WRITE)
            sections_info.append({
                "name": sec_name,
                "virtual_size": sec.Misc_VirtualSize,
                "raw_size": sec.SizeOfRawData,
                "entropy": round(sec_entropy, 4),
                "characteristics": f"0x{sec_chars:08X}",
            })
            if any(pat in sec_name.lower() for pat in PACKER_SECTION_PATTERNS):
                packer_section_hits.append(sec_name)
            if sec_is_exec and sec_is_write:
                rwx_sections.append({
                    "name": sec_name,
                    "characteristics": f"0x{sec_chars:08X}",
                })
            if sec.SizeOfRawData > 0:
                sec_limit = (
                    MAX_RSRC_SECTION_ENTROPY
                    if (sec_name.lower() == ".rsrc" and not sec_is_exec)
                    else MAX_SECTION_ENTROPY
                )
                if sec_entropy > sec_limit:
                    high_entropy_sections.append({
                        "name": sec_name,
                        "entropy": round(sec_entropy, 4),
                        "limit": sec_limit,
                    })

        # 2. UPX / Packer Check
        upx_marker_hits = []
        for marker in UPX_RAW_MARKERS:
            idx = raw_data.find(marker)
            if idx != -1:
                upx_marker_hits.append({"marker": marker.decode("ascii", errors="replace"), "offset": hex(idx)})

        no_upx_pass = (len(packer_section_hits) == 0) and (len(upx_marker_hits) == 0)

        # 3. Entropy Check (overall < 7.0, non-.rsrc or executable sections <= 7.2, non-executable .rsrc <= 7.8)
        entropy_pass = (overall_entropy < MAX_OVERALL_ENTROPY) and (len(high_entropy_sections) == 0)
        no_rwx_sections_pass = len(rwx_sections) == 0

        # 4. PE Overlay Check (distinguishing valid Authenticode security directory from unauthenticated overlay)
        overlay_info = analyze_overlay_and_security_dir(pe, raw_data)
        unauth_overlay_bytes = overlay_info["unauthenticated_overlay_bytes"]
        authenticode_bytes = overlay_info["authenticode_bytes"]
        overlay_offset = overlay_info["overlay_offset"]
        no_overlay_pass = (unauth_overlay_bytes == 0)

        # 5. Forbidden Artifacts Check (Cheat Engine, speedhack, ESPI11, WinSock2, mimalloc, Ruffle)
        artifact_hits = []
        for label, pattern in FORBIDDEN_ARTIFACT_PATTERNS:
            matches = search_regex_ascii_and_utf16le(raw_data, pattern)
            if matches:
                artifact_hits.append({
                    "signature": label,
                    "count": len(matches),
                    "sample_offsets": [f"{enc}@{hex(off)}" for enc, off in matches[:3]],
                })
        no_artifacts_pass = len(artifact_hits) == 0

        # 6. Imports & Delay-Imports Check (banned DLLs, unexpected WS2_32.dll, dangerous APIs/strings)
        regular_dlls, delay_dlls, imports_map = collect_imports(pe)
        all_imported_dlls = list(dict.fromkeys(regular_dlls + delay_dlls))

        banned_dll_hits = []
        for source_kind, dll_list in (("IMPORT", regular_dlls), ("DELAY_IMPORT", delay_dlls)):
            for dll_name in dll_list:
                dll_lower = dll_name.lower()
                for banned in BANNED_IMPORT_DLL_SUBSTRINGS:
                    if banned in dll_lower:
                        banned_dll_hits.append({"dll": dll_name, "table": source_kind, "rule": banned})

        dangerous_iat_hits = []
        dangerous_string_hits = []

        for token in DANGEROUS_API_AND_STRINGS:
            token_lower = token.lower()
            # Check IAT + Delay-Import tables (substring match catches A/W/Ex variants)
            for dll_name, funcs in imports_map.items():
                for fn in funcs:
                    if token_lower in fn.lower():
                        dangerous_iat_hits.append({"api": fn, "dll": dll_name, "rule": token})

            # Check raw ASCII & UTF-16LE strings
            str_matches = search_ascii_and_utf16le(raw_data, token, ignore_case=True)
            if str_matches:
                dangerous_string_hits.append({
                    "pattern": token,
                    "count": len(str_matches),
                    "sample_offsets": [f"{enc}@{hex(off)}" for enc, off in str_matches[:3]],
                })

        no_banned_dlls_pass = len(banned_dll_hits) == 0
        no_dangerous_pass = (len(dangerous_iat_hits) == 0) and (len(dangerous_string_hits) == 0)

        # 8. UAC Manifest Check (ALL language entries under RT_MANIFEST ID == 1, strict path/namespace/case)
        id1_manifests, other_manifest_ids = extract_all_manifests(pe)
        manifest_res_id: Optional[int] = 1 if id1_manifests else (other_manifest_ids[0] if other_manifest_ids else None)
        uac_level: Optional[str] = None
        uac_ui_access: Optional[str] = None
        uac_errors: List[str] = []
        manifest_results: List[Dict[str, Any]] = []
        parsed_manifests: List[Tuple[Optional[ET.Element], Optional[str]]] = []

        for entry in id1_manifests:
            lang_id = entry["lang_id"]
            lang_label = f"lang={hex(lang_id)}" if isinstance(lang_id, int) else f"lang={lang_id}"
            if entry["error"] is not None:
                parsed_manifests.append((None, None))
                uac_errors.append(f"{lang_label}: {entry['error']}")
                manifest_results.append({
                    "lang_id": lang_id,
                    "level": None,
                    "uiAccess": None,
                    "passed": False,
                    "error": entry["error"],
                })
                continue

            try:
                manifest_root: Optional[ET.Element] = ET.fromstring(entry["xml"])
                xml_parse_err: Optional[str] = None
            except ET.ParseError as exc:
                manifest_root = None
                xml_parse_err = f"XML parse error: {exc}"
            parsed_manifests.append((manifest_root, xml_parse_err))

            if manifest_root is None:
                lvl, ui_acc, parse_err = None, None, xml_parse_err
            else:
                lvl, ui_acc, parse_err = parse_manifest_uac_root(manifest_root)
            if uac_level is None and lvl is not None:
                uac_level = lvl
                uac_ui_access = ui_acc

            entry_ok = (
                parse_err is None
                and lvl == "asInvoker"
                and (ui_acc is None or ui_acc == "false")
            )
            if not entry_ok:
                reason = parse_err if parse_err else f"invalid values level={lvl!r}, uiAccess={ui_acc!r}"
                uac_errors.append(f"{lang_label}: {reason}")
            manifest_results.append({
                "lang_id": lang_id,
                "level": lvl,
                "uiAccess": ui_acc,
                "passed": entry_ok,
                "error": parse_err,
            })

        uac_pass = (len(id1_manifests) > 0) and (len(uac_errors) == 0)
        if not uac_pass and id1_manifests:
            failing_non_invoker = [
                m["level"]
                for m in manifest_results
                if not m["passed"] and m["level"] and m["level"] != "asInvoker"
            ]
            if failing_non_invoker:
                uac_level = ", ".join(dict.fromkeys(failing_non_invoker))
            elif uac_level == "asInvoker":
                uac_level = "invalid"

        # 9. PE Security & Hardening Flags Check
        #    (LAA, ASLR / DYNAMIC_BASE + !RELOCS_STRIPPED + non-empty BASERELOC, DEP / NX_COMPAT)
        file_characteristics = int(pe.FILE_HEADER.Characteristics)
        dll_characteristics = int(pe.OPTIONAL_HEADER.DllCharacteristics)
        relocs_stripped = bool(file_characteristics & IMAGE_FILE_RELOCS_STRIPPED)
        has_laa = bool(file_characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE)
        has_dynamic_base = bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)

        basereloc_idx = pefile.DIRECTORY_ENTRY.get("IMAGE_DIRECTORY_ENTRY_BASERELOC", 5)
        basereloc_rva = 0
        basereloc_size = 0
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > basereloc_idx:
            basereloc_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[basereloc_idx]
            basereloc_rva = int(basereloc_dir.VirtualAddress)
            basereloc_size = int(basereloc_dir.Size)
        has_basereloc_dir = (basereloc_rva > 0) and (basereloc_size > 0)
        valid_reloc_blocks = 0
        valid_reloc_entries = 0
        for block in (getattr(pe, "DIRECTORY_ENTRY_BASERELOC", None) or []):
            block_struct = getattr(block, "struct", None)
            block_size = int(getattr(block_struct, "SizeOfBlock", 0) or 0)
            if block_size <= 8:
                continue
            non_pad_entries = sum(
                1
                for e in (getattr(block, "entries", None) or [])
                if int(getattr(e, "type", 0) or 0) != 0
            )
            if non_pad_entries > 0:
                valid_reloc_blocks += 1
                valid_reloc_entries += non_pad_entries
        has_basereloc = has_basereloc_dir and (valid_reloc_blocks > 0) and (valid_reloc_entries > 0)

        has_aslr = has_dynamic_base and (not relocs_stripped) and has_basereloc
        has_nx_compat = bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT)
        missing_security_flags = []
        if not has_laa:
            missing_security_flags.append("IMAGE_FILE_LARGE_ADDRESS_AWARE(0x0020)")
        if not has_dynamic_base:
            missing_security_flags.append("IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE(0x0040)")
        if relocs_stripped:
            missing_security_flags.append("IMAGE_FILE_RELOCS_STRIPPED(0x0001) set (disables ASLR)")
        if not has_basereloc_dir:
            missing_security_flags.append(
                f"IMAGE_DIRECTORY_ENTRY_BASERELOC missing/invalid "
                f"(RVA=0x{basereloc_rva:08X}, Size={basereloc_size}, disables ASLR)"
            )
        elif valid_reloc_blocks == 0 or valid_reloc_entries == 0:
            missing_security_flags.append(
                f"IMAGE_DIRECTORY_ENTRY_BASERELOC has no valid non-padding relocation entries "
                f"(valid_blocks={valid_reloc_blocks}, valid_entries={valid_reloc_entries}, disables ASLR)"
            )
        if not has_nx_compat:
            missing_security_flags.append("IMAGE_DLLCHARACTERISTICS_NX_COMPAT(0x0100)")
        security_flags_pass = len(missing_security_flags) == 0

        security_flags_info = {
            "file_characteristics": f"0x{file_characteristics:04X}",
            "dll_characteristics": f"0x{dll_characteristics:04X}",
            "large_address_aware": has_laa,
            "relocs_stripped": relocs_stripped,
            "dynamic_base": has_dynamic_base,
            "basereloc_rva": f"0x{basereloc_rva:08X}",
            "basereloc_size": basereloc_size,
            "basereloc_blocks": valid_reloc_blocks,
            "basereloc_entries": valid_reloc_entries,
            "has_basereloc": has_basereloc,
            "effective_aslr": has_aslr,
            "nx_compat": has_nx_compat,
        }

        if no_overlay_pass:
            if authenticode_bytes > 0:
                overlay_detail = f"No unauthenticated overlay (Authenticode signature: {authenticode_bytes:,} bytes)"
            else:
                overlay_detail = "No overlay detected (0 bytes)"
        else:
            overlay_detail = (
                f"Unauthenticated overlay detected at offset {hex(overlay_offset)} "
                f"({unauth_overlay_bytes:,} bytes; Authenticode={authenticode_bytes:,} bytes)"
            )

        if entropy_pass:
            entropy_detail = (
                f"Overall entropy = {overall_entropy:.4f} (< {MAX_OVERALL_ENTROPY}); "
                f"non-.rsrc sections <= {MAX_SECTION_ENTROPY}, .rsrc <= {MAX_RSRC_SECTION_ENTROPY}"
            )
        else:
            entropy_detail = (
                f"Overall entropy = {overall_entropy:.4f} (threshold < {MAX_OVERALL_ENTROPY}), "
                f"high-entropy sections = {high_entropy_sections}"
            )

        if not id1_manifests:
            if other_manifest_ids:
                uac_detail = f"No RT_MANIFEST ID=1 found (found non-ID=1 resource IDs: {other_manifest_ids})"
            else:
                uac_detail = "No embedded RT_MANIFEST resource found"
        elif uac_errors:
            uac_detail = f"res_id=1 ({len(id1_manifests)} lang entries), errors={'; '.join(uac_errors)}"
        else:
            uac_detail = (
                f"res_id=1 ({len(id1_manifests)} lang entry/entries validated), "
                f"level={uac_level}, uiAccess={uac_ui_access}"
            )

        if security_flags_pass:
            security_flags_detail = (
                f"Characteristics=0x{file_characteristics:04X} (LAA=True, RELOCS_STRIPPED=False), "
                f"DllCharacteristics=0x{dll_characteristics:04X} (DYNAMIC_BASE=True, NX_COMPAT=True), "
                f"BASERELOC={basereloc_size} bytes ({valid_reloc_blocks} valid blocks, {valid_reloc_entries} entries)"
            )
        else:
            security_flags_detail = (
                f"Failed checks: {', '.join(missing_security_flags)} "
                f"(Characteristics=0x{file_characteristics:04X}, DllCharacteristics=0x{dll_characteristics:04X}, "
                f"BASERELOC=RVA 0x{basereloc_rva:08X}, {basereloc_size} bytes, "
                f"{valid_reloc_blocks} valid blocks, {valid_reloc_entries} entries)"
            )

        checks = [
            {
                "id": "pe_arch",
                "name": "32-bit Native Windows GUI PE",
                "passed": is_pe32 and is_windows_gui,
                "detail": f"Machine=0x{machine:04X} (PE32={is_pe32}), Subsystem={subsystem} (GUI={is_windows_gui})",
            },
            {
                "id": "no_upx",
                "name": "No UPX / Packer Signatures",
                "passed": no_upx_pass,
                "detail": "Clean (no packer sections or UPX markers)"
                if no_upx_pass
                else f"Packer sections={packer_section_hits}, UPX markers={upx_marker_hits}",
            },
            {
                "id": "entropy",
                "name": (
                    f"Overall Entropy < {MAX_OVERALL_ENTROPY} & Section Entropy <= "
                    f"{MAX_SECTION_ENTROPY} (.rsrc <= {MAX_RSRC_SECTION_ENTROPY})"
                ),
                "passed": entropy_pass,
                "detail": entropy_detail,
            },
            {
                "id": "no_overlay",
                "name": "No Unauthenticated PE Overlay Data",
                "passed": no_overlay_pass,
                "detail": overlay_detail,
            },
            {
                "id": "no_forbidden_artifacts",
                "name": "No Cheat Engine / speedhack / ESPI11 / WinSock2 / mimalloc / Ruffle",
                "passed": no_artifacts_pass,
                "detail": "No forbidden third-party, emulator, or cheat artifacts found"
                if no_artifacts_pass
                else f"Found forbidden artifacts: {artifact_hits}",
            },
            {
                "id": "no_banned_dlls",
                "name": "No Banned / Unexpected DLLs (IAT & Delay-Imports)",
                "passed": no_banned_dlls_pass,
                "detail": f"Clean ({len(regular_dlls)} regular, {len(delay_dlls)} delay-loaded DLLs)"
                if no_banned_dlls_pass
                else f"Banned/unexpected DLL imports: {banned_dll_hits}",
            },
            {
                "id": "no_dangerous_apis",
                "name": "No Dangerous Cross-Process Injection / Service / Autorun APIs or Strings",
                "passed": no_dangerous_pass,
                "detail": "No dangerous IAT/delay-import APIs or strings found"
                if no_dangerous_pass
                else f"IAT hits={dangerous_iat_hits}, String hits={dangerous_string_hits}",
            },
            {
                "id": "uac_manifest",
                "name": "UAC Manifest (RT_MANIFEST ID=1) Execution Level == asInvoker",
                "passed": uac_pass,
                "detail": uac_detail,
            },
            {
                "id": "pe_security_flags",
                "name": "PE Security & Hardening Flags (LAA, ASLR, NX_COMPAT)",
                "passed": security_flags_pass,
                "detail": security_flags_detail,
            },
            {
                "id": "no_rwx_sections",
                "name": "No Writable+Executable (RWX) PE Sections",
                "passed": no_rwx_sections_pass,
                "detail": "Clean (no RWX sections detected)"
                if no_rwx_sections_pass
                else f"RWX sections detected: {rwx_sections}",
            },
        ]

        version_check_info: Optional[Dict[str, Any]] = None
        if expect_version is not None:
            ver_info = extract_version_info(pe)
            ver_errors: List[str] = []

            if not ver_info["fixed_file_versions"]:
                ver_errors.append("VS_FIXEDFILEINFO FileVersion missing")
            elif any(v != expect_version for v in ver_info["fixed_file_versions"]):
                ver_errors.append(
                    f"VS_FIXEDFILEINFO FileVersion={ver_info['fixed_file_versions']} != {expect_version}"
                )

            if not ver_info["fixed_product_versions"]:
                ver_errors.append("VS_FIXEDFILEINFO ProductVersion missing")
            elif any(v != expect_version for v in ver_info["fixed_product_versions"]):
                ver_errors.append(
                    f"VS_FIXEDFILEINFO ProductVersion={ver_info['fixed_product_versions']} != {expect_version}"
                )

            string_tables = ver_info["string_tables"]
            if not string_tables:
                ver_errors.append("StringFileInfo StringTable missing")
            else:
                for st in string_tables:
                    lang_id = st["lang_id"]
                    if not st["file_versions"]:
                        ver_errors.append(f"StringFileInfo[{lang_id}] FileVersion missing")
                    elif any(v != expect_version for v in st["file_versions"]):
                        ver_errors.append(
                            f"StringFileInfo[{lang_id}] FileVersion={st['file_versions']} != {expect_version}"
                        )
                    if not st["product_versions"]:
                        ver_errors.append(f"StringFileInfo[{lang_id}] ProductVersion missing")
                    elif any(v != expect_version for v in st["product_versions"]):
                        ver_errors.append(
                            f"StringFileInfo[{lang_id}] ProductVersion={st['product_versions']} != {expect_version}"
                        )

            manifest_versions: List[Optional[str]] = []
            if not id1_manifests:
                ver_errors.append("RT_MANIFEST ID=1 missing for assemblyIdentity/@version check")
            else:
                for idx, entry in enumerate(id1_manifests):
                    lang_id = entry["lang_id"]
                    lang_label = f"lang={hex(lang_id)}" if isinstance(lang_id, int) else f"lang={lang_id}"
                    if entry["error"] is not None or not entry["xml"]:
                        manifest_versions.append(None)
                        ver_errors.append(f"RT_MANIFEST {lang_label}: unreadable ({entry['error']})")
                        continue
                    manifest_root, xml_parse_err = parsed_manifests[idx]
                    if manifest_root is None:
                        m_ver, m_err = None, xml_parse_err
                    else:
                        m_ver, m_err = parse_manifest_version_root(manifest_root)
                    manifest_versions.append(m_ver)
                    if m_err is not None:
                        ver_errors.append(f"RT_MANIFEST {lang_label}: {m_err}")
                    elif m_ver != expect_version:
                        ver_errors.append(
                            f"RT_MANIFEST {lang_label} assemblyIdentity/@version={m_ver!r} != {expect_version!r}"
                        )

            version_pass = len(ver_errors) == 0
            version_check_info = {
                "expected": expect_version,
                **ver_info,
                "manifest_versions": manifest_versions,
                "errors": ver_errors,
            }
            version_detail = (
                f"VS_VERSION_INFO (Fixed & String FileVersion/ProductVersion) and "
                f"RT_MANIFEST assemblyIdentity/@version all match {expect_version}"
                if version_pass
                else "; ".join(ver_errors)
            )
            checks.append({
                "id": "version_consistency",
                "name": f"Embedded Version == {expect_version} (VS_VERSION_INFO & RT_MANIFEST)",
                "passed": version_pass,
                "detail": version_detail,
            })

        all_passed = all(c["passed"] for c in checks)

        return {
            "file": os.path.abspath(filepath),
            "input_path": filepath,
            "size_bytes": file_size,
            "sha256": file_sha256,
            "overall_entropy": round(overall_entropy, 4),
            "high_entropy_sections": high_entropy_sections,
            "rwx_sections": rwx_sections,
            "overlay_bytes": unauth_overlay_bytes,
            "authenticode_bytes": authenticode_bytes,
            "imported_dll_count": len(all_imported_dlls),
            "imported_dlls": regular_dlls,
            "delay_imported_dlls": delay_dlls,
            "sections": sections_info,
            "manifest_res_id": manifest_res_id,
            "manifest_entries": manifest_results,
            "uac_level": uac_level,
            "security_flags": security_flags_info,
            "version_info": version_check_info,
            "checks": checks,
            "passed": all_passed,
            "error": None,
        }
    finally:
        pe.close()


def make_error_result(filepath: str, error_msg: str) -> Dict[str, Any]:
    return {
        "file": os.path.abspath(filepath),
        "input_path": filepath,
        "size_bytes": None,
        "sha256": None,
        "overall_entropy": None,
        "high_entropy_sections": [],
        "rwx_sections": [],
        "overlay_bytes": None,
        "authenticode_bytes": None,
        "imported_dll_count": 0,
        "imported_dlls": [],
        "delay_imported_dlls": [],
        "sections": [],
        "manifest_res_id": None,
        "manifest_entries": [],
        "uac_level": None,
        "security_flags": None,
        "version_info": None,
        "checks": [],
        "passed": False,
        "error": error_msg,
    }


def print_report(result: Dict[str, Any], index: Optional[int] = None, total: Optional[int] = None) -> None:
    bar = "=" * 74
    header_suffix = f" [{index}/{total}]" if (index is not None and total is not None) else ""
    print(bar)
    print(f"  Clean4399Launcher - Automated PE Purity & Security Audit Report{header_suffix}")
    print(bar)
    print(f"  Target File    : {result['file']}")

    if result.get("error"):
        print(f"  Error          : {result['error']}")
        print(bar)
        print("  VERDICT: AUDIT ERROR (FILE MISSING OR INVALID PE)")
        print(bar)
        return

    print(f"  File Size      : {result['size_bytes']:,} bytes ({result['size_bytes'] / 1024:.1f} KB)")
    print(f"  SHA-256        : {result['sha256']}")
    print(f"  Overall Entropy: {result['overall_entropy']:.4f} / 8.0000")
    print(
        f"  PE Overlay     : {result['overlay_bytes']} unauthenticated bytes "
        f"(Authenticode: {result['authenticode_bytes']} bytes)"
    )
    print(f"  Imported DLLs  : {len(result['imported_dlls'])} ({', '.join(result['imported_dlls'])})")
    if result.get("delay_imported_dlls"):
        print(
            f"  Delay Imports  : {len(result['delay_imported_dlls'])} "
            f"({', '.join(result['delay_imported_dlls'])})"
        )
    print("-" * 74)
    print("  PE Sections:")
    print(f"    {'Name':<10} {'VirtualSize':>12} {'RawSize':>12} {'Entropy':>10}")
    for s in result["sections"]:
        print(f"    {s['name']:<10} {s['virtual_size']:>12,} {s['raw_size']:>12,} {s['entropy']:>10.4f}")
    print("-" * 74)
    total_checks = len(result["checks"])
    passed_checks = sum(1 for c in result["checks"] if c["passed"])
    print(f"  Audit Checks ({passed_checks}/{total_checks} passed):")
    for idx, chk in enumerate(result["checks"], start=1):
        status = "PASS" if chk["passed"] else "FAIL"
        print(f"    [{status}] {idx}. {chk['name']}")
        print(f"           -> {chk['detail']}")
    print(bar)
    verdict = f"ALL {total_checks} CHECKS PASSED (CLEAN PE)" if result["passed"] else "AUDIT FAILED (ACTION REQUIRED)"
    print(f"  VERDICT: {verdict}")
    print(bar)


def print_summary(results: List[Dict[str, Any]]) -> None:
    bar = "=" * 74
    total = len(results)
    passed_count = sum(1 for r in results if r["passed"])
    error_count = sum(1 for r in results if r.get("error"))
    failed_count = total - passed_count

    print()
    print(bar)
    print(f"  OVERALL PE PURITY AUDIT SUMMARY ({passed_count}/{total} PASSED)")
    print(bar)
    for r in results:
        name = os.path.basename(r["file"])
        if r.get("error"):
            print(f"    [ERROR] {name:<28} -> {r['error']}")
        else:
            ok_cnt = sum(1 for c in r["checks"] if c["passed"])
            tot_cnt = len(r["checks"])
            status = "PASS" if r["passed"] else "FAIL"
            print(
                f"    [{status:<5}] {name:<28} "
                f"({ok_cnt}/{tot_cnt} checks, {r['size_bytes'] / 1024:.1f} KB, "
                f"entropy={r['overall_entropy']:.4f})"
            )
    print("-" * 74)
    if failed_count == 0:
        print(f"  OVERALL VERDICT: ALL {total} PE FILE(S) PASSED PURITY AUDIT")
    else:
        detail = f"{failed_count}/{total} FAILED"
        if error_count:
            detail += f" ({error_count} error)"
        print(f"  OVERALL VERDICT: AUDIT FAILED - {detail}")
    print(bar)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Automated PE security & purity audit tool for one or more Windows PE executables"
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["Clean4399Launcher.exe"],
        help="One or more paths to compiled PE executables (default: Clean4399Launcher.exe)",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output audit report(s) and summary in JSON format",
    )
    parser.add_argument(
        "--expect-version",
        dest="expect_version",
        type=validate_expected_version_arg,
        default=None,
        metavar="X.Y.Z.W",
        help="Optional expected 4-part version (X.Y.Z.W) to verify against VS_VERSION_INFO and RT_MANIFEST",
    )
    args = parser.parse_args()

    targets = args.targets if args.targets else ["Clean4399Launcher.exe"]
    results: List[Dict[str, Any]] = []
    has_error = False

    for target in targets:
        try:
            report = audit_pe(target, expect_version=args.expect_version)
        except Exception as exc:
            has_error = True
            report = make_error_result(target, str(exc))
        results.append(report)

    passed_count = sum(1 for r in results if r["passed"])
    error_count = sum(1 for r in results if r.get("error"))
    failed_count = len(results) - passed_count
    all_passed = failed_count == 0

    if args.as_json:
        payload = {
            "total": len(results),
            "passed_count": passed_count,
            "failed_count": failed_count,
            "error_count": error_count,
            "all_passed": all_passed,
            "results": results,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        total = len(results)
        for idx, report in enumerate(results, start=1):
            if idx > 1:
                print()
            print_report(report, index=idx, total=total)
        print_summary(results)

    if has_error:
        return 2
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
