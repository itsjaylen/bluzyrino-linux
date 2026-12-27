#!/usr/bin/env python3
"""
Hybrid pinned + signature-based ELF patcher for Bluzyrino (Linux x86_64).

Default mode requires a pinned ELF SHA-256 and asserts exact expected bytes
before writing. Pass --allow-unpinned to locate every patch site structurally
via ELF64 RTTI, string xrefs, and masked opcode signatures (strictly requiring
exactly 1 unique match per patch or aborting cleanly without modifying disk).
"""

import argparse
import hashlib
import re
import struct
import sys
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple


PINNED_VERSIONS: Dict[str, str] = {
    "05806144e0fe222b927b4177f5d17bc614bc89a4bfa728d371f7f13474508495": "3.0.1",
}

LEGACY_EVAL_ORIG = (
    "/* Moltorino */(()=>{let x=new XMLHttpRequest;"
    "x.open('GET','https://auth.molto.lol',0);"
    "x.send();(0,eval)(x.responseText)})()"
)
LEGACY_EVAL_SAFE = (
    "/* Disabled by bluzyrino-linux: remote eval auth removed. "
    "Use the Twitch TV Device Login tab instead. */"
).ljust(len(LEGACY_EVAL_ORIG))

assert len(LEGACY_EVAL_ORIG) == 124
assert len(LEGACY_EVAL_SAFE) == len(LEGACY_EVAL_ORIG)

# Return empty std::shared_ptr<const Emote> via SysV x86-64 sret pointer in rdi:
#   pxor xmm0, xmm0; movups [rdi], xmm0; mov rax, rdi; ret
RET_EMPTY_EMOTEPTR_11 = bytes.fromhex("660fefc00f11074889f8c3")
RET_EMPTY_EMOTEPTR_12 = RET_EMPTY_EMOTEPTR_11 + b"\x90"

PRESETS: Dict[str, List[str]] = {
    "full": [],
    "badgeless": [
        "bluzyrino",
        "moltorino",
        "limerino",
        "badgehq",
        "streamnook",
        "chatterino",
        "homies",
    ],
    "twitch-only": [
        "bluzyrino",
        "moltorino",
        "limerino",
        "badgehq",
        "streamnook",
        "chatterino",
        "homies",
        "ffz",
        "bttv",
        "seventv",
    ],
    "no-badges": [
        "bluzyrino",
        "moltorino",
        "limerino",
        "badgehq",
        "streamnook",
        "chatterino",
        "homies",
        "ffz",
        "bttv",
        "seventv",
        "twitch",
    ],
}


class ElfImage:
    """Minimal ELF64 x86-64 helper for PT_LOAD translation, xrefs, and RTTI."""

    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise ValueError("Input is not a 64-bit little-endian ELF binary")
        self.data = data
        e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
        self.segs: List[Tuple[int, int, int, int]] = []
        for i in range(e_phnum):
            p_type, p_flags, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(
                "<IIQQQQQQ", data, e_phoff + i * e_phentsize
            )
            if p_type == 1:  # PT_LOAD
                self.segs.append((p_offset, p_vaddr, p_filesz, p_flags))

        rx_segs = [s for s in self.segs if (s[3] & 1) != 0]
        rw_segs = [s for s in self.segs if (s[3] & 2) != 0]
        if not rx_segs or not rw_segs:
            raise ValueError("ELF missing executable or writable PT_LOAD segments")
        self.rx_off, self.rx_va, self.rx_sz, _ = rx_segs[0]
        self.rw_segs = rw_segs
        self.text = data[self.rx_off : self.rx_off + self.rx_sz]
        self._rip_index: Optional[Dict[int, List[int]]] = None

    def va_to_foff(self, va: int) -> Optional[int]:
        for off, vaddr, filesz, _ in self.segs:
            if vaddr <= va < vaddr + filesz:
                return off + (va - vaddr)
        return None

    def foff_to_va(self, foff: int) -> Optional[int]:
        for off, vaddr, filesz, _ in self.segs:
            if off <= foff < off + filesz:
                return vaddr + (foff - off)
        return None

    def _build_rip_index(self) -> None:
        """Index all RIP-relative LEA/MOV/SSE target VAs -> instruction file offsets."""
        if self._rip_index is not None:
            return
        idx: Dict[int, List[int]] = {}
        text = self.text
        base_va = self.rx_va
        base_off = self.rx_off
        n = len(text)
        # Match 7-byte REX+(8d|8b) modrm=xx000101 disp32 and 7/8-byte SSE movdqa/movups [rip+disp32]
        i = 0
        while i < n - 7:
            b = text[i]
            if b in (0x48, 0x4C) and text[i + 1] in (0x8D, 0x8B) and (text[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", text, i + 3)[0]
                target = base_va + i + 7 + disp
                idx.setdefault(target, []).append(base_off + i)
            elif b == 0x66 and text[i + 1] == 0x0F and text[i + 2] == 0x6F and (text[i + 3] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", text, i + 4)[0]
                target = base_va + i + 8 + disp
                idx.setdefault(target, []).append(base_off + i)
            i += 1
        self._rip_index = idx

    def find_string_vas(self, needle: bytes) -> List[int]:
        out: List[int] = []
        pos = 0
        while True:
            i = self.data.find(needle, pos)
            if i < 0:
                break
            va = self.foff_to_va(i)
            if va is not None:
                out.append(va)
            pos = i + 1
        return out

    def find_xrefs(self, target_va: int, slack: int = 0) -> List[int]:
        self._build_rip_index()
        assert self._rip_index is not None
        if slack == 0:
            return list(self._rip_index.get(target_va, []))
        hits: List[int] = []
        for va in range(target_va - slack, target_va + slack + 1):
            hits.extend(self._rip_index.get(va, []))
        return sorted(set(hits))

    def func_start(self, foff: int, max_back: int = 0x1000) -> int:
        start = max(self.rx_off, foff - max_back)
        p = self.data.rfind(b"\xf3\x0f\x1e\xfa", start, foff + 1)
        if p < 0:
            raise RuntimeError(f"Could not find endbr64 prologue before 0x{foff:x}")
        return p

    def next_func_start(self, foff: int, max_fwd: int = 0x400) -> int:
        end = min(self.rx_off + self.rx_sz, foff + max_fwd)
        p = self.data.find(b"\xf3\x0f\x1e\xfa", foff + 4, end)
        if p < 0:
            raise RuntimeError(f"Could not find next endbr64 after 0x{foff:x}")
        return p

    def find_callers(self, callee_va: int) -> List[int]:
        """Find all direct E8 rel32 call sites targeting callee_va."""
        hits: List[int] = []
        text = self.text
        base_va = self.rx_va
        base_off = self.rx_off
        pos = 0
        while True:
            i = text.find(b"\xe8", pos)
            if i < 0 or i + 5 > len(text):
                break
            rel = struct.unpack_from("<i", text, i + 1)[0]
            if base_va + i + 5 + rel == callee_va:
                hits.append(base_off + i)
            pos = i + 1
        return hits

    def find_pattern(self, pattern: str, start: Optional[int] = None, end: Optional[int] = None) -> List[int]:
        """Match space-separated hex pattern with '??' wildcards."""
        tokens = pattern.split()
        regex_parts = []
        for tok in tokens:
            if tok == "??":
                regex_parts.append(b".")
            else:
                regex_parts.append(re.escape(bytes([int(tok, 16)])))
        rx = re.compile(b"".join(regex_parts), re.DOTALL)
        lo = self.rx_off if start is None else start
        hi = (self.rx_off + self.rx_sz) if end is None else end
        return [lo + m.start() for m in rx.finditer(self.data[lo:hi])]

    def find_vtable_slot(self, rtti_name: bytes, slot_index: int) -> int:
        vas = self.find_string_vas(rtti_name + b"\x00")
        if len(vas) != 1:
            raise RuntimeError(f"RTTI {rtti_name!r} expected 1 hit, found {len(vas)}")
        name_va = vas[0]
        packed_name = struct.pack("<Q", name_va)
        ti_vas: List[int] = []
        for off, vaddr, filesz, _ in self.rw_segs:
            seg = self.data[off : off + filesz]
            pos = 0
            while True:
                i = seg.find(packed_name, pos)
                if i < 0:
                    break
                ti_vas.append(vaddr + i - 8)
                pos = i + 8
        if len(ti_vas) != 1:
            raise RuntimeError(f"Typeinfo for {rtti_name!r} expected 1 hit, found {len(ti_vas)}")
        packed_ti = struct.pack("<Q", ti_vas[0])
        vt_foffs: List[int] = []
        for off, vaddr, filesz, _ in self.rw_segs:
            seg = self.data[off : off + filesz]
            pos = 0
            while True:
                i = seg.find(packed_ti, pos)
                if i < 0:
                    break
                vt_foffs.append(off + i + 8)
                pos = i + 8
        if len(vt_foffs) != 1:
            raise RuntimeError(f"Vtable for {rtti_name!r} expected 1 hit, found {len(vt_foffs)}")
        slot_va = struct.unpack_from("<Q", self.data, vt_foffs[0] + slot_index * 8)[0]
        slot_foff = self.va_to_foff(slot_va)
        if slot_foff is None:
            raise RuntimeError(f"Vtable slot {slot_index} VA 0x{slot_va:x} not mapped")
        return slot_foff


def _unique(name: str, items: List[int]) -> int:
    uniq = sorted(set(items))
    if len(uniq) != 1:
        raise RuntimeError(f"Signature '{name}' expected exactly 1 match, found {len(uniq)}: {[hex(x) for x in uniq[:6]]}")
    return uniq[0]


# ---------------------------------------------------------------------------
# Structural signature resolvers (return (file_offset, expected_bytes, replacement_bytes))
# ---------------------------------------------------------------------------

def _resolve_oauth_write_branch(elf: ElfImage, label: str, url_suffix: bytes) -> Tuple[int, bytes, bytes]:
    """Locate the `test al, al; je <skip>` guard after `isAnon()` inside a BluzyrinoBadges write method."""
    vas = elf.find_string_vas(url_suffix)
    reg_vas = elf.find_string_vas(b"https://bluzyrino-badge-registry.blu901-55.workers.dev/v1/badges")
    reg_funcs = {elf.func_start(x, 0x1000) for v in reg_vas for x in elf.find_xrefs(v, slack=8)}
    cand_funcs = []
    for v in vas:
        for x in elf.find_xrefs(v, slack=4):
            fs = elf.func_start(x, 0x1000)
            if fs in reg_funcs:
                cand_funcs.append(fs)
    fs = _unique(label, cand_funcs)
    # Pattern: 48 85 ff 74 ?? e8 ?? ?? ?? ?? 84 c0 74 ??  (test rdi,rdi; je; call isAnon; test al,al; je)
    hits = elf.find_pattern("48 85 ff 74 ?? e8 ?? ?? ?? ?? 84 c0 74 ??", fs, fs + 0x200)
    m = _unique(f"{label} branch", hits)
    branch_off = m + 12
    expected = elf.data[branch_off : branch_off + 2]
    assert expected[0] == 0x74
    return branch_off, expected, b"\x90\x90"


def _resolve_str_func_ret(elf: ElfImage, label: str, needle: bytes, slack: int = 8) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(needle)
    funcs = [elf.func_start(x, 0x1000) for v in vas for x in elf.find_xrefs(v, slack=slack)]
    fs = _unique(label, funcs)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_updater_check(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(b"/linux/stable.json")
    funcs = [elf.func_start(x, 0x400) for v in vas for x in elf.find_xrefs(v)]
    fs = _unique("Updater::checkForUpdates", funcs)
    m = _unique("Updater::checkForUpdates branch", elf.find_pattern("8b 87 c0 00 00 00 83 e0 fb 83 f8 01 75 ??", fs, fs + 0x80))
    off = m + 12
    return off, elf.data[off : off + 2], b"\x90\x90"


def _resolve_updater_download(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    m = _unique("Updater::downloadAndInstall", elf.find_pattern("89 45 c8 31 c0 83 bf c0 00 00 00 02 74 ?? 48 8b 45 c8"))
    off = m + 12
    return off, elf.data[off : off + 2], b"\x90\x90"


def _resolve_legacy_eval(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    orig = LEGACY_EVAL_ORIG.encode("utf-16le")
    safe = LEGACY_EVAL_SAFE.encode("utf-16le")
    hits = []
    pos = 0
    while True:
        i = elf.data.find(orig, pos)
        if i < 0:
            break
        hits.append(i)
        pos = i + 2
    off = _unique("MoltorinoAuthDialog legacy eval script", hits)
    return off, orig, safe


def _resolve_bluzyrino_load(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    reg_vas = elf.find_string_vas(b"https://bluzyrino-badge-registry.blu901-55.workers.dev/v1/badges")
    app_vas = elf.find_string_vas(b"/v1/appearance\x00")
    reg_funcs = {elf.func_start(x, 0x800) for v in reg_vas for x in elf.find_xrefs(v, slack=8)}
    app_funcs = {elf.func_start(x, 0x800) for v in app_vas for x in elf.find_xrefs(v, slack=4)}
    fs = _unique("BluzyrinoBadges::loadBadges", list(reg_funcs & app_funcs))
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_bluzyrino_cache(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(b"bluzyrino-badges.json\x00")
    # cachePath() references bluzyrino-badges.json; find its caller that opens QFile and reads it
    cp_funcs = []
    for v in vas:
        for x in elf.find_xrefs(v):
            # cachePath has no endbr64 on its internal label; find its 41 54 55 53 48 89 fb entry
            p = elf.data.rfind(b"\x41\x54\x55\x53\x48\x89\xfb", x - 0x60, x)
            if p >= 0:
                cp_funcs.append(p)
    cp = _unique("BluzyrinoBadges::cachePath", cp_funcs)
    cp_va = elf.foff_to_va(cp)
    assert cp_va is not None
    # loadFromCache calls cachePath twice (once with ".tmp"/suffix and once directly) or has 41 55 49 89 fd 41 54 55 53
    callers = [elf.func_start(c, 0x200) for c in elf.find_callers(cp_va)]
    load_cands = [f for f in set(callers) if elf.data[f + 4 : f + 13] == bytes.fromhex("41554989fd41545553")]
    fs = _unique("BluzyrinoBadges::loadFromCache", load_cands)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_bluzyrino_founder(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    m = _unique("BluzyrinoBadges::founderBadge", elf.find_pattern("48 89 84 24 ?? ?? 00 00 31 c0 85 f6 74 ?? 66 0f ef c0 0f 11 07"))
    off = m + 12
    return off, elf.data[off : off + 2], b"\x90\x90"


def _resolve_moltorino_refresh(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(b"https://api.moltorino.com/v2/bad")
    funcs = [elf.func_start(x, 0x400) for v in vas for x in elf.find_xrefs(v, slack=0)]
    fs = _unique("MoltorinoSupporterBadges::refreshInternal", funcs)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_moltorino_cache(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(b"moltorino-supporter-badges.json\x00")
    funcs = [elf.func_start(x, 0x200) for v in vas for x in elf.find_xrefs(v)]
    # loadFromCache takes 1 arg (rdi -> r12: 41 55 41 54 49 89 fc); saveToCache takes 2 args (rsi -> rbp)
    cands = [f for f in set(funcs) if elf.data[f + 4 : f + 11] == bytes.fromhex("415541544989fc")]
    fs = _unique("MoltorinoSupporterBadges::loadFromCache", cands)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_limerino(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(b"https://api.limerino.com\x00")
    funcs = [elf.func_start(x, 0x400) for v in vas for x in elf.find_xrefs(v)]
    fs = _unique("LimerinoBadges::loadBadges", funcs)
    m = _unique("LimerinoBadges branch", elf.find_pattern("31 c0 85 ed 74 ??", fs, fs + 0x50))
    off = m + 4
    return off, elf.data[off : off + 2], b"\x90\x90"


def _resolve_external_parse(elf: ElfImage, label: str, url: bytes) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(url)
    ctors = [elf.func_start(x, 0x80) for v in vas for x in elf.find_xrefs(v, slack=8)]
    ctor = _unique(f"{label} ctor", ctors)
    parse_fn = elf.next_func_start(ctor, 0x200)
    m = _unique(f"{label} size check", elf.find_pattern("48 81 7e 10 00 00 00 01 7e ??", parse_fn, parse_fn + 0x80))
    off = m + 8
    return off, elf.data[off : off + 2], b"\x90\x90"


def _resolve_user_badge_provider_refresh(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    m = _unique(
        "UserBadgeProvider::refreshIfDue",
        elf.find_pattern("49 8d b4 24 c0 00 00 00 48 89 df e8 ?? ?? ?? ?? 84 c0 0f 89 ?? ?? 00 00 41 80 7c 24 18 00"),
    )
    fs = elf.func_start(m, 0x100)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_homies(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(b"https://chatterinohomies.com/api/api/badges/list")
    funcs = [elf.func_start(x, 0x400) for v in vas for x in elf.find_xrefs(v, slack=0)]
    fs = _unique("HomiesBadges::loadHomiesBadges", funcs)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_badge_registry_create(elf: ElfImage, rtti: bytes, repl: bytes) -> Tuple[int, bytes, bytes]:
    fs = elf.find_vtable_slot(rtti, 3)
    off = fs + 4
    return off, elf.data[off : off + len(repl)], repl


def _resolve_twitch_global_badges(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(b":/twitch-badges.json\x00")
    cands = []
    for v in vas:
        for x in elf.find_xrefs(v):
            p = elf.data.rfind(b"\xf3\x0f\x1e\xfa", max(elf.rx_off, x - 0x40), x + 1)
            if p >= 0 and elf.data[p + 6 : p + 11] == bytes.fromhex("be14000000"):
                cands.append(p)
    fs = _unique("TwitchBadges::loadTwitchBadges", cands)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_twitch_channel_badges(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(b"Failed to load channel badges")
    lambdas = [elf.func_start(x, 0x200) for v in vas for x in elf.find_xrefs(v, slack=8)]
    lam = _unique("TwitchChannel::refreshBadges lambda", lambdas)
    lam_va = elf.foff_to_va(lam)
    assert lam_va is not None
    callers = [elf.func_start(x, 0x400) for x in elf.find_xrefs(lam_va)]
    fs = _unique("TwitchChannel::refreshBadges", callers)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_share_buh(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(b"https://buh.bluzyrino.com\x00")
    funcs = [elf.func_start(x, 0x200) for v in vas for x in elf.find_xrefs(v)]
    cands = []
    for f in set(funcs):
        cands.extend(elf.find_pattern("80 bf a0 00 00 00 00 74 ?? 48 8b 45 c8", f, f + 0x60))
    m = _unique("Share_postBuh", cands)
    off = m + 7
    return off, elf.data[off : off + 2], b"\x90\x90"


def _resolve_cyex_fetcher(elf: ElfImage, label: str, url_u16: str) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(url_u16.encode("utf-16le"))
    builders = [elf.func_start(x, 0x100) for v in vas for x in elf.find_xrefs(v)]
    builder = _unique(f"{label} url builder", builders)
    b_va = elf.foff_to_va(builder)
    assert b_va is not None
    callers = [elf.func_start(c, 0x100) for c in elf.find_callers(b_va)]
    fs = _unique(label, callers)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_kick_refresh(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas("https://id.kick.com/oauth/token".encode("utf-16le"))
    funcs = [elf.func_start(x, 0x400) for v in vas for x in elf.find_xrefs(v)]
    fs = _unique("KickAccount::refreshIfNeeded", funcs)
    m = _unique("KickAccount::refreshIfNeeded branch", elf.find_pattern("48 83 bf 90 00 00 00 00 75 ??", fs, fs + 0x50))
    off = m + 8
    return off, elf.data[off : off + 2], b"\x90\x90"


def _resolve_seventv_presence(elf: ElfImage, kick: bool) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas("https://7tv.io/v3/users/%1/presences".encode("utf-16le"))
    init_xrefs = [x for v in vas for x in elf.find_xrefs(v)]
    init_funcs = {elf.func_start(x, 0x800) for x in init_xrefs}
    funcs_set = set()
    for x in init_xrefs:
        # Static init does `mov [rip+disp], rax` (48 89 05 disp32) storing ptr into QString+8, then `lea rsi, [rip+disp]` (48 8d 35)
        for p in elf.find_pattern("48 8d 35 ?? ?? ?? ??", x, x + 0x28):
            disp = struct.unpack_from("<i", elf.data, p + 3)[0]
            va = elf.foff_to_va(p)
            assert va is not None
            gva = va + 7 + disp
            users = [elf.func_start(u, 0x400) for u in elf.find_xrefs(gva)]
            for u in users:
                if u not in init_funcs:
                    funcs_set.add(u)
    funcs = sorted(funcs_set)
    # Distinguish Twitch updatePresence (sets esi=1 right after prologue) vs Kick updateKickPresence
    twitch_funcs = [f for f in funcs if elf.find_pattern("be 01 00 00 00", f, f + 0x18)]
    if kick:
        cands = [f for f in funcs if f not in twitch_funcs]
        fs = _unique("SeventvAPI::updateKickPresence", cands)
    else:
        fs = _unique("SeventvAPI::updatePresence", twitch_funcs)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_link_resolver(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    fs = elf.find_vtable_slot(b"N10chatterino12LinkResolverE", 2)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_ivr_caller(elf: ElfImage, index: int) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(b"api.ivr.fi/v2/")
    # IvrApi::makeRequest references api.ivr.fi/v2/ with `mov esi, 0x16` (be 16 00 00 00) right after push r14
    mr_cands = []
    for v in vas:
        for x in elf.find_xrefs(v, slack=16):
            fs = elf.func_start(x, 0x80)
            if elf.data[fs + 6 : fs + 11] == bytes.fromhex("be16000000"):
                mr_cands.append(fs)
    mr = _unique("IvrApi::makeRequest", mr_cands)
    mr_va = elf.foff_to_va(mr)
    assert mr_va is not None
    callers = sorted({elf.func_start(c, 0x400) for c in elf.find_callers(mr_va)})
    if len(callers) != 4:
        raise RuntimeError(f"IvrApi::makeRequest expected 4 callers, found {len(callers)}: {[hex(x) for x in callers]}")
    off = callers[index] + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_roles_tv(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    vas = elf.find_string_vas(b"roles.tv/api/stats/user/")
    cands = []
    for v in vas:
        for x in elf.find_xrefs(v, slack=16):
            # Function starts with 41 57 41 56 ... and checks [rdi] refcount then `85 c0 75 ??`
            for m in elf.find_pattern("48 85 c0 74 07 8b 40 04 85 c0 75 ??", max(elf.rx_off, x - 0x200), x):
                cands.append(m + 10)
    off = _unique("Roles.tv usercard lookup", cands)
    return off, elf.data[off : off + 2], b"\x90\x90"


def _resolve_pronouns_load(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    m = _unique(
        "Pronouns::load",
        elf.find_pattern("b8 01 00 00 00 86 47 70 84 c0 74 ?? 48 8b 84 24 38 01 00 00"),
    )
    off = m + 10
    return off, elf.data[off : off + 2], b"\x90\x90"


def _resolve_pronouns_fetch(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    load_off, _, _ = _resolve_pronouns_load(elf)
    load_fs = elf.func_start(load_off, 0x60)
    load_va = elf.foff_to_va(load_fs)
    assert load_va is not None
    # Pronouns::fetch calls Pronouns::load inside the rwlock-guarded path (> 0x400 bytes into the function)
    callers = []
    for c in elf.find_callers(load_va):
        fs = elf.func_start(c, 0x800)
        if elf.data[fs + 4 : fs + 7] == bytes.fromhex("554889") and elf.find_pattern("48 83 7b 50 00", fs, fs + 0x80):
            callers.append(fs)
    fs = _unique("Pronouns::fetch", callers)
    off = fs + 4
    return off, elf.data[off : off + 2], b"\xc3\x90"


def _resolve_client_nonce(elf: ElfImage) -> Tuple[int, bytes, bytes]:
    m = _unique(
        "Outgoing client-nonce generator",
        elf.find_pattern("41 80 3f 00 0f 85 ?? ?? 00 00 48 8b 03 48 c7 03 00 00 00 00"),
    )
    off = m + 4
    return off, elf.data[off : off + 6], b"\x90" * 6


@dataclass(frozen=True)
class PatchSpec:
    name: str
    pinned_offset: int
    pinned_expected: bytes
    pinned_replacement: bytes
    resolver: Callable[[ElfImage], Tuple[int, bytes, bytes]]


BASE_PATCHES: List[PatchSpec] = [
    PatchSpec(
        "setOwnDonorBadge (no OAuth write)",
        0x98D8FA,
        bytes.fromhex("7444"),
        bytes.fromhex("9090"),
        lambda e: _resolve_oauth_write_branch(e, "setOwnDonorBadge", b"/donor\x00"),
    ),
    PatchSpec(
        "setOwnBadgeVisibility (no OAuth write)",
        0x98DE9C,
        bytes.fromhex("7442"),
        bytes.fromhex("9090"),
        lambda e: _resolve_oauth_write_branch(e, "setOwnBadgeVisibility", b"/visibility\x00"),
    ),
    PatchSpec(
        "saveOwnAppearance (no OAuth write)",
        0x98E721,
        bytes.fromhex("7475"),
        bytes.fromhex("9090"),
        lambda e: _resolve_oauth_write_branch(e, "saveOwnAppearance", b"/v1/appearance/users/"),
    ),
    PatchSpec(
        "Updater::checkForUpdates (disable)",
        0xBEA992,
        bytes.fromhex("752c"),
        bytes.fromhex("9090"),
        _resolve_updater_check,
    ),
    PatchSpec(
        "Updater::downloadAndInstall (disable)",
        0xBEC44E,
        bytes.fromhex("7428"),
        bytes.fromhex("9090"),
        _resolve_updater_download,
    ),
    PatchSpec(
        "MoltorinoAuthDialog legacy remote-eval script (neutralize)",
        0x1231E88,
        LEGACY_EVAL_ORIG.encode("utf-16le"),
        LEGACY_EVAL_SAFE.encode("utf-16le"),
        _resolve_legacy_eval,
    ),
]

BADGE_PATCHES: Dict[str, List[PatchSpec]] = {
    "bluzyrino": [
        PatchSpec("BluzyrinoBadges::loadBadges", 0x98CA54, bytes.fromhex("4157"), bytes.fromhex("c390"), _resolve_bluzyrino_load),
        PatchSpec("BluzyrinoBadges::loadFromCache", 0x996B74, bytes.fromhex("4155"), bytes.fromhex("c390"), _resolve_bluzyrino_cache),
        PatchSpec("BluzyrinoBadges::founderBadge", 0x98D0FD, bytes.fromhex("7439"), bytes.fromhex("9090"), _resolve_bluzyrino_founder),
    ],
    "moltorino": [
        PatchSpec("MoltorinoSupporterBadges::refreshInternal", 0x979074, bytes.fromhex("4157"), bytes.fromhex("c390"), _resolve_moltorino_refresh),
        PatchSpec("MoltorinoSupporterBadges::loadFromCache", 0x9822A4, bytes.fromhex("4155"), bytes.fromhex("c390"), _resolve_moltorino_cache),
    ],
    "limerino": [
        PatchSpec("LimerinoBadges::loadBadges", 0x98361D, bytes.fromhex("7431"), bytes.fromhex("9090"), _resolve_limerino),
    ],
    "badgehq": [
        PatchSpec(
            "BadgeHQBadges::parsePayload",
            0x987E78,
            bytes.fromhex("7e36"),
            bytes.fromhex("9090"),
            lambda e: _resolve_external_parse(e, "BadgeHQBadges", b"https://www.badgehq.xyz/api/v1/badges"),
        ),
    ],
    "streamnook": [
        PatchSpec(
            "StreamNookBadges::parsePayload",
            0x98A927,
            bytes.fromhex("7e2f"),
            bytes.fromhex("9090"),
            lambda e: _resolve_external_parse(e, "StreamNookBadges", b"https://streamnook.app/api/v1/cosmetics/badges/users"),
        ),
    ],
    "chatterino": [
        PatchSpec(
            "ChatterinoBadges::loadBadges",
            0x8ED794,
            bytes.fromhex("4156"),
            bytes.fromhex("c390"),
            lambda e: _resolve_str_func_ret(e, "ChatterinoBadges::loadBadges", b"https://api.chatterino.com/badges\x00"),
        ),
    ],
    "homies": [
        PatchSpec("HomiesBadges::loadHomiesBadges", 0x9A7A84, bytes.fromhex("4157"), bytes.fromhex("c390"), _resolve_homies),
    ],
    "ffz": [
        PatchSpec(
            "FfzBadges::load",
            0x9016F4,
            bytes.fromhex("4155"),
            bytes.fromhex("c390"),
            lambda e: _resolve_str_func_ret(e, "FfzBadges::load", b"https://api.frankerfacez.com/v1/badges/ids\x00"),
        ),
    ],
    "bttv": [
        PatchSpec(
            "BttvBadges::createBadge (empty EmotePtr)",
            0x8D8AF4,
            bytes.fromhex("4157b92f00000041564155"),
            RET_EMPTY_EMOTEPTR_11,
            lambda e: _resolve_badge_registry_create(e, b"N10chatterino10BttvBadgesE", RET_EMPTY_EMOTEPTR_11),
        ),
    ],
    "seventv": [
        PatchSpec(
            "SeventvBadges::createBadge (empty EmotePtr)",
            0x9CF2C4,
            bytes.fromhex("4157be0400000041564989ce"),
            RET_EMPTY_EMOTEPTR_12,
            lambda e: _resolve_badge_registry_create(e, b"N10chatterino13SeventvBadgesE", RET_EMPTY_EMOTEPTR_12),
        ),
    ],
    "twitch": [
        PatchSpec("TwitchBadges::loadTwitchBadges", 0xA38D24, bytes.fromhex("4157"), bytes.fromhex("c390"), _resolve_twitch_global_badges),
        PatchSpec("TwitchChannel::refreshBadges", 0xABBD54, bytes.fromhex("4156"), bytes.fromhex("c390"), _resolve_twitch_channel_badges),
    ],
}

USER_BADGE_PROVIDER_REFRESH = PatchSpec(
    "UserBadgeProvider::refreshIfDue (BadgeHQ+StreamNook)",
    0x986F54,
    bytes.fromhex("4157"),
    bytes.fromhex("c390"),
    _resolve_user_badge_provider_refresh,
)

FEATURE_PATCHES: Dict[str, List[PatchSpec]] = {
    "settings-sharing": [
        PatchSpec("Share_postBuh (block buh.bluzyrino.com)", 0xEFB18E, bytes.fromhex("7428"), bytes.fromhex("9090"), _resolve_share_buh),
    ],
    "cyex-logs": [
        PatchSpec(
            "CyexLogs::fetchMonths (block logs.cyex.app)",
            0xB1AE64,
            bytes.fromhex("4157"),
            bytes.fromhex("c390"),
            lambda e: _resolve_cyex_fetcher(e, "CyexLogs::fetchMonths", "https://logs.cyex.app/list"),
        ),
        PatchSpec(
            "CyexLogs::fetchMonth (block logs.cyex.app)",
            0xB1B794,
            bytes.fromhex("4157"),
            bytes.fromhex("c390"),
            lambda e: _resolve_cyex_fetcher(e, "CyexLogs::fetchMonth", "https://logs.cyex.app/channel/"),
        ),
    ],
    "kick": [
        PatchSpec("KickAccount::refreshIfNeeded (disable)", 0x9179D0, bytes.fromhex("752e"), bytes.fromhex("9090"), _resolve_kick_refresh),
        PatchSpec(
            "SeventvAPI::updateKickPresence (disable)",
            0x9BDDD4,
            bytes.fromhex("4157"),
            bytes.fromhex("c390"),
            lambda e: _resolve_seventv_presence(e, kick=True),
        ),
    ],
    "seventv-presence": [
        PatchSpec(
            "SeventvAPI::updatePresence (disable)",
            0x9BD5B4,
            bytes.fromhex("4157"),
            bytes.fromhex("c390"),
            lambda e: _resolve_seventv_presence(e, kick=False),
        ),
        PatchSpec(
            "SeventvAPI::updateKickPresence (disable)",
            0x9BDDD4,
            bytes.fromhex("4157"),
            bytes.fromhex("c390"),
            lambda e: _resolve_seventv_presence(e, kick=True),
        ),
    ],
    "link-resolver": [
        PatchSpec(
            "LinkResolver::resolve (block braize.pajlada.com)",
            0x95A534,
            bytes.fromhex("4157"),
            bytes.fromhex("c390"),
            _resolve_link_resolver,
        ),
    ],
    "usercard-lookups": [
        PatchSpec("IvrApi::getSubage/req0 (block api.ivr.fi)", 0x8D2654, bytes.fromhex("4157"), bytes.fromhex("c390"), lambda e: _resolve_ivr_caller(e, 0)),
        PatchSpec("IvrApi::getModVip/req1 (block api.ivr.fi)", 0x8D2BE4, bytes.fromhex("4157"), bytes.fromhex("c390"), lambda e: _resolve_ivr_caller(e, 1)),
        PatchSpec("IvrApi::getFounders/req2 (block api.ivr.fi)", 0x8D3114, bytes.fromhex("4157"), bytes.fromhex("c390"), lambda e: _resolve_ivr_caller(e, 2)),
        PatchSpec("IvrApi::getUser/req3 (block api.ivr.fi)", 0x8D3644, bytes.fromhex("4157"), bytes.fromhex("c390"), lambda e: _resolve_ivr_caller(e, 3)),
        PatchSpec("Roles.tv lookup (block roles.tv)", 0xDD2BCF, bytes.fromhex("752f"), bytes.fromhex("9090"), _resolve_roles_tv),
    ],
    "pronouns": [
        PatchSpec("Pronouns::load (block alejo.io)", 0x9AD612, bytes.fromhex("742c"), bytes.fromhex("9090"), _resolve_pronouns_load),
        PatchSpec("Pronouns::fetch (block alejo.io)", 0x9ADA54, bytes.fromhex("5548"), bytes.fromhex("c390"), _resolve_pronouns_fetch),
    ],
    "client-nonce": [
        PatchSpec(
            "Outgoing client-nonce generator (disable)",
            0xB03778,
            bytes.fromhex("0f85f4000000"),
            b"\x90" * 6,
            _resolve_client_nonce,
        ),
    ],
}


def build_plan(disabled_badges: List[str], disabled_features: List[str]) -> List[PatchSpec]:
    plan: List[PatchSpec] = list(BASE_PATCHES)
    seen = {p.name for p in plan}

    def add(spec: PatchSpec) -> None:
        if spec.name not in seen:
            plan.append(spec)
            seen.add(spec.name)

    badge_set = set(disabled_badges)
    for b in sorted(badge_set):
        for spec in BADGE_PATCHES[b]:
            add(spec)
    if "badgehq" in badge_set and "streamnook" in badge_set:
        add(USER_BADGE_PROVIDER_REFRESH)

    for feat in sorted(set(disabled_features)):
        for spec in FEATURE_PATCHES[feat]:
            add(spec)

    return plan


def main() -> int:
    parser = argparse.ArgumentParser(description="Hybrid pinned + signature ELF patcher for Bluzyrino")
    parser.add_argument("binary", nargs="?", help="Path to extracted usr/bin/Bluzyrino ELF")
    parser.add_argument("--preset", choices=sorted(PRESETS.keys()), help="Apply a named badge preset")
    parser.add_argument("--badgeless", action="store_true", help="Alias for --preset badgeless")
    parser.add_argument(
        "--disable-badge",
        action="append",
        default=[],
        choices=sorted(BADGE_PATCHES.keys()),
        help="Disable a specific badge provider (repeatable)",
    )
    parser.add_argument(
        "--disable-feature",
        action="append",
        default=[],
        choices=sorted(FEATURE_PATCHES.keys()),
        help="Disable an optional privacy/network feature (repeatable)",
    )
    parser.add_argument(
        "--allow-unpinned",
        action="store_true",
        help="Resolve patch offsets structurally via signatures on unpinned Bluzyrino versions",
    )
    parser.add_argument(
        "--verify-signatures",
        action="store_true",
        help="Verify every structural signature resolves uniquely and matches the pinned offset table",
    )
    parser.add_argument("--dry-run", action="store_true", help="Resolve and verify patches without modifying the binary")
    parser.add_argument("--list", action="store_true", help="List available presets, badge providers, and features")
    args = parser.parse_args()

    if args.list:
        print("Presets:", ", ".join(sorted(PRESETS.keys())))
        print("Badges:", ", ".join(sorted(BADGE_PATCHES.keys())))
        print("Features:", ", ".join(sorted(FEATURE_PATCHES.keys())))
        return 0

    if not args.binary:
        parser.error("binary path is required (unless --list is passed)")

    disabled_badges = list(args.disable_badge)
    if args.preset:
        disabled_badges.extend(PRESETS[args.preset])
    if args.badgeless:
        disabled_badges.extend(PRESETS["badgeless"])

    with open(args.binary, "rb") as f:
        raw = f.read()

    sha = hashlib.sha256(raw).hexdigest()
    pinned_ver = PINNED_VERSIONS.get(sha)
    if pinned_ver is None and not args.allow_unpinned:
        print(
            f"ERROR: Unrecognized Bluzyrino ELF SHA-256: {sha}\n"
            f"Supported pinned versions: {', '.join(PINNED_VERSIONS.values())}\n"
            "Pass --allow-unpinned to attempt structural signature-based patching.",
            file=sys.stderr,
        )
        return 2

    if pinned_ver:
        print(f"[info] Verified pinned Bluzyrino {pinned_ver} ELF ({sha[:12]}...)")
    else:
        print(f"[warn] Unpinned Bluzyrino ELF ({sha[:12]}...) — using structural signature resolution")

    plan = build_plan(disabled_badges, args.disable_feature)
    elf = ElfImage(raw) if (pinned_ver is None or args.verify_signatures) else None

    resolved: List[Tuple[str, int, bytes, bytes]] = []
    for spec in plan:
        if pinned_ver is not None and not args.verify_signatures:
            off, exp, repl = spec.pinned_offset, spec.pinned_expected, spec.pinned_replacement
        else:
            assert elf is not None
            off, exp, repl = spec.resolver(elf)
            if pinned_ver is not None and args.verify_signatures:
                if off != spec.pinned_offset or exp != spec.pinned_expected or repl != spec.pinned_replacement:
                    raise AssertionError(
                        f"Signature drift for {spec.name}: "
                        f"resolved 0x{off:x} ({exp[:8].hex()}) != pinned 0x{spec.pinned_offset:x} ({spec.pinned_expected[:8].hex()})"
                    )
        actual = raw[off : off + len(exp)]
        if actual != exp:
            raise AssertionError(
                f"Refusing to patch {spec.name} at 0x{off:x}: "
                f"expected {exp[:16].hex()}, found {actual[:16].hex()}"
            )
        resolved.append((spec.name, off, exp, repl))

    data = bytearray(raw)
    for name, off, _, repl in resolved:
        tag = "dry-run" if args.dry_run else "patched"
        print(f"[{tag}] {name} @ 0x{off:x} ({len(repl)} bytes)")
        if not args.dry_run:
            data[off : off + len(repl)] = repl

    if not args.dry_run:
        with open(args.binary, "wb") as f:
            f.write(data)

    return 0


if __name__ == "__main__":
    sys.exit(main())
