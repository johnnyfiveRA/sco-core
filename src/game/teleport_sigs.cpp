// Signature rows for teleport. Moved from sc-offline src/teleport.cpp (ResolveTeleportApi and
// its two slot checks) without changing a byte or an offset.
#include "sco/game/teleport.h"
#include "sco/scan.h"
#include "sco/signatures.h"
#include "sig_rows.h"
#include <cstring>

namespace sco::game {

namespace {

bool TeleportValidSection(const Image& img, const Section& section) {
    const uintptr_t b = reinterpret_cast<uintptr_t>(img.base), a = reinterpret_cast<uintptr_t>(section.base);
    return img.base && img.size && section.base && section.size && img.size <= UINTPTR_MAX - b &&
           a >= b && a - b <= img.size && section.size <= img.size - (a - b);
}

const uint8_t* TeleportTextAt(const Image& img, const uint8_t* p, ptrdiff_t off, size_t n) {
    return TeleportValidSection(img, img.text) && rows::InText(img, p, 0)
        ? rows::TextAt(img, p, off, n) : nullptr;
}

SigResult TeleportRip(const Image& img, const SigResolveContext& ctx, size_t off, size_t disp, size_t len, size_t targetBytes) {
    const uint8_t* source = ctx.Sig("teleport.to_camera");
    if (!source) return SigFail("source row missing");
    if (off > static_cast<size_t>(PTRDIFF_MAX)) return SigFail("RIP instruction outside .text");
    const uint8_t* insn = TeleportTextAt(img, source, static_cast<ptrdiff_t>(off), len);
    if (!insn || disp > len || len - disp < 4) return SigFail("RIP instruction outside .text");
    const uint8_t* target = rows::CheckedRip(img, insn, disp, len);
    return rows::InImage(img, target, targetBytes) ? SigOk(target) : SigFail("RIP target outside the image");
}

bool VerifyEntityPositionSlots(const Image& img) {
    if (!TeleportValidSection(img, img.text) || !TeleportValidSection(img, img.rdata)) return false;
    const uint8_t* fmt = FindCString(img.rdata, "Zone: %s, ZonePos:(%f.2,%f.2,%f.2), WorldPos((%f.2,%f.2,%f.2)");
    const uint8_t* lea = fmt ? FindRipLea(img.text, 0x4C, 0x8D, 0x05, fmt) : nullptr;
    if (!lea) return false;
    static const uint8_t callWorld[] = { 0xFF, 0x90, 0x18, 0x03, 0x00, 0x00 };
    static const uint8_t callLocal[] = { 0xFF, 0x90, 0xB8, 0x02, 0x00, 0x00 };
    static const uint8_t callZone[]  = { 0xFF, 0x90, 0xC8, 0x06, 0x00, 0x00 };
    static const uint8_t zoneName[]  = { 0x48, 0x8B, 0x91, 0x38, 0x02, 0x00, 0x00 };
    static const struct { ptrdiff_t off; const uint8_t* bytes; size_t n; } kChecks[] = {
        { -0xFA, callWorld, 6 }, { -0xD3, callWorld, 6 }, { -0xAC, callWorld, 6 },
        { -0x86, callLocal, 6 }, { -0x5F, callLocal, 6 }, { -0x38, callLocal, 6 },
        { -0x19, callZone, 6 },  { -0x10, zoneName, 7 },
    };
    for (const auto& c : kChecks)
        if (const uint8_t* at = TeleportTextAt(img, lea, c.off, c.n)) { if (memcmp(at, c.bytes, c.n) != 0) return false; } else return false;
    return true;
}

bool VerifyZoneSlots(const Image& img) {
    if (!TeleportValidSection(img, img.text) || !TeleportValidSection(img, img.rdata)) return false;
    const uint8_t* fmt = FindCString(img.rdata,
        "Changing reference point to unstreamable parent zone: new zone: %s (%llu) old zone: %s (%llu)");
    const uint8_t* lea = fmt ? FindRipLea(img.text, 0x48, 0x8D, 0x15, fmt) : nullptr;
    if (!lea) return false;
    const struct { ptrdiff_t off; const char* bytes; } checks[] = {
        { -0x1D1, "FF 50 78" }, { -0x1C2, "FF 50 08" },
        { -0x1B6, "FF 50 08" }, { -0x32, "FF 50 70" }, { -0x1E, "FF 50 60" },
    };
    for (const auto& c : checks) {
        const uint8_t* at = TeleportTextAt(img, lea, c.off, 3);
        if (!at || !BytesMatch(at, c.bytes)) return false;
    }
    return true;
}

SigResult ResolveToCamera(const Image& img, const SigResolveContext&) {
    if (!TeleportValidSection(img, img.text)) return SigFail("invalid image .text range");
    if (!TeleportValidSection(img, img.rdata)) return SigFail("invalid image .rdata range");
    const uint8_t* name = FindCString(img.rdata, "CmdTeleportToCamera");
    uint8_t* lea = name ? FindRipLea(img.text, 0x48, 0x8D, 0x15, name) : nullptr;
    if (!lea) return SigFail("CmdTeleportToCamera isn't referenced");
    const uint8_t* f = TeleportTextAt(img, lea, -0x164, 1);
    if (!f) return SigFail("layout changed at +0x000");
    // The camera fields at +0x186..+0x1B7 are read from an object whose layout grows between game
    // builds (all four moved by 8 in 4.10.196: 0x6D3C -> 0x6D44 ...), and nothing here or in
    // sc-offline reads them: the checks pin the instructions, not the field offsets.
    static const struct { size_t off; const char* bytes; const char* why; } kChecks[] = {
        { 0x000, "40 55",                   "layout changed at +0x000" },
        { 0x027, "48 8B 05 ?? ?? ?? ??",    "layout changed at +0x027" },
        { 0x02E, "48 8B 88 F0 00 00 00",    "layout changed at +0x02e" },
        { 0x038, "FF 90 E8 02 00 00",       "layout changed at +0x038" },
        { 0x05B, "48 8B 0D ?? ?? ?? ??",    "layout changed at +0x05b" },
        { 0x065, "FF 90 C0 00 00 00",       "layout changed at +0x065" },
        { 0x0A5, "E8 ?? ?? ?? ??",          "layout changed at +0x0a5" },
        { 0x142, "FF 90 08 0A 00 00",       "layout changed at +0x142" },
        { 0x14B, "48 8B 51 28",             "layout changed at +0x14b" },
        { 0x15D, "48 8B 83 38 02 00 00",    "layout changed at +0x15d" },
        { 0x186, "C5 F8 10 80 ?? ?? 00 00", "layout changed at +0x186" },   // vmovups xmm0, [rax+camera field]
        { 0x18E, "C5 FA 10 B0 ?? ?? 00 00", "layout changed at +0x18e" },   // vmovss xmm6, [rax+camera field]
        { 0x196, "C5 FA 10 B8 ?? ?? 00 00", "layout changed at +0x196" },   // vmovss xmm7, [rax+camera field]
        { 0x19E, "C5 7A 10 80 ?? ?? 00 00", "layout changed at +0x19e" },   // vmovss xmm8, [rax+camera field]
        { 0x1A6, "C5 FB 10 88 ?? ?? 00 00", "layout changed at +0x1a6" },   // vmovsd xmm1, [rax+camera field]
        { 0x1B7, "C5 7A 10 88 ?? ?? 00 00", "layout changed at +0x1b7" },   // vmovss xmm9, [rax+camera field]
        { 0x269, "FF 90 E8 06 00 00",       "layout changed at +0x269" },
        { 0x2FE, "FF 90 D8 09 00 00",       "layout changed at +0x2fe" },
        { 0x30B, "4C 8B 81 58 01 00 00",    "layout changed at +0x30b" },
    };
    for (const auto& c : kChecks)
        if (const uint8_t* at = TeleportTextAt(img, f, static_cast<ptrdiff_t>(c.off), rows::PatternBytes(c.bytes))) {
            if (!BytesMatch(at, c.bytes)) return SigFail(c.why);
        } else return SigFail(c.why);
    if (!VerifyEntityPositionSlots(img)) return SigFail("entity position slots not confirmed");
    if (!VerifyZoneSlots(img))           return SigFail("zone parent/id slots not confirmed");
    return SigOk(f);
}

SigResult ResolveClientMgr(const Image& img, const SigResolveContext& ctx) { return TeleportRip(img, ctx, 0x027, 3, 7, sizeof(uintptr_t)); }
SigResult ResolveHandleFromId(const Image& img, const SigResolveContext& ctx) {
    const SigResult r = TeleportRip(img, ctx, 0x0A5, 1, 5, 1);
    if (r.state == SigState::Ok && !rows::InText(img, r.at, 1))
        return SigFail("handle-from-id call target outside .text");
    return r;
}
SigResult ResolveEntitySystem(const Image& img, const SigResolveContext&) {
    if (!TeleportValidSection(img, img.text)) return SigFail("invalid image .text range");
    uint8_t* sites[16] = {};
    const int n = FindPattern(img.text, "48 8B 0D ?? ?? ?? ?? 48 8B 13 48 8B 01 FF 90 60 01 00 00 48 83 C3 08 48 3B DF 75 E4", sites, 16);
    if (n <= 0) return SigFail("entity system RemoveEntity call pattern missing");
    const uint8_t* es = rows::CheckedRip(img, sites[0], 3, 7);
    if (!rows::InImage(img, es, sizeof(uintptr_t))) return SigFail("RIP target outside the image");
    for (int i = 1; i < n && i < 16; ++i)
        if (rows::CheckedRip(img, sites[i], 3, 7) != es) return SigFail("entity system sites disagree");
    return SigOk(es);
}

// The game's own teleport call inside CmdTeleportToCamera (4.10.196, bytes read from the image): the actor's
// teleport component (actor vtable slot 0x9D8) is called through its vtable slot 0x158 with this = component and
// rdx = a params block on the stack. The stores pin the block's layout as game.relocation fills it: zone id at
// +0x00, the rotation as doubles x y z w at +0x08..+0x27, the local position at +0x28..+0x3F. A different
// build fails the row, which keeps capability game.relocation off.
SigResult ResolveRelocation(const Image& img, const SigResolveContext& ctx) {
    uint8_t* f = ctx.Sig("teleport.to_camera");
    if (!f) return SigFail("source row missing");
    static const struct { size_t off; const char* bytes; const char* why; } kChecks[] = {
        { 0x1EC, "C5 FB 11 7D 90",          "relocation params rotation x store changed at +0x1ec" },
        { 0x1F1, "C5 7B 11 45 98",          "relocation params rotation y store changed at +0x1f1" },
        { 0x1F6, "C5 7B 11 4D A0",          "relocation params rotation z store changed at +0x1f6" },
        { 0x1FB, "C5 FB 11 75 A8",          "relocation params rotation w store changed at +0x1fb" },
        { 0x28A, "48 8B 10 4C 8D 45 90",    "relocation params zone id load changed at +0x28a" },
        { 0x2F8, "48 8B 03 48 8B CB FF 90 D8 09 00 00 48 8D 55 D0 48 8B 08 4C 8B 81 58 01 00 00 48 8B C8 41 FF D0",
                 "teleport component call changed at +0x2f8" },
    };
    for (const auto& c : kChecks)
        if (const uint8_t* at = TeleportTextAt(img, f, static_cast<ptrdiff_t>(c.off), rows::PatternBytes(c.bytes))) {
            if (!BytesMatch(at, c.bytes)) return SigFail(c.why);
        } else return SigFail(c.why);
    return SigOk(TeleportTextAt(img, f, 0x2F8, 1));
}

}  // namespace

extern const SigDef kTeleportSignatures[] = {
    { "teleport.to_camera",      nullptr, 0, 0, ResolveToCamera,     {} },
    { "teleport.client_mgr",     nullptr, 0, 0, ResolveClientMgr,    { "teleport.to_camera" } },
    { "teleport.handle_from_id", nullptr, 0, 0, ResolveHandleFromId, { "teleport.to_camera" } },
    { "teleport.entity_system",  nullptr, 0, 0, ResolveEntitySystem, { "teleport.to_camera" } },
    { "teleport.relocation",     nullptr, 0, 0, ResolveRelocation,   { "teleport.to_camera" } },
};
extern const size_t kTeleportSignatureCount = sizeof(kTeleportSignatures) / sizeof(kTeleportSignatures[0]);

bool TeleportAddresses(TeleportAddrs& out) {
    uint8_t* mgr = Sig("teleport.client_mgr");
    uint8_t* es  = Sig("teleport.entity_system");
    uint8_t* h   = Sig("teleport.handle_from_id");
    if (!mgr || !es || !h) return false;
    out.clientMgr    = reinterpret_cast<uintptr_t*>(mgr);
    out.entitySystem = reinterpret_cast<uintptr_t*>(es);
    out.handleFromId = h;
    return true;
}

}  // namespace sco::game
