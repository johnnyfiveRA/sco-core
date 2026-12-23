// Signature rows for sc-offline's boot / offline-mode patches (patches.cpp), its startup hooks
// (hooks.cpp) and its Quit hook's fast-shutdown test (dllmain.cpp). Each resolver is the scan
// sc-offline ran itself, moved byte for byte; where that scan took "every match", the row now
// insists on the count found in 4.10.196.36804, so a game patch that adds or loses a site shows up
// as a failed row instead of a silent change. Rows only find addresses: sc-offline still patches.
#include "sco/game/offline.h"
#include "sco/scan.h"
#include "sco/signatures.h"
#include "sig_rows.h"
#include <cstdio>
#include <cstring>
#include <iterator>

namespace sco::game {

namespace {

using namespace offline;
using rows::Check;
using rows::FnSpec;
using rows::InText;
using rows::TextAt;
using rows::ImageAt;
using rows::CheckedRip;
using rows::ResolveFn;
using rows::ResolveRip;
using rows::RipSpec;

const uint8_t* BoundedCString(const Image& img, const Section& section, const char* value) {
    return rows::InImage(img, section.base, section.size) ? FindCString(section, value) : nullptr;
}
uint8_t* BoundedRipLea(const Image& img, const Section& text, uint8_t a, uint8_t b, uint8_t c, const uint8_t* target) {
    return rows::InText(img, text.base, text.size) ? FindRipLea(text, a, b, c, target) : nullptr;
}

SigResult Missing()          { return { SigState::Missing, nullptr, 0, nullptr }; }
SigResult Ambiguous(int n)   { return { SigState::Ambiguous, nullptr, n, nullptr }; }

// An .rdata string the patches point code at.
template <const char* S>
SigResult ResolveString(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return SigFail("invalid .rdata");
    const uint8_t* s = BoundedCString(img, img.rdata, S);
    return s ? SigOk(s) : Missing();
}

constexpr char kPu[]         = "PU";
constexpr char kScDefault[]  = "SC_Default";
constexpr char kMegaMapAll[] = "MegaMap.PU_All";
constexpr char kUser[]       = "%USER%";

// ---- IsOnline store --------------------------------------------------------------------------
// A pattern row: { "offline.is_online_store", "44 88 A0 0E 06 00 00", ... } in the table.

// ---- local handshake: the sessionGuid gates ------------------------------------------------------

// Every gate in address order (up to max written); sameFlag is false when their cmp targets differ.
// -1 when "sessionGuid" isn't in .rdata.
[[maybe_unused]] int HandshakeSites(const Image& img, uint8_t** out, int max, bool& sameFlag) {
    const Section& text = img.text;
    const uint8_t* guid = BoundedCString(img, img.rdata, "sessionGuid");
    if (!guid) return -1;
    const uint8_t* flag = nullptr;
    sameFlag = true;
    int n = 0;
    if (!rows::InText(img, text.base, text.size) || text.size < 31) return 0;
    uint8_t* const end = text.base + text.size - 31;
    for (uint8_t* p = text.base; p <= end; ++p) {
        p = static_cast<uint8_t*>(memchr(p, 0x44, static_cast<size_t>(end - p) + 1));
        if (!p) break;
        if (p[1] != 0x38 || (p[2] & 0xC7) != 0x05 || p[7] != 0x0F || p[8] != 0x84) continue;
        bool loadsGuid = false;
        for (const uint8_t* q = p + 13; q < p + 25; ++q)
            if (q[0] == 0x48 && q[1] == 0x8D && q[2] == 0x15 && CheckedRip(img, q, 3, 7) == guid) { loadsGuid = true; break; }
        if (!loadsGuid) continue;
        const uint8_t* cmpTarget = CheckedRip(img, p, 3, 7);
        if (!cmpTarget) continue;
        if (flag && cmpTarget != flag) sameFlag = false;
        flag = cmpTarget;
        if (n < max) out[n] = p;
        ++n;
    }
    if (n != 0) return n;
    return 0;
}

template <int K>
SigResult ResolveHandshake(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return SigFail("invalid .rdata");
    if (!rows::InText(img, img.text.base, img.text.size)) return SigFail("invalid .text");
    static_assert(kHandshakeSites <= sizeof(SiteMemo::at) / sizeof(SiteMemo::at[0]), "SiteMemo::at holds the sites");
    SiteMemo local;
    SiteMemo& m = PassMemo(img, MemoKey::Handshake, local);
    if (!m.done) {
        m.flag = true;
        m.n = HandshakeSites(img, m.at, kHandshakeSites, m.flag);
        m.done = true;
    }
    const int n = m.n;
    if (n < 0) return SigFail("the sessionGuid string isn't in .rdata");
    if (n == 0) return Missing();
    if (n != kHandshakeSites) return SigFail("handshake gates: the site count changed");
    if (!m.flag) return SigFail("handshake gates: the gates compare different flags");
    return SigOk(m.at[K - 1]);
}

SigResult ResolveIsOnlineFlag(const Image& img, const SigResolveContext& ctx) {
    const uint8_t* persisted = ctx.Sig("asop.shard_persisted");
    if (!persisted || persisted <= img.base) return Missing();
    const uint8_t* online = persisted - 1;
    return rows::InImage(img, online, 1) ? SigOk(online) : Missing();
}

SigResult ResolveChangeServerShardPersisted(const Image& img, const SigResolveContext& ctx) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "Change Server End");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea || lea < img.text.base + 0x80) return Missing();
    const Section win{ const_cast<uint8_t*>(lea - 0x80), 0x80 };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "B0 01 EB 02 32 C0 48 8B 0D ?? ?? ?? ?? 88 05", &hit, 1) != 1)
        return Missing();
    const uint8_t* persisted = ctx.Sig("asop.shard_persisted");
    if (persisted && CheckedRip(img, hit + 13, 2, 6) != persisted)
        return SigFail("ChangeServer store doesn't target asop.shard_persisted");
    return SigOk(hit);
}

// ---- megamap keeps record-name case ----------------------------------------------------------

SigResult ResolveMegamapCall(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return SigFail("invalid .rdata");
    if (!rows::InText(img, img.text.base, img.text.size)) return SigFail("invalid .text");
    const Section& text = img.text;
    static const uint8_t kToLowerPrologue[] = { 0x4C, 0x8B, 0x09, 0x4C, 0x8B, 0xD1, 0x41, 0x0F, 0xB6, 0x01, 0x84, 0xC0 };
    const uint8_t* help = BoundedCString(img, img.rdata, "Load a map, same usage as 'megamap' cvar.");
    if (!help) return SigFail("the map command's help text isn't in .rdata");
    uint8_t* reg = BoundedRipLea(img, text, 0x48, 0x8D, 0x15, help);
    if (!reg) return SigFail("the map command's help text isn't referenced");
    const uint8_t* handler = nullptr;
    for (ptrdiff_t off = 7; off < 7 + 32; ++off) {
        const uint8_t* q = TextAt(img, reg, off, 7);
        if (!q) break;
        if (q[0] == 0x4C && q[1] == 0x8D && q[2] == 0x05) { handler = CheckedRip(img, q, 3, 7); break; }
    }
    if (!handler || !InText(img, handler, 0x80))
        return SigFail("no map handler (lea r8) after the registration");
    static const uint8_t leaRcx[] = { 0x48, 0x8D, 0x4C, 0x24, 0x30, 0xE8 };
    const uint8_t* call = nullptr;
    int hits = 0;
    for (const uint8_t* h = handler; h < handler + 0x60; ++h) {
        if (memcmp(h, leaRcx, 6) != 0 || memcmp(h + 10, leaRcx, 6) != 0) continue;
        const uint8_t* callee = CheckedRip(img, h + 15, 1, 5);
        if (!InText(img, callee, sizeof(kToLowerPrologue))) continue;
        if (memcmp(callee, kToLowerPrologue, sizeof(kToLowerPrologue)) != 0) continue;
        call = h + 15;
        ++hits;
    }
    if (!hits) return Missing();
    if (hits > 1) return Ambiguous(hits);
    return SigOk(call);
}

// ---- boot into PU ------------------------------------------------------------------------------

SigResult ResolveBootFrontend(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return SigFail("invalid .rdata");
    if (!rows::InText(img, img.text.base, img.text.size)) return SigFail("invalid .text");
    const Section& text = img.text;
    const uint8_t* frontend   = BoundedCString(img, img.rdata, "Frontend_Main");
    const uint8_t* scFrontend = BoundedCString(img, img.rdata, "SC_Frontend");
    if (!frontend || !scFrontend) return SigFail("Frontend_Main / SC_Frontend isn't in .rdata");
    uint8_t* site = nullptr;
    int hits = 0;
    if (!rows::InText(img, text.base, text.size) || text.size < 14) return Missing();
    uint8_t* const end = text.base + text.size - 14;
    for (uint8_t* p = text.base; p <= end; ++p) {
        if (*p != 0x4C) continue;
        if (p[1] != 0x8D || p[2] != 0x05 || CheckedRip(img, p, 3, 7) != scFrontend) continue;
        const uint8_t* q = p + 7;
        if (q[0] != 0x48 || q[1] != 0x8D || q[2] != 0x15 || CheckedRip(img, q, 3, 7) != frontend) continue;
        if (!site) site = p;
        ++hits;
    }
    if (!hits) return Missing();
    if (hits > 1) return Ambiguous(hits);
    return SigOk(site);
}

// ---- offline player data from %USER% -----------------------------------------------------------

// Every `lea r8, [Libs/OfflineDB]` in address order (up to max written); -1 when the string isn't in
// .rdata, 0 when .text is too short to hold one.
int OfflineDbSites(const Image& img, uint8_t** out, int max) {
    const Section& text = img.text;
    const uint8_t* offlineDb = BoundedCString(img, img.rdata, "Libs/OfflineDB");
    if (!offlineDb) return -1;
    int n = 0;
    if (!rows::InText(img, text.base, text.size) || text.size < 7) return 0;
    uint8_t* const end = text.base + text.size - 7;
    for (uint8_t* p = text.base; p <= end; ++p) {
        p = static_cast<uint8_t*>(memchr(p, 0x4C, static_cast<size_t>(end - p) + 1));
        if (!p) break;
        if (p[1] != 0x8D || p[2] != 0x05 || CheckedRip(img, p, 3, 7) != offlineDb) continue;
        if (n < max) out[n] = p;
        ++n;
    }
    return n;
}

template <int K>
SigResult ResolveOfflineDb(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return SigFail("invalid .rdata");
    if (!rows::InText(img, img.text.base, img.text.size)) return SigFail("invalid .text");
    // The scan reads only the image: the pass does it once for every K row.
    static_assert(kOfflineDbSites <= sizeof(SiteMemo::at) / sizeof(SiteMemo::at[0]), "SiteMemo::at holds the sites");
    SiteMemo local;
    SiteMemo& m = PassMemo(img, MemoKey::OfflineDb, local);
    if (!m.done) { m.n = OfflineDbSites(img, m.at, kOfflineDbSites); m.done = true; }
    const int n = m.n;
    if (n < 0) return SigFail("Libs/OfflineDB isn't in .rdata");
    if (n == 0) return Missing();
    if (n != kOfflineDbSites) return SigFail("Libs/OfflineDB references: the site count changed");
    return SigOk(m.at[K - 1]);
}

// ---- ASOP / fleet manager on the offline shard -------------------------------------------------

const char* AsopGateOpenExtra(const Image& img, const uint8_t* at, const SigResolveContext& ctx) {
    const uint8_t* persisted = ctx.Sig("asop.shard_persisted");
    const uint8_t* cmp = TextAt(img, at, 6, 6);
    return persisted && cmp && CheckedRip(img, cmp, 2, 6) == persisted ? nullptr : "cmp at +6 doesn't read asop.shard_persisted";
}
constexpr FnSpec kAsopGateOpen{
    "89 8D C0 00 00 00 38 0D ?? ?? ?? ?? 0F 85 ?? ?? ?? ?? 48 8B 56 08 48 8D 8D C0 00 00 00 E8", nullptr, 0,
    AsopGateOpenExtra };

const char* AsopGateValidationExtra(const Image& img, const uint8_t* at, const SigResolveContext& ctx) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return "invalid .rdata";
    const uint8_t* persisted = ctx.Sig("asop.shard_persisted");
    if (!persisted || CheckedRip(img, at, 2, 7) != persisted) return "cmp at +0 doesn't read asop.shard_persisted";
    const uint8_t* msg = BoundedCString(img, img.rdata, "Can only perform ASOP operations in the PU.");
    if (!msg) return "the ASOP-in-the-PU message isn't in .rdata";
    const uint8_t* lea = TextAt(img, at, 24, 7);
    return lea && CheckedRip(img, lea, 3, 7) == msg ? nullptr : "lea r9 at +0x18 doesn't load the ASOP-in-the-PU message";
}
constexpr FnSpec kAsopGateValidation{
    "80 3D ?? ?? ?? ?? 00 75 ?? 48 8D 45 80 C7 45 80 E6 00 00 00 48 89 45 90 4C 8D 0D", nullptr, 0,
    AsopGateValidationExtra };

// ---- landing zones don't destroy spawned ships -------------------------------------------------

const char* ImpoundExtra(const Image& img, const uint8_t* f, const SigResolveContext&) {
    const auto* frameBase = TextAt(img, f, 17, 1);
    const auto* frameSize = TextAt(img, f, 24, 1);
    if (!frameBase || !frameSize ||
        !((*frameBase == 0xE8 && *frameSize == 0x18) ||
          (*frameBase == 0x38 && *frameSize == 0xc8) || (*frameBase == 0x48 && *frameSize == 0xb8) ||
          (*frameBase == 0xd8 && *frameSize == 0x28)))
        return "impound frame layout changed";
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return "invalid .rdata";
    const uint8_t* msg = BoundedCString(img, img.rdata, "$$: Vehicle '$$' [$$] impounded (or destroyed) by restricted area '$$' [$$]");
    const uint8_t* tag = BoundedCString(img, img.rdata, "Boundary Violation");
    if (!msg || !tag) return "the impound log strings aren't in .rdata";
    const uint8_t* messageLea = TextAt(img, f, 0x59, 7);
    const uint8_t* tagLea = TextAt(img, f, 0x79, 7);
    if (!messageLea || CheckedRip(img, messageLea, 3, 7) != msg) return "lea r9 at +0x59 doesn't load the impound message";
    if (!tagLea || CheckedRip(img, tagLea, 3, 7) != tag) return "lea r8 at +0x79 doesn't load \"Boundary Violation\"";
    return nullptr;
}
constexpr Check kImpoundChecks[] = {
    { 0x59, "4C 8D 0D", "layout changed at +0x059" },   // lea r9, [impound message]
    { 0x79, "4C 8D 05", "layout changed at +0x079" },   // lea r8, ["Boundary Violation"]
};
constexpr FnSpec kImpound{
    "40 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 ?? FD FF FF 48 81 EC ?? 03 00 00 33 D2 48 8B F1 E8",
    kImpoundChecks, std::size(kImpoundChecks), ImpoundExtra };

// ---- offline contract broker + mission service -------------------------------------------------

constexpr char kUseService[]        = "contract_broker.use_service";
constexpr char kUseOnlineMissions[] = "contract_broker.use_online_mission_service";

template <const char* Name>
SigResult ResolveCvarDefault(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return SigFail("invalid .rdata");
    if (!rows::InText(img, img.text.base, img.text.size)) return SigFail("invalid .text");
    const uint8_t* name = BoundedCString(img, img.rdata, Name);
    if (!name) return SigFail("the cvar name isn't in .rdata");
    uint8_t* lea = BoundedRipLea(img, img.text, 0x48, 0x8D, 0x15, name);
    if (!lea) return SigFail("the cvar name isn't referenced");
    const uint8_t* window = TextAt(img, lea, -0x18, 0x18);
    if (!window) return SigFail("registration outside .text");
    const uint8_t* def = nullptr;
    for (ptrdiff_t off = 0; off <= 0x18 - 6; ++off) {
        if (BytesMatch(window + off, "41 B9 01 00 00 00")) { def = window + off; break; }
    }
    if (!def) return SigFail("layout changed before lea (mov r9d, 1)");
    bool hasR8 = false;
    for (ptrdiff_t off = 0; off <= 0x18 - 3; ++off) {
        if (BytesMatch(window + off, "4C 8D 47") || BytesMatch(window + off, "4C 8B C7") ||
            BytesMatch(window + off, "4C 8D 43")) { hasR8 = true; break; }
    }
    if (!hasR8) return SigFail("layout changed before lea (r8 cvar var)");
    return SigOk(def);
}

// ---- party/group checks without the social service ---------------------------------------------

// Every social-group query site in address order (up to max written); -1 when two sites load
// different globals.
int SocialGroupSites(const Image& img, uint8_t** out, int max) {
    const Section& text = img.text;
    static const uint8_t kSlotA0[4] = { 0xA0, 0x00, 0x00, 0x00 };
    static const uint8_t kSlotB8[4] = { 0xB8, 0x00, 0x00, 0x00 };
    const uint8_t* global = nullptr;
    int n = 0;
    if (!rows::InText(img, text.base, text.size) || text.size < 7) return 0;
    uint8_t* const end = text.base + text.size - 7;
    for (uint8_t* p = text.base; p <= end; ++p) {
        p = static_cast<uint8_t*>(memchr(p, 0x48, static_cast<size_t>(end - p) + 1));
        if (!p) break;
        if (p[1] != 0x8B || p[2] != 0x0D) continue;
        const uint8_t* call = nullptr;
        for (ptrdiff_t off = 7; off < 7 + 0x30 && !call; ++off) {
            const uint8_t* q = TextAt(img, p, off, 6);
            if (!q) break;
            if (q[0] == 0x48 && q[1] == 0x8B && q[2] == 0x01 && q[3] == 0xFF && q[4] == 0x50 && q[5] == 0x18) call = q + 6;
        }
        if (!call) continue;
        const uint8_t* social = nullptr;
        for (ptrdiff_t off = 0; off < 0x18 && !social; ++off) {
            const uint8_t* q = TextAt(img, call, off, 6);
            if (!q) break;
            if ((q[0] == 0x48 || q[0] == 0x4C) && q[1] == 0x8B && (q[2] & 0xC0) == 0x80 && InText(img, q, 7) && !memcmp(q + 3, kSlotA0, 4)) social = q + 7;
            else if (q[0] == 0xFF && (q[1] & 0xF8) == 0x90 && !memcmp(q + 2, kSlotA0, 4)) social = q + 6;
        }
        if (!social) continue;
        bool sameGroup = false;
        for (ptrdiff_t off = 0; off < 0x50 && !sameGroup; ++off) {
            const uint8_t* q = TextAt(img, social, off, 6);
            if (!q) break;
            sameGroup = ((q[0] == 0x48 || q[0] == 0x4C) && q[1] == 0x8B && (q[2] & 0xC0) == 0x80 && InText(img, q, 7) && !memcmp(q + 3, kSlotB8, 4))
                     || (q[0] == 0xFF && (q[1] & 0xF8) == 0x90 && !memcmp(q + 2, kSlotB8, 4));
        }
        if (!sameGroup) continue;
        const uint8_t* g = CheckedRip(img, p, 3, 7);
        if (!g) continue;
        if (global && g != global) return -1;
        global = g;
        if (n < max) out[n] = p;
        ++n;
    }
    return n;
}

template <int K>
SigResult ResolveSocialGroup(const Image& img, const SigResolveContext&) {
    if (!rows::InText(img, img.text.base, img.text.size)) return SigFail("invalid .text");
    // Every K row would repeat this scan: it reads only the image, so the pass does it once.
    static_assert(kSocialGroupSites <= sizeof(SiteMemo::at) / sizeof(SiteMemo::at[0]), "SiteMemo::at holds the sites");
    SiteMemo local;
    SiteMemo& m = PassMemo(img, MemoKey::SocialGroup, local);
    if (!m.done) { m.n = SocialGroupSites(img, m.at, kSocialGroupSites); m.done = true; }
    const int n = m.n;
    if (n < 0) return SigFail("social-group queries: the sites load different globals");
    if (n == 0) return Missing();
    if (n != kSocialGroupSites) return SigFail("social-group queries: the site count changed");
    return SigOk(m.at[K - 1]);
}

constexpr RipSpec kServicesEnv{ "offline.social_group.1", 0, 3, 7 };

// ---- no reconnecting service streams -------------------------------------------------------------

// The next `lea r64, [rip+target]` (48/4C 8D, mod/rm = rip) at or after `from`.
const uint8_t* FindLeaFrom(const Image& img, const Section& text, const uint8_t* target, const uint8_t* from) {
    if (!target || !rows::InRange(text, text.base, text.size) || text.size < 7 ||
        !rows::InRange(text, from, 7)) return nullptr;
    ScanIndexRef index(img);
    const size_t at = index->FindRip(text, RipForm::AnyLea(), target, static_cast<size_t>(from - text.base));
    return at == ScanIndex::kNone ? nullptr : text.base + at;
}
// Without an image there is no pass index: walk .text directly (the bounds tests call this form).
[[maybe_unused]] const uint8_t* FindLeaFrom(const Section& text, const uint8_t* target, const uint8_t* from) {
    return FindLeaFrom(Image{}, text, target, from);
}

constexpr char kPresence[]  = "presence::v1::PresenceService";
constexpr char kAnalytics[] = "analytics::v1::AnalyticsService";
constexpr char kTrace[]     = "trace::v1::TraceService";
constexpr char kEcho[]      = "echo::v1::EchoService";

// Stream function K of N for one service: every function (its .pdata start within 0x200 before
// the reference, with the stream prologue) that references the service's lambda name.
template <const char* Service, int K, int N>
SigResult ResolveServiceStream(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return SigFail("invalid .rdata");
    if (!rows::InText(img, img.text.base, img.text.size)) return SigFail("invalid .text");
    if (!rows::InImage(img, img.base, img.size) ||
        !rows::InImage(img, img.pdata.base, img.pdata.size)) return SigFail("invalid .pdata/image");
    char name[256];
    std::snprintf(name, sizeof(name),
                  "auto __cdecl CAsyncClient<class sc::external::services::%s>::CreateClientStream::<lambda_3>::operator ()(const char *) const",
                  Service);
    const uint8_t* s = BoundedCString(img, img.rdata, name);
    if (!s) return SigFail("the stream lambda's name isn't in .rdata");
    uint8_t* fns[N] = {};
    int n = 0;
    for (const uint8_t* lea = FindLeaFrom(img, img.text, s, img.text.base); lea; lea = FindLeaFrom(img, img.text, s, TextAt(img, lea, 7, 0))) {
        uint8_t* fn = FunctionStart(img, lea);
        if (!fn || !InText(img, fn, 16) || reinterpret_cast<uintptr_t>(fn) > reinterpret_cast<uintptr_t>(lea) ||
            reinterpret_cast<uintptr_t>(lea) - reinterpret_cast<uintptr_t>(fn) > 0x200) continue;
        if (!BytesMatch(fn, "48 89 5C 24 18 48 89 54 24 10 55 56 57 41 54") &&
            !BytesMatch(fn, "48 89 5C 24 20 55 56 41 56 48 83 EC 30") &&
            !BytesMatch(fn, "48 89 5C 24 18 55 56 57 41 56 41 57 48 83 EC 30")) continue;
        if (n < N) fns[n] = fn;
        ++n;
    }
    if (n == 0) return Missing();
    if (n != N) return SigFail("service stream functions: the count changed");
    return SigOk(fns[K - 1]);
}

// ---- remote console only on this PC -------------------------------------------------------------

SigResult ResolveRemoteConsoleBind(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return SigFail("invalid .rdata");
    if (!rows::InText(img, img.text.base, img.text.size)) return SigFail("invalid .text");
    const uint8_t* s = BoundedCString(img, img.rdata, "Remote console listening on: %u\n");
    if (!s) return SigFail("the remote console's listening line isn't in .rdata");
    const uint8_t* lea = FindLeaFrom(img, img.text, s, img.text.base);
    if (!lea) return SigFail("the remote console's listening line isn't referenced");
    if (FindLeaFrom(img, img.text, s, TextAt(img, lea, 7, 0))) return SigFail("the listening line is referenced more than once");
    const uint8_t* start = TextAt(img, lea, -0x100, 0x100);
    if (!start) return SigFail("the listening line's reference is too close to the start of .text");
    const uint8_t* at = nullptr;
    int hits = 0;
    for (const uint8_t* p = start; p < lea; ++p)
        if (InText(img, p, 20) && BytesMatch(p, "33 C9 FF 15 ?? ?? ?? ?? 0F B7 CB 66 89 7C 24 48 89 44 24 4C")) {
            if (!at) at = p;
            ++hits;
        }
    if (!hits) return Missing();
    if (hits > 1) return Ambiguous(hits);
    return SigOk(at);
}

// ---- hooks.cpp ---------------------------------------------------------------------------------

constexpr Check kInstanceGroupChecks[] = {
    { 0x41, "48 8B 0D",          "layout changed at +0x041" },
    { 0x50, "48 8B 01 FF 50 18", "layout changed at +0x050" },
};
constexpr FnSpec kInstanceGroupQuery{
    "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 55 41 56 41 57 48 8D 6C 24 F0 48 81 EC 10 01 00 00 48 8B 01 48 8B F1 48 83 79 08 01 49 8B D8",
    kInstanceGroupChecks, std::size(kInstanceGroupChecks), nullptr };
constexpr RipSpec kServicesManager{ "elevator.instance_group_query", 0x41, 3, 7 };

const char* EntitlementsExtra(const Image& img, const uint8_t* f, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return "invalid .rdata";
    const uint8_t* msg = BoundedCString(img, img.rdata, "QueryEntitlements Success");
    if (!msg) return "the QueryEntitlements success line isn't in .rdata";
    const uint8_t* lea = TextAt(img, f, 0x6B, 7);
    return lea && CheckedRip(img, lea, 3, 7) == msg ? nullptr : "lea r8 at +0x6b doesn't load the QueryEntitlements success line";
}
constexpr Check kEntitlementsChecks[] = {
    { 0x6B, "4C 8D 05", "layout changed at +0x06b" },   // lea r8, ["QueryEntitlements Success"]
};
constexpr FnSpec kEntitlementsResult{
    "48 89 5C 24 20 55 56 57 48 8D 6C 24 B0 48 81 EC 50 01 00 00",
    kEntitlementsChecks, std::size(kEntitlementsChecks), EntitlementsExtra };

// fleet.entitlements_array: the QueryEntitlements result accessor — a T_Success tag check
// (`cmp byte [rcx],1`) then `rax = rcx+8` = the record array {begin,end}; the 5.0 ASOP list
// builder ingests 0x150-stride records through it. First 6 bytes are two whole instructions
// (push rbx, sub rsp,0x20); the `je` at +0x0C is a relative branch, so a hook steals exactly 6.
// The +0x0E lea loads the shared GetSuccess assert line, which pins the accessor across builds.
const char* EntitlementsArrayExtra(const Image& img, const uint8_t* f, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return "invalid .rdata";
    const uint8_t* msg = BoundedCString(img, img.rdata,
        "GetSuccess should only be called on a result holding a T_Success object. Did you forget to do a cast-to-bool check first?");
    if (!msg) return "the GetSuccess assert line isn't in .rdata";
    const uint8_t* lea = TextAt(img, f, 0x0E, 7);
    return lea && CheckedRip(img, lea, 3, 7) == msg ? nullptr : "lea rcx at +0x0e doesn't load the GetSuccess assert line";
}
constexpr FnSpec kEntitlementsArray{
    "40 53 48 83 EC 20 80 39 01 48 8B D9 74 16", nullptr, 0, EntitlementsArrayExtra };
// The bare prologue is shared by the whole QueryEntitlements* family of result handlers, so
// ResolveFn would report the family as ambiguous before EntitlementsExtra could pick the bare
// QueryEntitlements one out. Scan every match and keep the single one whose +0x6b lea loads
// "QueryEntitlements Success".
SigResult ResolveEntitlementsResult(const Image& img, const SigResolveContext& ctx) {
    if (!InText(img, img.text.base, img.text.size)) return SigFail(".text outside the image");
    uint8_t* hits[16] = {};
    const int found = FindPattern(img.text, kEntitlementsResult.pattern, hits, 16);
    if (found <= 0) return SigFail("entitlements pattern: no match");
    const uint8_t* survivor = nullptr;
    for (int i = 0; i < found && i < 16; ++i) {
        bool ok = true;
        for (const Check& c : kEntitlementsChecks) {
            const uint8_t* at = TextAt(img, hits[i], static_cast<ptrdiff_t>(c.off), rows::PatternBytes(c.bytes));
            if (!at || !BytesMatch(at, c.bytes)) { ok = false; break; }
        }
        if (ok && !EntitlementsExtra(img, hits[i], ctx)) {
            if (survivor) return SigFail("entitlements pattern: ambiguous");
            survivor = hits[i];
        }
    }
    return survivor ? SigOk(survivor) : SigFail("no QueryEntitlements Success handler among the matches");
}

SigResult ResolveTakeoffCommand(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size)) return SigFail("invalid .rdata");
    if (!rows::InText(img, img.text.base, img.text.size)) return SigFail("invalid .text");
    const uint8_t* usage = BoundedCString(img, img.rdata,
        "Invalid arguments. Usage: g_ATC_requestTakeOff <atc_name (autocompletable)> [<ship_archetype>] [<pad_name_filter>]");
    if (!usage) return SigFail("the g_ATC_requestTakeOff usage line isn't in .rdata");
    uint8_t* lea = BoundedRipLea(img, img.text, 0x48, 0x8D, 0x15, usage);
    if (!lea) return SigFail("the g_ATC_requestTakeOff usage line isn't referenced");
    const uint8_t* cmd = TextAt(img, lea, -0x1CD, 0x195);
    if (!cmd) return SigFail("the command would start outside .text");
    if (!BytesMatch(cmd, "40 55 53 48 8B EC 48 83 EC 78")) return SigFail("layout changed at +0x000");
    if (!BytesMatch(cmd + 0x72, "E8")) return SigFail("layout changed at +0x072");
    if (!BytesMatch(cmd + 0xA9, "E8")) return SigFail("layout changed at +0x0a9");
    if (!BytesMatch(cmd + 0x190, "E8")) return SigFail("layout changed at +0x190");
    return SigOk(cmd);
}
constexpr RipSpec kStringCtor{ "fleet.takeoff_command", 0x72, 1, 5 };
constexpr RipSpec kStringDtor{ "fleet.takeoff_command", 0xA9, 1, 5 };
constexpr RipSpec kRequestTakingOff{ "fleet.takeoff_command", 0x190, 1, 5 };

// ---- dllmain.cpp: CSystem::Quit's fast-shutdown test ---------------------------------------------

SigResult ResolveQuitFastShutdown(const Image& img, const SigResolveContext& ctx) {
    uint8_t* q = ctx.Sig("system.quit");
    if (!q) return SigFail("source row missing");
    constexpr const char* pattern =
        "49 8B 8E ?? ?? ?? ?? 48 85 C9 74 0A 48 8B 01 FF 50 10 85 C0 75 0E "
        "41 80 BE ?? ?? ?? ?? 00 0F 84";
    const uint8_t* t = TextAt(img, q, 0x31A, rows::PatternBytes(pattern));
    if (!t) return SigFail("CSystem::Quit +0x31a outside .text");
    if (!BytesMatch(t, pattern))
        return SigFail("CSystem::Quit's fast-shutdown test moved (+0x31a)");
    return SigOk(t);
}

SigResult ResolveLoginDataSkip(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "SEngineConfigLogin");
    if (!str) return Missing();
    uint8_t* hits[8]{};
    const int n = FindPattern(img.text,
        "80 7B 41 00 0F 85 ?? ?? ?? ?? 80 7B 42 00 0F 85 ?? ?? ?? ?? 80 7B 43 00 0F 85",
        hits, static_cast<int>(std::size(hits)));
    uint8_t* matched = nullptr;
    int count = 0;
    for (int i = 0; i < n; ++i) {
        const size_t avail = static_cast<size_t>((img.text.base + img.text.size) - hits[i]);
        const Section win{ hits[i], avail < 0x100 ? avail : 0x100 };
        if (BoundedRipLea(img, win, 0x4C, 0x8D, 0x05, str)) {
            matched = hits[i] + 24;
            ++count;
        }
    }
    if (count == 0) return Missing();
    if (count > 1) return Ambiguous(count);
    return SigOk(matched);
}

SigResult ResolveLoginStatusBypass(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "CIG account login failed : code [%d] Time[%lli]");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x48, 0x8D, 0x0D, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    return fn ? SigOk(fn) : Missing();
}

SigResult ResolveSeedMissionScenarios(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "CSeedingProcessor::SeedMissionScenarios");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    return fn ? SigOk(fn) : Missing();
}

SigResult ResolveSeedDatabaseVersion(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "CSeedingProcessor::SeedGlobalNameTables");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    if (!fn) return Missing();
    const size_t avail = static_cast<size_t>((img.text.base + img.text.size) - fn);
    const Section win{ const_cast<uint8_t*>(fn), avail < 0x400 ? avail : 0x400 };
    uint8_t* hit = nullptr;
    if (FindPattern(win,
            "48 85 DB 74 04 F0 FF 43 08 48 8D 4D 2F 48 89 45 07 48 89 5D 0F E8",
            &hit, 1) != 1) {
        return Missing();
    }
    return SigOk(hit);
}

template <const char* Name>
SigResult ResolveSeedingFn(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, Name);
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    return fn ? SigOk(fn) : Missing();
}

SigResult ResolveRegisterOcHierarchy(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "Received no universe graphs!");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x0D, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    if (!fn) return Missing();
    const size_t avail = static_cast<size_t>((img.text.base + img.text.size) - fn);
    const Section win{ const_cast<uint8_t*>(fn), avail < 0x40 ? avail : 0x40 };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "C6 40 0E 00 4C 8B 41 10", &hit, 1) != 1)
        return Missing();
    return SigOk(hit + 4);
}

constexpr int kSpawnNodeIdSites = 3;

template <int K>
SigResult ResolveSpawnNodeId(const Image& img, const SigResolveContext&) {
    static_assert(K >= 1 && K <= kSpawnNodeIdSites);
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "No channel network node id");
    if (!str) return Missing();
    uint8_t* leas[kSpawnNodeIdSites + 1]{};
    int n = 0;
    const uint8_t* cur = img.text.base;
    const uint8_t* end = img.text.base + img.text.size;
    while (cur < end && n <= kSpawnNodeIdSites) {
        const Section rest{ const_cast<uint8_t*>(cur), static_cast<size_t>(end - cur) };
        uint8_t* hit = FindRipLea(rest, 0x4C, 0x8D, 0x0D, str);
        if (!hit) break;
        leas[n++] = hit;
        cur = hit + 7;
    }
    if (n != kSpawnNodeIdSites) return n == 0 ? Missing() : Ambiguous(n);
    const uint8_t* lea = leas[K - 1];
    const size_t back = (lea - img.text.base >= 0x40) ? 0x40 : static_cast<size_t>(lea - img.text.base);
    const Section win{ const_cast<uint8_t*>(lea - back), back };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "48 83 78 18 00 75", &hit, 1) != 1) return Missing();
    return SigOk(hit + 5);
}

SigResult ResolveSpawnGeid(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "Client player spawn info missing GEID");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x0D, str);
    if (!lea) return Missing();
    const size_t back = (lea - img.text.base >= 0x30) ? 0x30 : static_cast<size_t>(lea - img.text.base);
    const Section win{ const_cast<uint8_t*>(lea - back), back };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "48 83 78 08 00", &hit, 1) != 1) return Missing();
    for (int i = 5; i < 16 && hit + i < lea; ++i) {
        if (hit[i] == 0x75) return SigOk(hit + i);
    }
    return Missing();
}

SigResult ResolveWaitQueryPlayerData(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "Player Query failed");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x0D, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    return fn ? SigOk(fn) : Missing();
}

SigResult ResolveAiPriorityNullCheck(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "AIPriorityManager::CreatePriorityMap");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const size_t back = (lea - img.text.base >= 0x180) ? 0x180 : static_cast<size_t>(lea - img.text.base);
    const Section win{ const_cast<uint8_t*>(lea - back), back };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "FF 90 ?? ?? 00 00 48 8D 55 ?? 48 8B 08 4C 8B 41 ?? 48 8B C8 41 FF D0", &hit, 1) != 1)
        return Missing();
    return SigOk(hit + 6);
}

SigResult ResolveAiPriorityUnlock(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "AIPriorityManager::CreatePriorityMap");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const size_t avail = static_cast<size_t>((img.text.base + img.text.size) - lea);
    const Section win{ const_cast<uint8_t*>(lea), avail < 0x200 ? avail : 0x200 };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "C7 46 08 FF FF FF FF B8 00 00 20 00 F0 4C 0F B1 3E", &hit, 1) != 1)
        return Missing();
    return SigOk(hit);
}

SigResult ResolveSpawnLocInvalidJump(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "ResolveSpawnLocation Location Not Found");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const size_t avail = static_cast<size_t>((img.text.base + img.text.size) - lea);
    const Section win{ const_cast<uint8_t*>(lea), avail < 0x300 ? avail : 0x300 };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "48 8B 0F 48 39 59 58 0F 84", &hit, 1) != 1)
        return Missing();
    return SigOk(hit + 9);
}

SigResult ResolveSpawnLocFallback(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "ResolveSpawnLocation Location Not Found");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const size_t avail = static_cast<size_t>((img.text.base + img.text.size) - lea);
    const Section win{ const_cast<uint8_t*>(lea), avail < 0x180 ? avail : 0x180 };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "48 8B 07 48 B9 00 00 00 00 00 00 F0 3F", &hit, 1) != 1)
        return Missing();
    return SigOk(hit);
}

SigResult ResolveSolarSystemFallback(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata,
        "Shouldnt ever be hit, suggests something has gone badly wrong, but we were unable to find any solar system for the player to spawn in.");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x48, 0x8D, 0x0D, str);
    if (!lea || lea < img.text.base + 5 || lea + 12 > img.text.base + img.text.size)
        return Missing();
    // Expect: test rdi, rdi; jne +0x0c; lea rcx, [rip+...]; call CryFatalError
    if (lea[-5] != 0x48 || lea[-4] != 0x85 || lea[-3] != 0xFF || lea[-2] != 0x75 || lea[-1] != 0x0C || lea[7] != 0xE8)
        return Missing();
    return SigOk(lea);
}

SigResult ResolveReplicationModel(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "CReplicationModel::ViewBindAlwaysStreamedInEntities");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea || lea + 0x23 > img.text.base + img.text.size)
        return Missing();
    // Expect `mov rax, [rip + g_pReplicationModel]` (48 8B 05 rel32) at lea + 0x1C after the string LEA.
    const uint8_t* mov = lea + 0x1C;
    if (mov[0] != 0x48 || mov[1] != 0x8B || mov[2] != 0x05)
        return Missing();
    const int32_t rel = *reinterpret_cast<const int32_t*>(mov + 3);
    const uint8_t* target = mov + 7 + rel;
    return rows::InImage(img, target, sizeof(void*)) ? SigOk(target) : Missing();
}

SigResult ResolveReplicationModelVtable(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "CReplicationModel::ViewBindSolarSystemRoot");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    if (!fn) return Missing();
    const uintptr_t fnAddr = reinterpret_cast<uintptr_t>(fn);
    // Host tools map the file without applying relocations, so .rdata vtable entries still hold
    // preferred-base pointers while fnAddr sits in the mapping buffer. The PE header is mapped at
    // img.base in both paths, so also accept preferredBase + fnRva.
    uintptr_t alt = 0;
    {
        const auto* dos = reinterpret_cast<const uint8_t*>(img.base);
        uint32_t lfanew = 0;
        memcpy(&lfanew, dos + 0x3C, sizeof(lfanew));
        if (lfanew && lfanew + 0x38 <= img.size) {
            uint64_t preferredBase = 0;
            memcpy(&preferredBase, dos + lfanew + 0x30, sizeof(preferredBase));
            if (preferredBase) alt = static_cast<uintptr_t>(preferredBase) + (fnAddr - reinterpret_cast<uintptr_t>(img.base));
        }
    }
    const uint8_t* hit = nullptr;
    for (size_t off = 0x78; off + sizeof(uintptr_t) <= img.rdata.size; off += sizeof(uintptr_t)) {
        uintptr_t val = 0;
        memcpy(&val, img.rdata.base + off, sizeof(val));
        if (val == fnAddr || val == alt) {
            if (hit) return Missing(); // ambiguous
            hit = img.rdata.base + off - 0x78;
        }
    }
    return hit ? SigOk(hit) : Missing();
}

template <const char* LogTag>
SigResult ResolveMissionPlayerShard(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, LogTag);
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea || lea < img.text.base + 0xA0)
        return Missing();
    // Expect `cmp byte ptr [rip+...], r15b; je rel32` (44 38 3D <rel32> 0F 84 <rel32>) ending ~0x91 before the log LEA.
    const size_t winSize = 0xD0;
    const Section win{ const_cast<uint8_t*>(lea - winSize), winSize };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "44 38 3D ?? ?? ?? ?? 0F 84", &hit, 1) != 1)
        return Missing();
    return SigOk(hit + 7);
}

SigResult ResolveCreatePlayerStreamingBubble(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "CCET_CreatePlayerStreamingBubble::Step");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea || lea + 0x50 > img.text.base + img.text.size)
        return Missing();
    const Section win{ const_cast<uint8_t*>(lea), 0x50 };
    uint8_t* hit = nullptr;
    // Expect `test al, al; jne rel32` (84 C0 0F 85 <rel32>) right after ExternalGetReplicatedEntity + IsValid.
    if (FindPattern(win, "84 C0 0F 85", &hit, 1) != 1)
        return Missing();
    return SigOk(hit + 2);
}

[[maybe_unused]] SigResult ResolveSetNodeNullGuard(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "m_pNode == nullptr;219;");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x48, 0x8D, 0x0D, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    if (!fn || fn + 5 > img.text.base + img.text.size) return Missing();
    return (fn[0] == 0x48 && fn[1] == 0x89 && fn[2] == 0x5C && fn[3] == 0x24 && fn[4] == 0x10)
        ? SigOk(fn) : Missing();
}

template <const char* K>
SigResult ResolveWaitClientTimeout(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, K);
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    if (!fn || fn + 0x40 > img.text.base + img.text.size) return Missing();
    const Section win{ const_cast<uint8_t*>(fn), 0x40 };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "0F 84", &hit, 1) != 1) return Missing();
    return SigOk(hit);
}

SigResult ResolveWaitGameRulesSpawningModule(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "%s timed out after %.2f seconds connecting client actor with id=%llu waiting for game rules system");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    return fn ? SigOk(fn) : Missing();
}

SigResult ResolveInitActionMapClientPlayer(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "[PlayerProfiles] CGameContext::StartGame: No player profile manager!");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x48, 0x8D, 0x0D, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    if (!fn || fn + 0x30 > img.text.base + img.text.size) return Missing();
    const Section win{ const_cast<uint8_t*>(fn), 0x30 };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "74 15 C6 02 01", &hit, 1) != 1) return Missing();
    return SigOk(hit);
}

SigResult ResolveLoadingScreenFlag(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "CLoadingScreenComponent::Enter");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x48, 0x8D, 0x15, str);
    if (!lea || lea + 0x70 > img.text.base + img.text.size) return Missing();
    const Section win{ const_cast<uint8_t*>(lea), 0x70 };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "48 8B 0D ?? ?? ?? ?? B2 01 E8", &hit, 1) != 1) return Missing();
    int32_t rel = 0;
    memcpy(&rel, hit + 3, 4);
    const uint8_t* target = hit + 7 + rel;
    return rows::InImage(img, target, sizeof(void*)) ? SigOk(target) : Missing();
}

SigResult ResolveEstablishContextGeid(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const char* kAnchor = "void __cdecl CGameClientNub_Deprecated::ClientChannelClosed(const class CGameClientChannel_Deprecated *)";
    const uint8_t* str = BoundedCString(img, img.rdata, kAnchor);
    if (!str) return Missing();
    const size_t len = strlen(kAnchor) + 1;
    uintptr_t off = (reinterpret_cast<uintptr_t>(str + len) + 7) & ~uintptr_t(7);
    const uint8_t* rdataEnd = img.rdata.base + img.rdata.size;
    if (off + 24 > reinterpret_cast<uintptr_t>(rdataEnd)) return Missing();
    const uint64_t* vt = reinterpret_cast<const uint64_t*>(off);
    const uint64_t fnVa = vt[2];
    const uint8_t* fn = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(fnVa));
    if (!InText(img, fn, 16) && img.base && fnVa > 0x140000000ULL)
        fn = img.base + static_cast<uintptr_t>(fnVa - 0x140000000ULL);
    if (!fn || !InText(img, fn, 16)) return Missing();
    return (fn[0] == 0x48 && fn[1] == 0x89 && fn[2] == 0x5C && fn[3] == 0x24 && fn[4] == 0x08 &&
            fn[5] == 0x48 && fn[6] == 0x89 && fn[7] == 0x7C && fn[8] == 0x24 && fn[9] == 0x10)
        ? SigOk(fn) : Missing();
}

SigResult ResolveWorldBuilderUpdatePlanet(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "CWorldBuilder::UpdatePlanet");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea || lea + 0x300 > img.text.base + img.text.size) return Missing();
    const Section win{ const_cast<uint8_t*>(lea), 0x300 };
    uint8_t* hits[4]{};
    const size_t n = FindPattern(win, "49 8B CF E8", hits, 4);
    if (n < 1) return Missing();
    int32_t rel = 0;
    memcpy(&rel, hits[0] + 4, 4);
    const uint8_t* target = hits[0] + 8 + rel;
    if (!InText(img, target, 4)) return Missing();
    return (target[0] == 0x40 && target[1] == 0x55 && target[2] == 0x41 && target[3] == 0x56)
        ? SigOk(target) : Missing();
}

[[maybe_unused]] SigResult ResolveResourceAddRefNullGuard(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "pEntry->m_refCount > 0;92;Trying to AddRef a released resource");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x48, 0x8D, 0x0D, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    if (!fn || fn + 6 > img.text.base + img.text.size) return Missing();
    return (fn[0] == 0x40 && fn[1] == 0x53 && fn[2] == 0x48 && fn[3] == 0x83 && fn[4] == 0xEC && fn[5] == 0x40)
        ? SigOk(fn) : Missing();
}

SigResult ResolveSetLocalPlayerId(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "SetLocalPlayerId");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x48, 0x8D, 0x05, str);
    if (!lea || !InText(img, lea, 8) || lea[7] != 0xC3) return Missing();
    const uintptr_t fnAddr = reinterpret_cast<uintptr_t>(lea);
    uintptr_t alt = 0;
    uint64_t preferredBase = 0;
    const auto* dos = reinterpret_cast<const uint8_t*>(img.base);
    uint32_t lfanew = 0;
    memcpy(&lfanew, dos + 0x3C, sizeof(lfanew));
    if (lfanew && lfanew + 0x38 <= img.size) {
        memcpy(&preferredBase, dos + lfanew + 0x30, sizeof(preferredBase));
        if (preferredBase) alt = static_cast<uintptr_t>(preferredBase) + (fnAddr - reinterpret_cast<uintptr_t>(img.base));
    }
    size_t foundOff = 0;
    size_t matchCount = 0;
    for (size_t off = 8; off + 8 <= img.rdata.size; off += 8) {
        uint64_t slot = 0;
        memcpy(&slot, img.rdata.base + off, sizeof(slot));
        if (slot == fnAddr || (alt && slot == alt)) {
            ++matchCount;
            foundOff = off;
        }
    }
    if (matchCount != 1) return Missing();
    uint64_t stepSlot = 0;
    memcpy(&stepSlot, img.rdata.base + foundOff - 8, sizeof(stepSlot));
    uintptr_t stepFn = static_cast<uintptr_t>(stepSlot);
    if (!InText(img, reinterpret_cast<const uint8_t*>(stepFn), 0x30)) {
        if (!preferredBase) return Missing();
        stepFn = stepFn - static_cast<uintptr_t>(preferredBase) + reinterpret_cast<uintptr_t>(img.base);
    }
    if (!InText(img, reinterpret_cast<const uint8_t*>(stepFn), 0x30)) return Missing();
    const Section win{ const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(stepFn)), 0x30 };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "48 8B 51 10 49 8B C8 49 8B 00 FF 50 58", &hit, 1) != 1) return Missing();
    return SigOk(hit);
}

SigResult ResolveGetClientActorHandle(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "Nothing to link view to");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x0D, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    if (!fn || fn + 0x50 > img.text.base + img.text.size) return Missing();
    const Section win{ const_cast<uint8_t*>(fn), 0x50 };
    uint8_t* callSite = nullptr;
    if (FindPattern(win, "48 8D 54 24 28 E8", &callSite, 1) != 1) return Missing();
    int32_t rel = 0;
    memcpy(&rel, callSite + 6, 4);
    const uint8_t* target = callSite + 10 + rel;
    if (!InText(img, target, 0x50)) return Missing();
    const Section tWin{ const_cast<uint8_t*>(target), 0x50 };
    uint8_t* hit = nullptr;
    if (FindPattern(tWin, "48 8B 0D ?? ?? ?? ?? 48 8B 01 FF 90 28 01 00 00", &hit, 1) != 1) return Missing();
    return SigOk(hit);
}

SigResult ResolveGrantPlayerOwnedTokens(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "%s timed out after %.2f seconds waiting to grant player-owned tokens");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    if (!fn || fn + 0x70 > img.text.base + img.text.size) return Missing();
    const Section win{ const_cast<uint8_t*>(fn), 0x70 };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "84 C0 74 0C", &hit, 1) != 1) return Missing();
    return SigOk(hit + 2);
}

SigResult ResolveAiPriorityLookupNullCheck(const Image& img, const SigResolveContext&) {
    if (!InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    uint8_t* hit = nullptr;
    if (FindPattern(img.text, "48 8B CB 48 8B 03 FF 90 88 07 00 00 48 8D 54 24 ?? 48 8B 08 4C 8B 41 70 48 8B C8 41 FF D0 48 8B 4D 10", &hit, 1) != 1)
        return Missing();
    return SigOk(hit + 12);
}

SigResult ResolveAiPriorityLookupUnlock(const Image& img, const SigResolveContext& ctx) {
    if (!InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* check = ctx.Sig("offline.ai_priority_lookup_null_check");
    if (!check) return Missing();
    const size_t avail = static_cast<size_t>((img.text.base + img.text.size) - check);
    const Section win{ const_cast<uint8_t*>(check), avail < 0x100 ? avail : 0x100 };
    uint8_t* hit = nullptr;
    if (FindPattern(win, "33 C0 48 89 06 48 89 46 08 48 89 46 10 48 8B CF E8", &hit, 1) != 1)
        return Missing();
    return SigOk(hit);
}

SigResult ResolvePlayerSessionInit(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "CPlayerSessionManager_Deprecated::Init");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    if (!fn || !InText(img, fn, 16)) return Missing();
    if (!BytesMatch(fn, "40 55 48 8D 6C 24 A9") &&
        !BytesMatch(fn, "48 89 5C 24 18 55 48 8D 6C 24 A9"))
        return SigFail("CPlayerSessionManager_Deprecated::Init prologue changed");
    return SigOk(fn);
}

SigResult ResolvePlayerAccountCtor(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    uint8_t* hits[8]{};
    const int n = FindPattern(img.text,
        "48 89 5C 24 08 57 48 83 EC 20 48 8D 15 ?? ?? ?? ?? 48 8B D9 E8",
        hits, static_cast<int>(std::size(hits)));
    uint8_t* matched = nullptr;
    int count = 0;
    for (int i = 0; i < n; ++i) {
        const uint8_t* s = CheckedRip(img, hits[i] + 0x0A, 3, 7);
        if (s && rows::InRange(img.rdata, s, 14) && memcmp(s, "INVALID_TOKEN", 14) == 0) {
            matched = hits[i];
            ++count;
        }
    }
    if (count == 0) return Missing();
    if (count > 1) return Ambiguous(count);
    if (!CheckedRip(img, matched + 0x14, 1, 5))
        return SigFail("SPlayerAccount ctor CryString call missing");
    return SigOk(matched);
}

SigResult ResolvePlayerAccountDtor(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "CPlayerSessionManager_Deprecated::RemoteSessionStart");
    if (!str) return Missing();
    const uint8_t* lea = BoundedRipLea(img, img.text, 0x4C, 0x8D, 0x05, str);
    if (!lea) return Missing();
    const uint8_t* fn = FunctionStart(img, lea);
    if (!fn) return Missing();
    const size_t avail = static_cast<size_t>((img.text.base + img.text.size) - fn);
    const Section win{ const_cast<uint8_t*>(fn), avail < 0x450 ? avail : 0x450 };
    uint8_t* hit = nullptr;
    if (FindPattern(win,
            "E8 ?? ?? ?? ?? 49 8D 4F 18 4C 8D 85 ?? ?? ?? ?? 48 8D 55 90 E8 ?? ?? ?? ?? 48 8D 8D ?? ?? ?? ?? E8",
            &hit, 1) != 1) {
        return Missing();
    }
    const uint8_t* dtor = CheckedRip(img, hit + 32, 1, 5);
    if (!dtor || !InText(img, dtor, 0x30)) return Missing();
    if (dtor[0x22] != 0xE8 || !CheckedRip(img, dtor + 0x22, 1, 5))
        return SigFail("SPlayerAccount dtor ~CryString call moved");
    return SigOk(dtor);
}

constexpr const char* kServiceGetterPattern =
    "48 8B 0D ?? ?? ?? ?? 33 D2 48 85 C9 48 8D 41 38 48 0F 44 C2 C3";

SigResult ResolveEntityGraphDbGetter(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size) || !InText(img, img.text.base, img.text.size))
        return SigFail("invalid sections");
    const uint8_t* str = BoundedCString(img, img.rdata, "m_seededHierarchiesLock");
    if (!str) return Missing();
    const uint8_t* cur = img.text.base;
    const uint8_t* end = img.text.base + img.text.size;
    const uint8_t* matched = nullptr;
    int count = 0;
    while (cur < end) {
        const Section rest{ const_cast<uint8_t*>(cur), static_cast<size_t>(end - cur) };
        uint8_t* lea = FindRipLea(rest, 0x4C, 0x8D, 0x0D, str);
        if (!lea) break;
        cur = lea + 7;
        const uint8_t* fn = FunctionStart(img, lea);
        if (!fn || !InText(img, fn, 0x50)) continue;
        if (!BytesMatch(fn, "48 89 54 24 10 55 53 56 57 41 54 48 8D AC 24")) continue;
        if (fn[0x3D] != 0xE8) continue;
        const uint8_t* getter = CheckedRip(img, fn + 0x3D, 1, 5);
        if (!getter || !InText(img, getter, 21) || !BytesMatch(getter, kServiceGetterPattern)) continue;
        if (matched != getter) {
            matched = getter;
            ++count;
        }
    }
    if (count == 0) return Missing();
    if (count > 1) return Ambiguous(count);
    return SigOk(matched);
}

SigResult ResolveFreeformVarGetter(const Image& img, const SigResolveContext& ctx) {
    const uint8_t* dbGetter = ctx.Sig("offline.entity_graph_db_getter");
    if (!dbGetter) return Missing();
    const uint8_t* getter = TextAt(img, dbGetter, -0x20, 21);
    if (!getter || !BytesMatch(getter, kServiceGetterPattern))
        return SigFail("FreeFormVariableService getter moved relative to EntityGraphDatabase getter");
    return SigOk(getter);
}

constexpr char kStrRequestOcHierarchy[] = "SeedingProcessor::RequestOCHierarchyData";
constexpr char kStrCheckOcHierarchy[]   = "CheckOCHierarchyDataForReseeding";
constexpr char kStrWaitOcHierarchy[]    = "RequestAndWaitForOCHierarchyData";

constexpr char kStrJoinShard[]  = "services.mission.on_player_join_shard Sent";
constexpr char kStrLeaveShard[] = "services.mission.on_player_leave_shard Sent";

// ---- capabilities ----------------------------------------------------------------------------

constexpr const char* kForceOffline[]  = { "offline.is_online_store" };
constexpr const char* kChangeServerShardPersisted[] = { "offline.change_server_shard_persisted" };
constexpr const char* kPlayerSessionAccount[] = {
    "offline.player_session_init", "offline.player_account_ctor", "offline.player_account_dtor",
};
constexpr const char* kOfflineLocalServices[] = {
    "offline.entity_graph_db_getter", "offline.freeform_var_getter",
};
constexpr const char* kLoginDataSkip[] = { "offline.login_data_skip" };
constexpr const char* kLoginBypass[]   = { "offline.login_status_bypass" };
constexpr const char* kSeedScenarios[] = { "offline.seed_mission_scenarios" };
constexpr const char* kSeedDbVersion[] = { "offline.seed_database_version" };
constexpr const char* kOcHierarchy[]   = { "offline.request_oc_hierarchy_data", "offline.check_oc_hierarchy_data" };
constexpr const char* kWaitOcHier[]    = { "offline.request_and_wait_oc_hierarchy" };
constexpr const char* kRegOcHier[]     = { "offline.register_oc_hierarchy" };
constexpr const char* kSpawnNodeId[]   = {
    "offline.spawn_node_id.1", "offline.spawn_node_id.2", "offline.spawn_node_id.3", "offline.spawn_geid",
};
constexpr const char* kWaitQueryPlayer[] = { "offline.wait_query_player_data" };
constexpr const char* kAiPriorityGuard[] = { "offline.ai_priority_null_check", "offline.ai_priority_unlock" };
constexpr const char* kAiPriorityLookupGuard[] = { "offline.ai_priority_lookup_null_check", "offline.ai_priority_lookup_unlock" };
constexpr const char* kResolveSpawnLocFallback[] = { "offline.resolve_spawn_location_invalid_jump", "offline.resolve_spawn_location_fallback" };
constexpr const char* kSolarSystemFallback[]     = { "offline.solar_system_fallback", "offline.replication_model", "offline.replication_model_vtable" };
constexpr const char* kMissionPlayerShard[]      = { "offline.mission_player_join_shard", "offline.mission_player_leave_shard" };
constexpr const char* kCreatePlayerBubble[]      = { "offline.create_player_streaming_bubble" };
constexpr const char* kSetNodeNullGuard[]        = { "offline.set_node_null_guard" };
constexpr char kStrWaitClientPlayer[] = "%s timed out after %.2f seconds waiting for client player id to be set";
constexpr char kStrWaitClientActor[]  = "%s timed out after %.2f seconds waiting for client actor id to be set";

constexpr const char* kWaitClientPlayer[]        = { "offline.wait_client_player" };
constexpr const char* kWaitClientActor[]         = { "offline.wait_client_actor" };
constexpr const char* kWaitGameRulesSpawning[]   = { "offline.wait_gamerules_spawning_module" };
constexpr const char* kInitActionMapClient[]     = { "offline.init_action_map_client_player" };
constexpr const char* kSetLocalPlayerId[]        = { "offline.set_local_player_id" };
constexpr const char* kResourceAddRefGuard[]     = { "offline.resource_addref_null_guard" };
constexpr const char* kWorldBuilderUpdate[]      = { "offline.worldbuilder_update_planet" };
constexpr const char* kEstablishContextGeid[]    = { "offline.establish_context_geid" };
constexpr const char* kLoadingScreenFlag[]       = { "offline.loading_screen_flag" };
constexpr const char* kGetClientActorHandle[]    = { "offline.get_client_actor_handle" };
constexpr const char* kGrantPlayerOwnedTokens[]  = { "offline.grant_player_owned_tokens" };
constexpr const char* kHandshake[] = {
    "offline.is_online_flag",
};
constexpr const char* kMegamapCase[] = { "offline.megamap_tolower_call" };
constexpr const char* kBootPu[]      = { "offline.boot_frontend_request", "offline.str_pu", "offline.str_sc_default" };
constexpr const char* kBootPuAll[]   = { "offline.boot_frontend_request", "offline.str_megamap_pu_all", "offline.str_sc_default" };
constexpr const char* kOfflineDb[]   = { "offline.offline_db_path.1", "offline.offline_db_path.2", "offline.str_user" };
constexpr const char* kAsopGate[]    = { "offline.is_online_flag", "offline.asop_gate_open", "offline.asop_gate_validation" };
constexpr const char* kNoImpound[]   = { "offline.restricted_area_impound" };
constexpr const char* kMissions[]    = { "offline.use_service_default", "offline.use_online_mission_service_default" };
constexpr const char* kSocialGroup[] = {
    "offline.social_group.1",  "offline.social_group.2",  "offline.social_group.3",  "offline.social_group.4",
    "offline.social_group.5",  "offline.social_group.6",  "offline.social_group.7",  "offline.social_group.8",
    "offline.social_group.9",  "offline.social_group.10", "offline.social_group.11", "offline.social_group.12",
    "offline.social_group.13", "offline.social_group.14", "offline.social_group.15", "offline.social_group.16",
    "offline.social_group.17", "offline.social_group.18", "offline.social_group.19", "offline.social_group.20",
    "offline.social_group.21", "offline.social_group.22", "offline.social_group.23", "offline.social_group.24",
    "offline.social_group.25",
    "offline.services_env",
};
constexpr const char* kStreams[] = {
    "offline.service_stream.presence", "offline.service_stream.analytics", "offline.service_stream.trace",
    "offline.service_stream.echo.1",   "offline.service_stream.echo.2",
};
constexpr const char* kRemoteConsole[] = { "offline.remote_console_bind" };
constexpr const char* kProfiler[]      = { "offline.profiler_listen_branch" };
constexpr const char* kFilterHook[]     = { "inventory.validate_filter" };
constexpr const char* kProjectionHook[] = { "inventory.validate_projection" };
constexpr const char* kElevatorGuard[]  = { "elevator.instance_group_query", "elevator.services_manager" };
constexpr const char* kShipList[]       = { "fleet.entitlements_result" };
constexpr const char* kRetrieveAtc[]    = {
    "asop.fleet_retrieve", "atc.get_component", "fleet.takeoff_command", "fleet.string_ctor", "fleet.string_dtor",
    "fleet.request_taking_off",
};
constexpr const char* kQuitHook[] = { "system.quit", "system.quit_fast_shutdown" };
static_assert(std::size(kHandshake) == kHandshakeSites + 1);
static_assert(std::size(kOfflineDb) == kOfflineDbSites + 1);
static_assert(std::size(kSocialGroup) == kSocialGroupSites + 1);
static_assert(std::size(kStreams) == 3 + kEchoStreams);

constexpr Capability kCaps[] = {
    { "offline.force_offline",           kForceOffline,   std::size(kForceOffline) },
    { "offline.change_server_shard_persisted", kChangeServerShardPersisted, std::size(kChangeServerShardPersisted) },
    { "offline.player_session_account",  kPlayerSessionAccount, std::size(kPlayerSessionAccount) },
    { "offline.local_services",          kOfflineLocalServices, std::size(kOfflineLocalServices) },
    { "offline.handshake",               kHandshake,      std::size(kHandshake) },
    { "offline.megamap_case",            kMegamapCase,    std::size(kMegamapCase) },
    { "offline.boot_pu",                 kBootPu,         std::size(kBootPu) },
    { "offline.boot_pu_all",             kBootPuAll,      std::size(kBootPuAll) },
    { "offline.db_path",                 kOfflineDb,      std::size(kOfflineDb) },
    { "offline.asop_shard_gate",         kAsopGate,       std::size(kAsopGate) },
    { "offline.no_impound",              kNoImpound,      std::size(kNoImpound) },
    { "offline.mission_services",        kMissions,       std::size(kMissions) },
    { "offline.social_group",            kSocialGroup,    std::size(kSocialGroup) },
    { "offline.service_streams",         kStreams,        std::size(kStreams) },
    { "offline.remote_console",          kRemoteConsole,  std::size(kRemoteConsole) },
    { "offline.profiler_server",         kProfiler,       std::size(kProfiler) },
    { "offline.login_data_skip",         kLoginDataSkip,  std::size(kLoginDataSkip) },
    { "offline.login_status_bypass",     kLoginBypass,    std::size(kLoginBypass) },
    { "offline.seed_mission_scenarios",  kSeedScenarios,  std::size(kSeedScenarios) },
    { "offline.seed_database_version",   kSeedDbVersion,  std::size(kSeedDbVersion) },
    { "offline.oc_hierarchy_bypass",     kOcHierarchy,    std::size(kOcHierarchy) },
    { "offline.wait_oc_hierarchy",       kWaitOcHier,     std::size(kWaitOcHier) },
    { "offline.register_oc_hierarchy",   kRegOcHier,      std::size(kRegOcHier) },
    { "offline.spawn_node_id",           kSpawnNodeId,     std::size(kSpawnNodeId) },
    { "offline.wait_query_player_data",  kWaitQueryPlayer, std::size(kWaitQueryPlayer) },
    { "offline.ai_priority_null_guard",  kAiPriorityGuard, std::size(kAiPriorityGuard) },
    { "offline.ai_priority_lookup_guard", kAiPriorityLookupGuard, std::size(kAiPriorityLookupGuard) },
    { "offline.resolve_spawn_location_fallback", kResolveSpawnLocFallback, std::size(kResolveSpawnLocFallback) },
    { "offline.solar_system_fallback",           kSolarSystemFallback,     std::size(kSolarSystemFallback) },
    { "offline.mission_player_shard",            kMissionPlayerShard,      std::size(kMissionPlayerShard) },
    { "offline.create_player_streaming_bubble",  kCreatePlayerBubble,      std::size(kCreatePlayerBubble) },
    { "offline.set_node_null_guard",             kSetNodeNullGuard,        std::size(kSetNodeNullGuard) },
    { "offline.wait_client_player",              kWaitClientPlayer,        std::size(kWaitClientPlayer) },
    { "offline.wait_client_actor",               kWaitClientActor,         std::size(kWaitClientActor) },
    { "offline.wait_gamerules_spawning_module",  kWaitGameRulesSpawning,   std::size(kWaitGameRulesSpawning) },
    { "offline.init_action_map_client_player",   kInitActionMapClient,     std::size(kInitActionMapClient) },
    { "offline.set_local_player_id",             kSetLocalPlayerId,        std::size(kSetLocalPlayerId) },
    { "offline.resource_addref_null_guard",      kResourceAddRefGuard,     std::size(kResourceAddRefGuard) },
    { "offline.worldbuilder_update_planet",      kWorldBuilderUpdate,      std::size(kWorldBuilderUpdate) },
    { "offline.establish_context_geid",          kEstablishContextGeid,    std::size(kEstablishContextGeid) },
    { "offline.loading_screen_flag",             kLoadingScreenFlag,       std::size(kLoadingScreenFlag) },
    { "offline.get_client_actor_handle",         kGetClientActorHandle,    std::size(kGetClientActorHandle) },
    { "offline.grant_player_owned_tokens",       kGrantPlayerOwnedTokens,  std::size(kGrantPlayerOwnedTokens) },
    { "inventory.filter_validator",      kFilterHook,     std::size(kFilterHook) },
    { "inventory.projection_validator",  kProjectionHook, std::size(kProjectionHook) },
    { "elevator.crash_guard",            kElevatorGuard,  std::size(kElevatorGuard) },
    { "fleet.ship_list",                 kShipList,       std::size(kShipList) },
    { "fleet.retrieve_atc",              kRetrieveAtc,    std::size(kRetrieveAtc) },
    { "system.quit_hook",                kQuitHook,       std::size(kQuitHook) },
};

}  // namespace

namespace offline {

const Capability* Capabilities(size_t& count) {
    count = std::size(kCaps);
    return kCaps;
}

}  // namespace offline

#define SCO_HS(k)  { "offline.handshake_gate." #k, nullptr, 0, 0, ResolveHandshake<k>, {} }
#define SCO_DB(k)  { "offline.offline_db_path." #k, nullptr, 0, 0, ResolveOfflineDb<k>, {} }
#define SCO_SG(k)  { "offline.social_group." #k, nullptr, 0, 0, ResolveSocialGroup<k>, {} }

extern const SigDef kOfflineSignatures[] = {
    // patches.cpp
    { "offline.is_online_store",            "44 88 A0 06 06 00 00", 0, 0, nullptr, {} },
    { "offline.login_data_skip",            nullptr, 0, 0, ResolveLoginDataSkip, {} },
    { "offline.login_status_bypass",        nullptr, 0, 0, ResolveLoginStatusBypass, {} },
    { "offline.seed_mission_scenarios",     nullptr, 0, 0, ResolveSeedMissionScenarios, {} },
    { "offline.seed_database_version",      nullptr, 0, 0, ResolveSeedDatabaseVersion, {} },
    { "offline.request_oc_hierarchy_data",  nullptr, 0, 0, ResolveSeedingFn<kStrRequestOcHierarchy>, {} },
    { "offline.check_oc_hierarchy_data",    nullptr, 0, 0, ResolveSeedingFn<kStrCheckOcHierarchy>, {} },
    { "offline.request_and_wait_oc_hierarchy", nullptr, 0, 0, ResolveSeedingFn<kStrWaitOcHierarchy>, {} },
    { "offline.register_oc_hierarchy",      nullptr, 0, 0, ResolveRegisterOcHierarchy, {} },
    { "offline.spawn_node_id.1",            nullptr, 0, 0, ResolveSpawnNodeId<1>, {} },
    { "offline.spawn_node_id.2",            nullptr, 0, 0, ResolveSpawnNodeId<2>, {} },
    { "offline.spawn_node_id.3",            nullptr, 0, 0, ResolveSpawnNodeId<3>, {} },
    { "offline.spawn_geid",                 nullptr, 0, 0, ResolveSpawnGeid, {} },
    { "offline.wait_query_player_data",     nullptr, 0, 0, ResolveWaitQueryPlayerData, {} },
    { "offline.ai_priority_null_check",     nullptr, 0, 0, ResolveAiPriorityNullCheck, {} },
    { "offline.ai_priority_unlock",         nullptr, 0, 0, ResolveAiPriorityUnlock, {} },
    { "offline.ai_priority_lookup_null_check", nullptr, 0, 0, ResolveAiPriorityLookupNullCheck, {} },
    { "offline.ai_priority_lookup_unlock",  nullptr, 0, 0, ResolveAiPriorityLookupUnlock, { "offline.ai_priority_lookup_null_check" } },
    { "offline.resolve_spawn_location_invalid_jump", nullptr, 0, 0, ResolveSpawnLocInvalidJump, {} },
    { "offline.resolve_spawn_location_fallback",     nullptr, 0, 0, ResolveSpawnLocFallback, {} },
    { "offline.solar_system_fallback",               nullptr, 0, 0, ResolveSolarSystemFallback, {} },
    { "offline.replication_model",                 nullptr, 0, 0, ResolveReplicationModel, {} },
    { "offline.replication_model_vtable",          nullptr, 0, 0, ResolveReplicationModelVtable, {} },
    { "offline.mission_player_join_shard",         nullptr, 0, 0, ResolveMissionPlayerShard<kStrJoinShard>, {} },
    { "offline.mission_player_leave_shard",        nullptr, 0, 0, ResolveMissionPlayerShard<kStrLeaveShard>, {} },
    { "offline.create_player_streaming_bubble",    nullptr, 0, 0, ResolveCreatePlayerStreamingBubble, {} },
    // offline.set_node_null_guard and offline.resource_addref_null_guard removed: PTU-only CRY_ASSERT functions inlined in LIVE 5.0.205.
    { "offline.wait_client_player",                nullptr, 0, 0, ResolveWaitClientTimeout<kStrWaitClientPlayer>, {} },
    { "offline.wait_client_actor",                 nullptr, 0, 0, ResolveWaitClientTimeout<kStrWaitClientActor>, {} },
    { "offline.wait_gamerules_spawning_module",    nullptr, 0, 0, ResolveWaitGameRulesSpawningModule, {} },
    { "offline.init_action_map_client_player",     nullptr, 0, 0, ResolveInitActionMapClientPlayer, {} },
    { "offline.set_local_player_id",               nullptr, 0, 0, ResolveSetLocalPlayerId, {} },
    { "offline.worldbuilder_update_planet",        nullptr, 0, 0, ResolveWorldBuilderUpdatePlanet, {} },
    { "offline.establish_context_geid",            nullptr, 0, 0, ResolveEstablishContextGeid, {} },
    { "offline.loading_screen_flag",               nullptr, 0, 0, ResolveLoadingScreenFlag, {} },
    { "offline.get_client_actor_handle",           nullptr, 0, 0, ResolveGetClientActorHandle, {} },
    { "offline.grant_player_owned_tokens",         nullptr, 0, 0, ResolveGrantPlayerOwnedTokens, {} },
    { "offline.change_server_shard_persisted",     nullptr, 0, 0, ResolveChangeServerShardPersisted, { "asop.shard_persisted" } },
    { "offline.player_session_init",               nullptr, 0, 0, ResolvePlayerSessionInit, {} },
    { "offline.player_account_ctor",               nullptr, 0, 0, ResolvePlayerAccountCtor, {} },
    { "offline.player_account_dtor",               nullptr, 0, 0, ResolvePlayerAccountDtor, {} },
    { "offline.entity_graph_db_getter",            nullptr, 0, 0, ResolveEntityGraphDbGetter, {} },
    { "offline.freeform_var_getter",               nullptr, 0, 0, ResolveFreeformVarGetter, { "offline.entity_graph_db_getter" } },
    { "offline.is_online_flag",             nullptr, 0, 0, ResolveIsOnlineFlag, { "asop.shard_persisted" } },
    { "offline.megamap_tolower_call",       nullptr, 0, 0, ResolveMegamapCall, {} },
    { "offline.boot_frontend_request",      nullptr, 0, 0, ResolveBootFrontend, {} },
    { "offline.str_pu",                     nullptr, 0, 0, ResolveString<kPu>, {} },
    { "offline.str_sc_default",             nullptr, 0, 0, ResolveString<kScDefault>, {} },
    { "offline.str_megamap_pu_all",         nullptr, 0, 0, ResolveString<kMegaMapAll>, {} },
    SCO_DB(1), SCO_DB(2),
    { "offline.str_user",                   nullptr, 0, 0, ResolveString<kUser>, {} },
    { "offline.asop_gate_open",             nullptr, 0, 0, ResolveFn<kAsopGateOpen>, { "asop.shard_persisted" } },
    { "offline.asop_gate_validation",       nullptr, 0, 0, ResolveFn<kAsopGateValidation>, { "asop.shard_persisted" } },
    { "offline.restricted_area_impound",    nullptr, 0, 0, ResolveFn<kImpound>, {} },
    { "offline.use_service_default",        nullptr, 0, 0, ResolveCvarDefault<kUseService>, {} },
    { "offline.use_online_mission_service_default", nullptr, 0, 0, ResolveCvarDefault<kUseOnlineMissions>, {} },
    SCO_SG(1),  SCO_SG(2),  SCO_SG(3),  SCO_SG(4),  SCO_SG(5),  SCO_SG(6),  SCO_SG(7),  SCO_SG(8),
    SCO_SG(9),  SCO_SG(10), SCO_SG(11), SCO_SG(12), SCO_SG(13), SCO_SG(14), SCO_SG(15), SCO_SG(16),
    SCO_SG(17), SCO_SG(18), SCO_SG(19), SCO_SG(20), SCO_SG(21), SCO_SG(22), SCO_SG(23), SCO_SG(24),
    SCO_SG(25),
    { "offline.services_env",               nullptr, 0, 0, ResolveRip<kServicesEnv>, { "offline.social_group.1" } },
    { "offline.service_stream.presence",    nullptr, 0, 0, ResolveServiceStream<kPresence, 1, 1>, {} },
    { "offline.service_stream.analytics",   nullptr, 0, 0, ResolveServiceStream<kAnalytics, 1, 1>, {} },
    { "offline.service_stream.trace",       nullptr, 0, 0, ResolveServiceStream<kTrace, 1, 1>, {} },
    { "offline.service_stream.echo.1",      nullptr, 0, 0, ResolveServiceStream<kEcho, 1, kEchoStreams>, {} },
    { "offline.service_stream.echo.2",      nullptr, 0, 0, ResolveServiceStream<kEcho, 2, kEchoStreams>, {} },
    { "offline.remote_console_bind",        nullptr, 0, 0, ResolveRemoteConsoleBind, {} },
    { "offline.profiler_listen_branch",
      "73 ?? 0F 1F 40 00 0F 1F 84 00 00 00 00 00 48 8B BD ?? ?? ?? ?? 0F B7 CE 66 44 89 67 10 44 89 7F 14 FF 15", 0, 0, nullptr, {} },
    // hooks.cpp
    { "inventory.validate_filter",
      "48 89 5C 24 18 48 89 74 24 20 57 48 83 EC 20 49 89 50 28 49 8B F8 41 8B 41 1C 48 8B DA", 0, 0, nullptr, {} },
    { "inventory.validate_projection",
      "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 56 48 83 EC 20 48 8D 05 ?? ?? ?? ?? 49 8B F0", 0, 0, nullptr, {} },
    { "elevator.instance_group_query",      nullptr, 0, 0, ResolveFn<kInstanceGroupQuery>, {} },
    { "elevator.services_manager",          nullptr, 0, 0, ResolveRip<kServicesManager>, { "elevator.instance_group_query" } },
    { "fleet.entitlements_result",          nullptr, 0, 0, ResolveEntitlementsResult,      {} },
    { "fleet.entitlements_array",           nullptr, 0, 0, ResolveFn<kEntitlementsArray>,  {} },
    { "fleet.takeoff_command",              nullptr, 0, 0, ResolveTakeoffCommand, {} },
    { "fleet.string_ctor",                  nullptr, 0, 0, ResolveRip<kStringCtor>, { "fleet.takeoff_command" } },
    { "fleet.string_dtor",                  nullptr, 0, 0, ResolveRip<kStringDtor>, { "fleet.takeoff_command" } },
    { "fleet.request_taking_off",           nullptr, 0, 0, ResolveRip<kRequestTakingOff>, { "fleet.takeoff_command" } },
    // dllmain.cpp
    { "system.quit_fast_shutdown",          nullptr, 0, 0, ResolveQuitFastShutdown, { "system.quit" } },
};
extern const size_t kOfflineSignatureCount = std::size(kOfflineSignatures);

#undef SCO_HS
#undef SCO_DB
#undef SCO_SG

}  // namespace sco::game
