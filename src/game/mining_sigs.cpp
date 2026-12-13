// Signature row for natural mining: CBiomeBuilder::BuildLargeScaleEcoSystem. sc-offline's mining
// module (an earlier build, fixed RVA) hooked this function and ORed 0x8 into the rule flags of
// cells that had only built their physics; the row finds the same function in any build.
//
// The function is found from its profiler label, the "CBiomeBuilder::BuildLargeScaleEcoSystem"
// string the first block loads (lea r8, [label] at +0x9B), then walked back to the start with
// .pdata. The checks pin the ABI and every offset the hook relies on (docs/game/mining.md).
#include "sco/game/mining.h"
#include "sco/scan.h"
#include "sco/signatures.h"
#include "sig_rows.h"
#include <cstring>
#include <iterator>

namespace sco::game {

namespace {

using namespace mining;
using rows::InText;

SigResult Missing()        { return { SigState::Missing, nullptr, 0, nullptr }; }
SigResult Ambiguous(int n) { return { SigState::Ambiguous, nullptr, n, nullptr }; }

constexpr size_t kLabelLea = 0x98;

constexpr rows::Check kCellChecks[] = {
    { 0x000, "44 89 4C 24 20 4C 89 44 24 18 48 89 54 24 10 48 89 4C 24 08", "arguments aren't saved to their home slots at +0x000" },
    { 0x014, "55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 38 FE FF FF 48 81 EC 98 03 00 00", "frame layout changed at +0x014" },      // rbp = rsp - 0x1c8 after 8 pushes: [rbp+0x230] is the 5th argument
    { 0x03E, "4D 8B F8", "the component (r8) isn't kept in r15 at +0x03e" },
    { 0x048, "4C 8B E2", "the cell (rdx) isn't kept in r12 at +0x048" },
    { 0x052, "48 8B F1", "the builder (rcx) isn't kept in rsi at +0x052" },
    { 0x0FA, "44 8B AD 30 02 00 00", "the flags aren't read from the fifth argument at +0x0fa" },
    { 0x12E, "41 8B C5 41 8B CD 83 E0 04 83 E1 08 45 8B F5 89 45 50 41 83 E6 02", "the flag bits aren't split at +0x12e" },              // flags & 4, & 8, & 2
    { 0x154, "8B 46 08 83 F8 01", "the builder type isn't read at +8 at +0x154" },
    { 0x4A3, "84 DB 0F 84 ?? ?? ?? ?? 80 7E 29 00 0F 85", "the builder spawn gate isn't at +0x29 at +0x4a3" },
    { 0x523, "83 7D FC 00 8B 8D 28 02 00 00 74 1D 41 83 BC 24 B8 16 00 00 01 7E 12 83 F9 01 7F 0D C7 45 B8 01 00 00 00 C6 45 85 01",
             "the harvestable LOD / spawn flag branch changed at +0x523" },                                                         // flags & 8, cell+0x16b8 > 1, lod <= 1 -> spawn mode 1
    { 0x993, "48 8D 85 30 02 00 00", "the flags aren't passed on by address at +0x993" },
};
static_assert(kCellBuilderType == 8 && kCellSpawnGate == 0x29 && kCellHarvestLod == 0x16B8 && kRuleSpawnBit == 8,
              "kCellChecks pin these offsets");

SigResult ResolveCell(const Image& img, const SigResolveContext&) {
    if (!rows::InImage(img, img.rdata.base, img.rdata.size))
        return SigFail("invalid .rdata range");
    const uint8_t* label = FindCString(img.rdata, "CBiomeBuilder::BuildLargeScaleEcoSystem");
    if (!label) return SigFail("the BuildLargeScaleEcoSystem label isn't in .rdata");
    // lea r8, [label] is 4C 8D 05: count every one, a second use of the label would be ambiguous.
    if (img.text.size < 7 || !InText(img, img.text.base, img.text.size)) return Missing();
    const size_t last = img.text.size - 7;
    const uint8_t* site = nullptr;
    int n = 0;
    for (size_t off = 0; off <= last; ++off) {
        const auto* p = static_cast<const uint8_t*>(memchr(img.text.base + off, 0x4C, last - off + 1));
        if (!p) break;
        off = static_cast<size_t>(p - img.text.base);
        if (p[1] != 0x8D || p[2] != 0x05 || rows::CheckedRip(img, p, 3, 7) != label) continue;
        if (n++ == 0) site = p;
    }
    if (n == 0) return Missing();
    if (n > 1) return Ambiguous(n);
    if (!rows::InImage(img, img.base, img.size) ||
        !rows::InImage(img, img.pdata.base, img.pdata.size)) return SigFail("invalid .pdata/image");
    const uint8_t* f = FunctionStart(img, site);
    if (!f) return SigFail("no .pdata entry holds the label's function");
    if (site != rows::TextAt(img, f, kLabelLea, 7)) return SigFail("the label isn't loaded at +0x09b");
    for (const auto& c : kCellChecks) {
        const auto* at = c.off <= static_cast<size_t>(PTRDIFF_MAX)
            ? rows::TextAt(img, f, static_cast<ptrdiff_t>(c.off), rows::PatternBytes(c.bytes)) : nullptr;
        if (!at) return SigFail("mining function check outside .text");
        if (!BytesMatch(at, c.bytes)) return SigFail(c.why);
    }
    return SigOk(f);
}

// ---- capabilities ----------------------------------------------------------------------------

constexpr const char* kMiningCell[] = { "mining.cell" };

constexpr Capability kCaps[] = {
    { "game.mining", kMiningCell, std::size(kMiningCell) },
};

}  // namespace

namespace mining {

const Capability* Capabilities(size_t& count) {
    count = std::size(kCaps);
    return kCaps;
}

}  // namespace mining

extern const SigDef kMiningSignatures[] = {
    { "mining.cell", nullptr, 0, 0, ResolveCell, {} },
};
extern const size_t kMiningSignatureCount = std::size(kMiningSignatures);

}  // namespace sco::game
