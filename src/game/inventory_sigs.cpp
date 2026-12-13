// Signature rows for game.inventory (F-4.10.197.2878-011..-016): the functions the item-port
// adapter reads through, so a game build that moves or reshapes one fails here and not in a plugin.
//
// inventory.get_item_ports, inventory.port_is_valid, inventory.port_item_handle,
// inventory.handle_valid, inventory.unequip_item: each a unique prologue in .text. The adapter
// never calls get_item_ports (it reads the container's port vector itself); the row is the
// receiver check: the container's vtable entry must be this function.
// inventory.port_get_item, inventory.port_get_container: three sibling accessors share one
// prologue (the pattern matches all three); they differ in the component label each loads, so the
// resolver keeps the one that loads the wanted label and fails unless that is exactly one.
// inventory.container_type_id: the game caches the item-port container's component type id in a u16
// (0xFFFF = not registered yet). The row is that cache, read from inside inventory.unequip_item
// and accepted only when the same code loads the "IItemPortContainer" label to register it.
// inventory.item_type_names: the game's item type id -> name function, a bounded jump table (the
// shape of actor.stat_names). The row follows the table for every entry in inventory_map.h and
// checks the case still loads the expected name, so a reordered item type enum fails here and the
// capability stays off.
#include "inventory_map.h"
#include "sig_rows.h"
#include "sco/scan.h"
#include "sco/signatures.h"
#include <cstring>
#include <iterator>

namespace sco::game {
namespace {


constexpr const char* kGetItemPorts =
    "48 89 6C 24 20 56 57 41 54 41 55 41 57 48 83 EC 20 4C 8B 91 98 00 00 00 45 33 ED 48 8B 81 A0 00 00 00 45 0F B6 F9 49 2B C2";
constexpr const char* kPortIsValid =
    "48 89 5C 24 18 48 89 74 24 20 57 48 83 EC 30 48 8D 05 ?? ?? ?? ?? 48 8B F1 48 89 44 24 40 48 8D 99 F0 04 00 00 E8 ?? ?? ?? ?? 8B 78 18";
constexpr const char* kPortItemHandle =
    "48 89 5C 24 10 48 89 6C 24 18 48 89 74 24 20 57 48 83 EC 30 48 8D 05 ?? ?? ?? ?? 48 8B FA 48 89 44 24 40 48 8D 99 F0 04 00 00 48 8B E9 E8";
constexpr const char* kHandleValid =
    "48 89 74 24 10 48 89 7C 24 18 41 56 48 83 EC 20 48 8B 39 4C 8B F1 48 85 FF 0F 84 ?? ?? ?? ?? 48 89 5C 24 30 48 B8 FF FF FF FF FF FF 00 00";
constexpr const char* kUnequipItem =
    "48 89 5C 24 20 55 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 D9 48 81 EC C0 00 00 00 48 83 7A 58 00 4C 8B EA 4C 8B F9 75 0C 48 8D 0D";

// The three sibling port accessors (each takes the port's lock, then asks the attached entity for
// one component by label). rel32 operands wild.
constexpr const char* kPortAccessor =
    "40 53 56 57 48 83 EC 30 48 8D 05 ?? ?? ?? ?? 48 8B F1 48 89 44 24 50 48 8D 99 F0 04 00 00 E8 ?? ?? ?? ?? 8B 78 18 83 FF FF 75 0C "
    "48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 39 7B 18";
constexpr size_t kAccessorScan = 0x100;   // how far into an accessor its label load is looked for

bool InImage(const Image& img, const uint8_t* p, size_t n) {
    return rows::InImage(img, p, n);
}
bool Code(const Image& img, const uint8_t* p, size_t n) {
    return InImage(img, img.text.base, img.text.size) && rows::InText(img, p, n);
}
const uint8_t* Offset(const Image& img, const uint8_t* p, size_t off, size_t n, bool text) {
    if (off > static_cast<size_t>(PTRDIFF_MAX)) return nullptr;
    if (text && !InImage(img, img.text.base, img.text.size)) return nullptr;
    return text ? rows::TextAt(img, p, static_cast<ptrdiff_t>(off), n)
                : rows::ImageAt(img, p, static_cast<ptrdiff_t>(off), n);
}
const uint8_t* Target(const Image& img, const uint8_t* insn) {
    return Code(img, insn, 7) ? rows::CheckedRip(img, insn, 3, 7) : nullptr;
}

bool NameIs(const Image& img, const uint8_t* s, const char* want) {
    const size_t n = strlen(want) + 1;
    return InImage(img, s, n) && memcmp(s, want, n) == 0;
}

// True when [fn, fn + kAccessorScan) holds a RIP-relative lea of the C string label.
bool LoadsLabel(const Image& img, const uint8_t* fn, const char* label) {
    if (!Code(img, fn, kAccessorScan)) return false;
    for (size_t off = 0; off <= kAccessorScan - 7; ++off) {
        const uint8_t* p = rows::TextAt(img, fn, static_cast<ptrdiff_t>(off), 7);
        if ((p[0] != 0x48 && p[0] != 0x4C) || p[1] != 0x8D || (p[2] & 0xC7) != 0x05) continue;
        if (NameIs(img, Target(img, p), label)) return true;
    }
    return false;
}

SigResult ResolvePortAccessor(const Image& img, const char* label) {
    if (!Code(img, img.text.base, img.text.size)) return SigFail("invalid .text range");
    uint8_t* hits[8];
    const int n = FindPattern(img.text, kPortAccessor, hits, 8);
    if (n <= 0) return { SigState::Missing, nullptr, 0, nullptr };
    if (n > 8) return { SigState::Ambiguous, nullptr, n, nullptr };
    uint8_t* found = nullptr;
    for (int i = 0; i < n; ++i) {
        if (!LoadsLabel(img, hits[i], label)) continue;
        if (found) return SigFail("two port accessors load the same component label");
        found = hits[i];
    }
    return found ? SigOk(found) : SigFail("no port accessor loads the component label");
}

SigResult ResolvePortGetItem(const Image& img, const SigResolveContext&) { return ResolvePortAccessor(img, "IAttachableComponent"); }
SigResult ResolvePortGetContainer(const Image& img, const SigResolveContext&) { return ResolvePortAccessor(img, "IItemPortContainer"); }

// Inside the UnequipItem implementation: the registration of the container's component type id.
//   mov ecx,0FFFFh; mov rax,[rbx]; mov rdi,[rax+390h]
//   movzx eax, word ptr [cache]; cmp ax,cx; jne ..; mov rcx,[resolver]; lea r8,[label]
constexpr size_t kUnequipTypeCode = 0x2FE;
constexpr const char* kTypeCode =
    "B9 FF FF 00 00 48 8B 03 48 8B B8 90 03 00 00 0F B7 05 ?? ?? ?? ?? 66 3B C1 75 ?? 48 8B 0D ?? ?? ?? ?? 4C 8D 05 ?? ?? ?? ??";
constexpr size_t kTypeCodeBytes = 0x29;
constexpr size_t kTypeCacheInsn = 0x0F;   // from the check: movzx eax, word ptr [rip+disp32]
constexpr size_t kTypeLabelInsn = 0x22;   // from the check: lea r8, [rip+disp32]
static_assert(inventory_map::kEntityComponentByType == 0x390, "kTypeCode pins this");

SigResult ResolveContainerTypeId(const Image& img, const SigResolveContext& ctx) {
    const uint8_t* impl = ctx.Sig("inventory.unequip_item");
    if (!impl) return SigFail("inventory.unequip_item missing");
    if (!Code(img, impl, 1)) return SigFail("inventory.unequip_item outside .text");
    const uint8_t* code = Offset(img, impl, kUnequipTypeCode, kTypeCodeBytes, true);
    if (!Code(img, code, kTypeCodeBytes) || !BytesMatch(code, kTypeCode)) return SigFail("the container type id registration changed shape");
    if (!NameIs(img, Target(img, code + kTypeLabelInsn), "IItemPortContainer"))
        return SigFail("the type id registration doesn't load the IItemPortContainer label");
    const uint8_t* cache = Target(img, code + kTypeCacheInsn);
    if (!InImage(img, cache, 2)) return SigFail("the type id cache is outside the image");
    return SigOk(cache);
}

// The item type id -> name function: cmp ecx,0C0h; ja <undefined>; movsxd rax,ecx; lea r8,[image base];
// mov ecx,[r8+rax*4+table]; add rcx,r8; jmp rcx; every case lea rax,[name]; ret.
constexpr const char* kNameSwitch =
    "81 F9 C3 00 00 00 0F 87 ?? ?? ?? ?? 48 63 C1 4C 8D 05 ?? ?? ?? ?? 41 8B 8C 80 ?? ?? ?? ?? 49 03 C8 FF E1";
constexpr size_t kBaseLea = 0x0F;
constexpr size_t kTableDisp = 0x1A;
constexpr const char* kNameCase = "48 8D 05 ?? ?? ?? ?? C3";
constexpr uint32_t kNameBound = 0xC4;   // ids 0..0C3h

SigResult ResolveItemTypeNames(const Image& img, const SigResolveContext&) {
    if (!Code(img, img.text.base, img.text.size)) return SigFail("invalid .text range");
    SigResult r = SigPattern(img.text, kNameSwitch);
    if (r.state != SigState::Ok) return r;
    if (!img.base || !img.size) return SigFail("no image base to follow the name table from");
    if (Target(img, Offset(img, r.at, kBaseLea, 7, true)) != img.base) return SigFail("the name function's base lea isn't the image base");
    uint32_t tableRva = 0;
    memcpy(&tableRva, r.at + kTableDisp, sizeof(tableRva));
    const uint8_t* table = Offset(img, img.base, tableRva, 4u * kNameBound, false);
    if (!InImage(img, table, 4u * kNameBound)) return SigFail("the name table is outside the image");
    for (const inventory_map::TypeName& e : inventory_map::kTypeNames) {
        if (e.id >= kNameBound) return SigFail("a checked item type id is outside the name function's bound");
        uint32_t caseRva = 0;
        memcpy(&caseRva, table + 4u * e.id, sizeof(caseRva));
        const uint8_t* c = Offset(img, img.base, caseRva, 8, true);
        if (!Code(img, c, 8) || !BytesMatch(c, kNameCase)) return SigFail("an item type name case changed shape");
        if (!NameIs(img, Target(img, c), e.name)) return SigFail("an item type id no longer has its expected name");
    }
    return r;
}

}  // namespace

extern const SigDef kInventorySignatures[] = {
    { "inventory.get_item_ports",     kGetItemPorts,   0, 0, nullptr, {} },
    { "inventory.port_is_valid",      kPortIsValid,    0, 0, nullptr, {} },
    { "inventory.port_item_handle",   kPortItemHandle, 0, 0, nullptr, {} },
    { "inventory.handle_valid",       kHandleValid,    0, 0, nullptr, {} },
    { "inventory.unequip_item",       kUnequipItem,    0, 0, nullptr, {} },
    { "inventory.port_get_item",      nullptr, 0, 0, ResolvePortGetItem, {} },
    { "inventory.port_get_container", nullptr, 0, 0, ResolvePortGetContainer, {} },
    { "inventory.container_type_id",  nullptr, 0, 0, ResolveContainerTypeId, { "inventory.unequip_item" } },
    { "inventory.item_type_names",    nullptr, 0, 0, ResolveItemTypeNames, {} },
};
extern const size_t kInventorySignatureCount = std::size(kInventorySignatures);

}  // namespace sco::game
