// Signature rows for the ship terminal (ASOP): open, list, deliver, retrieve, the insurance claim
// timeout and the log-only probes. Patterns and in-function guards are Appendix B of the research
// doc "Offline ship terminals (ASOP), ship lifts, personal hangars and ATC" (build 4.10.196.36804),
// byte for byte; checks marked "added" are not in the doc and were read from that build.
// The capability table for all ASOP / hangar / ATC rows is at the end of this file.
#include "sco/game/asop.h"
#include "sco/scan.h"
#include "sco/signatures.h"
#include "sig_rows.h"
#include <iterator>

namespace sco::game {

namespace {

using rows::Check;
using rows::FnSpec;
using rows::ResolveFn;
using rows::ResolveRip;
using rows::RipSpec;

// ---- terminal open (rc1) -----------------------------------------------------------------------

const char* OpenExtra(const Image& img, const uint8_t* f, const SigResolveContext&) {
    // The server half's jmp at +0x95E must land on the exit at +0xDC0.
    const uint8_t* jump = rows::TextAt(img, f, asop::kOpenPatchSite, 5);
    const uint8_t* exit = rows::TextAt(img, f, asop::kOpenExit, 1);
    if (!jump) return "jmp at +0x95e outside .text";
    if (!exit) return "exit at +0xdc0 outside .text";
    if (rows::CheckedRip(img, jump, 1, 5) != exit)
        return "jmp at +0x95e doesn't reach +0xdc0";
    return nullptr;
}

constexpr Check kOpenChecks[] = {
    { 0x024, "38 1D ?? ?? ?? ??",     "layout changed at +0x024" },   // cmp [IsShardPersisted], bl
    { 0x17C, "48 89 86 38 0A 00 00",  "layout changed at +0x17c" },   // added: mov [rsi+0xA38], rax (kiosk user handle)
    { 0x263, "48 8B 9E 68 0A 00 00",  "layout changed at +0x263" },   // added: mov rbx, [rsi+0xA68] (kiosk ATC id)
    { 0x6C7, "48 8B 7D 80",           "layout changed at +0x6c7" },   // mov rdi, [rbp-0x80] (ATC handle)
    { 0xA0F, "89 BE 58 0A 00 00",     "layout changed at +0xa0f" },   // added: mov [rsi+0xA58], edi (location id)
    { 0xA15, "E9 ?? ?? ?? ??",        "layout changed at +0xa15" },   // patch site
    { 0xA1A, "80 3D ?? ?? ?? ?? 00",  "layout changed at +0xa1a" },   // client half: cmp byte [client gate], 0
    { 0xAC9, "48 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ??", "layout changed at +0xac9" }, // client actor lookup
};
constexpr FnSpec kOpen{ "48 89 54 24 10 55 53 56 57 41 55 41 56 48 8D 6C 24 88",
                        kOpenChecks, std::size(kOpenChecks), OpenExtra };

constexpr RipSpec kShardPersisted{ "asop.on_request_open", 0x024, 2, 6 };
constexpr RipSpec kClientGate{ "asop.on_request_open", 0xA1A, 2, 7 };

// Shard gate, site 1: the pattern starts inside OnRequestOpen, at +0x1E.
const char* GateOpenExtra(const Image& img, const uint8_t* at, const SigResolveContext& ctx) {
    const uint8_t* gate = rows::TextAt(img, ctx.Sig("asop.on_request_open"), 0x1E, 1);
    return gate && at == gate ? nullptr : "not at asop.on_request_open+0x1e";
}
constexpr FnSpec kGateOpen{ "89 9D C0 00 00 00 38 1D ?? ?? ?? ?? 0F 85 ?? ?? ?? ?? 48 8B 51 08 48 8D 8D C0 00 00 00 E8",
                            nullptr, 0, GateOpenExtra };

// Shard gate, site 2: inside the remote-method validation that the Deliver handler calls at +0xC3.
const char* GateValidationExtra(const Image& img, const uint8_t* at, const SigResolveContext& ctx) {
    if (!rows::InText(img, at, 1)) return "gate outside .text";
    if (!rows::InImage(img, img.base, img.size) ||
        !rows::InImage(img, img.pdata.base, img.pdata.size)) return "invalid .pdata/image";
    const uint8_t* fn = FunctionStart(img, at);
    if (!fn) return "no .pdata entry for the gate's function";
    if (!rows::InText(img, fn, 1)) return "gate function outside .text";
    return fn == ctx.Sig("asop.validate_caller") ? nullptr : "not in asop.validate_caller";
}
constexpr FnSpec kGateValidation{ "80 3D ?? ?? ?? ?? 00 75 ?? 48 8D 45 80 C7 45 80 E6 00 00 00 48 89 45 90 4C 8D 0D",
                                  nullptr, 0, GateValidationExtra };

// ---- list (rc4, rc15) --------------------------------------------------------------------------

constexpr Check kFetchVehiclesChecks[] = {
    { 0x057, "4C 8D 05 ?? ?? ?? ??", "layout changed at +0x057" },   // lea r8, ["OnRequestFetchVehicles"]
};
constexpr FnSpec kFetchVehicles{ "48 89 54 24 10 48 89 4C 24 08 55 53 57 41 55 41 56 48 8D AC 24 F0 FA FF FF 48 81 EC 10 06 00 00",
                                 kFetchVehiclesChecks, std::size(kFetchVehiclesChecks), nullptr };
constexpr FnSpec kSetDataList{ "48 89 5C 24 10 48 89 6C 24 18 48 89 74 24 20 57 41 56 41 57 48 83 EC 50 48 8B F2 4C 8B F1",
                               nullptr, 0, nullptr };
constexpr FnSpec kSetDeliveredOrClaimed{
    "48 89 5C 24 18 4C 89 4C 24 20 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 00 FD FF FF 48 81 EC", nullptr, 0, nullptr };
constexpr FnSpec kSetRetrieved{
    "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 41 54 41 55 41 56 41 57 48 8D AC 24 50 FE FF FF 48 81 EC B0 02 00 00 48 8D 05 ?? ?? ?? ??",
    nullptr, 0, nullptr };
constexpr FnSpec kSetSpawned{
    "48 89 5C 24 18 48 89 54 24 10 55 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 D9 48 81 EC 00 01 00 00 48 8D 05 ?? ?? ?? ??",
    nullptr, 0, nullptr };

// ---- deliver and caller lookup (rc2, rc3) ------------------------------------------------------

constexpr Check kDeliverChecks[] = {
    { 0x055, "48 8B 0D ?? ?? ?? ??",       "layout changed at +0x055" },   // mov rcx, [pGame]
    { 0x06C, "48 8B 01 FF 90 B8 00 00 00", "layout changed at +0x06c" },   // call [rax+0xB8]: caller lookup
    { 0x0EF, "E8 ?? ?? ?? ??",             "layout changed at +0x0ef" },   // call remote-method validation
    { 0x116, "FF 90 D8 01 00 00",          "layout changed at +0x116" },   // pGame->vfunc[0x1D8]
    { 0x123, "48 8D 95 10 01 00 00",       "layout changed at +0x123" },   // result buffer
    { 0x131, "C6 44 24 20 ??",             "layout changed at +0x131" },   // inventory kind immediate at +0x135
    { 0x139, "4C 8B 51 08",                "layout changed at +0x139" },   // vfunc 0x08
    { 0x143, "80 BD 60 01 00 00 00",       "layout changed at +0x143" },   // success byte at result +0x50
};
constexpr FnSpec kDeliver{ "48 89 5C 24 08 4C 89 4C 24 20 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 50 FB FF FF 48 81 EC B0 05 00 00",
                           kDeliverChecks, std::size(kDeliverChecks), nullptr };
constexpr RipSpec kGame{ "asop.rm_request_deliver", 0x055, 3, 7 };
constexpr RipSpec kValidateCaller{ "asop.rm_request_deliver", 0x0EF, 1, 5 };

// The inventory kind is an imm8 the feature reads from the game: the row is its address.
SigResult ResolveInventoryKind(const Image& img, const SigResolveContext& ctx) {
    uint8_t* d = ctx.Sig("asop.rm_request_deliver");
    if (!d) return SigFail("source row missing");
    const uint8_t* kind = rows::TextAt(img, d, 0x135, 1);
    return kind ? SigOk(kind) : SigFail("inventory kind outside .text");
}

constexpr FnSpec kDeliverSecond{ "4C 89 4C 24 20 55 53 56 41 54 41 55 48 8D AC 24 90 FB FF FF 48 81 EC 70 05 00 00",
                                 nullptr, 0, nullptr };

// Fleet manager retrieve: only read for the ATC component getter called at +0xDD.
constexpr Check kFleetRetrieveChecks[] = {
    { 0x0C7, "49 8B 95 68 0A 00 00", "layout changed at +0x0c7" },   // mov rdx, [r13+0xA68]
    { 0x0DD, "E8 ?? ?? ?? ??",       "layout changed at +0x0dd" },   // call GetATCComponent
};
constexpr FnSpec kFleetRetrieve{
    "48 89 54 24 10 55 53 41 55 41 57 48 8D AC 24 18 FE FF FF 48 81 EC F8 02 00 00 4C 8B FA 4C 8B E9",
    kFleetRetrieveChecks, std::size(kFleetRetrieveChecks), nullptr };
constexpr RipSpec kAtcGetComponent{ "asop.fleet_retrieve", 0x0DD, 1, 5 };

// ---- retrieve (rc17) ---------------------------------------------------------------------------

constexpr Check kRequestVehicleChecks[] = {
    { 0x12C, "4D 8B 87 98 0A 00 00", "layout changed at +0x12c" },   // mov r8, [r15+0xA98]
    { 0x213, "49 8B 87 98 0A 00 00", "layout changed at +0x213" },   // mov rax, [r15+0xA98]
    { 0x643, "49 89 BF 98 0A 00 00", "layout changed at +0x643" },   // mov [r15+0xA98], rdi
};
constexpr FnSpec kRequestVehicle{ "48 89 5C 24 10 55 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 D0 48 81 EC 30 01 00 00 4C 8B F9 48 8B FA 33 F6 4D 8B E0 89 75 70 48 8B 0D ?? ?? ?? ?? 49 8B 97 68 0A 00 00",
                                  kRequestVehicleChecks, std::size(kRequestVehicleChecks), nullptr };

// ---- claim timeout (rc5) -----------------------------------------------------------------------

constexpr Check kPendingChecks[] = {
    { 0x098, "48 8B 0D ?? ?? ?? ??", "layout changed at +0x098" },   // mov rcx, [config manager]
    { 0x0A6, "E8 ?? ?? ?? ??",       "layout changed at +0x0a6" },   // call GetConfig<SInsuranceComponentConfig>
    { 0x0BB, "44 8B 70 48",          "layout changed at +0x0bb" },   // mov r14d, [rax+0x48] (kInsuranceRequestTimeout)
    { 0x0BF, "8B 40 70",             "layout changed at +0x0bf" },   // mov eax, [rax+0x70] (kInsuranceTimeout)
    { 0x251, "E8 ?? ?? ?? ??",       "layout changed at +0x251" },   // second GetConfig<SInsuranceComponentConfig> call
};
constexpr FnSpec kPending{ "48 8B C4 48 89 58 08 55 56 57 41 54 41 55 41 56 41 57 48 8D A8 58 FA FF FF 48 81 EC 70 06 00 00", kPendingChecks, std::size(kPendingChecks), nullptr };
SigResult ResolveInsuranceConfig(const Image& img, const SigResolveContext& ctx) {
    const uint8_t* fn = ctx.Sig("insurance.update_pending_requests");
    if (!fn) return SigFail("source row missing");
    const uint8_t* call = rows::TextAt(img, fn, 0x0A6, 5);
    if (!call || call[0] != 0xE8) return SigFail("GetConfig call missing at +0x0a6");
    const uint8_t* getter = rows::CheckedRip(img, call, 1, 5);
    const uint8_t* load = rows::TextAt(img, getter, 0x004, 7);
    if (!load || !BytesMatch(load, "48 8B 05 ?? ?? ?? ??")) return SigFail("cached config load missing in GetConfig");
    const uint8_t* target = rows::CheckedRip(img, load, 3, 7);
    return rows::InImage(img, target, sizeof(uintptr_t)) ? SigOk(target) : SigFail("cached config outside image");
}

// ---- probes (log only, section 14) -------------------------------------------------------------

constexpr Check kSubscribeChecks[] = {
    { 0x083, "8B 05 ?? ?? ?? ??", "layout changed at +0x083" },   // mov eax, [fetch event id]
};
constexpr FnSpec kSubscribe{ "40 55 53 56 57 41 57 48 8B EC 48 83 EC 70 48 8B F1 48 81 C1 C0 01 00 00",
                             kSubscribeChecks, std::size(kSubscribeChecks), nullptr };
constexpr RipSpec kFetchEventId{ "asop.provider_subscribe", 0x083, 2, 6 };
constexpr FnSpec kFetchSender{
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 60 8B 1D ?? ?? ?? ?? 48 8D 79 08 48 8B F2 85 DB 75 1B 41 B8 66 01 00 00",
    nullptr, 0, nullptr };
constexpr FnSpec kContextSender{ "40 55 41 56 41 57 48 8B EC 48 83 EC 70 4C 8B F2 4C 8B F9", nullptr, 0, nullptr };
constexpr FnSpec kMobiglasSender{ "48 89 5C 24 20 56 57 41 57 48 83 EC 60 48 8B F1", nullptr, 0, nullptr };
constexpr FnSpec kInteractionTrigger{ "40 55 41 55 41 57 48 8D 6C 24 A0 48 81 EC 60 01 00 00 4C 8B 81 D8 00 00 00",
                                      nullptr, 0, nullptr };
constexpr FnSpec kSetStored{ "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 41 54 41 55 41 56 41 57 48 8D 6C 24 D1 48 81 EC A0 00 00 00 48 8D 05 ?? ?? ?? ?? 4D 8B E9 48 89 45 5F 48 8D 99 88 00 00 00", nullptr, 0, nullptr };

// Landed-vehicle (stow-context) machinery of the ASOP list builder, 5.0.204:
// the getter fills the builder's location-inventory vector (empty offline -> no entry ever
// carries stow state -> rows stay "Awaiting Delivery"), the dtor frees it. Both are hooked by
// the mod to inject fabricated 0x28-B records for stored ships (stow injection, playtest 10).
constexpr FnSpec kLocInvGetter{ "4C 89 44 24 18 55 53 57 41 54 41 55 41 56 48 8D 6C 24 D1 48 81 EC B8 00 00 00 80 3A 01", nullptr, 0, nullptr };
constexpr FnSpec kLocInvDtor{ "40 53 48 83 EC 30 48 8B D9 48 8B 09 48 85 C9 74 5D 48 8B 53 10 48 B8 67 66 66 66 66 66 66 66 48 2B D1 48 F7 EA 48 C1 FA 04 48 8B C2 48 C1 E8 3F 48 03 D0 48 8D 14 92 48 C1 E2 03 48 81 FA 00 10 00 00 72 18 48 8B 41 F8 48 83 C2 27 48 2B C8 48 83 E9 08 48 83 F9 1F 77 1B 48 8B C8 E8 BF B1 37", nullptr, 0, nullptr };

}  // namespace

extern const SigDef kAsopSignatures[] = {
    // terminal open
    { "asop.on_request_open",         nullptr, 0, 0, ResolveFn<kOpen>,                  {} },
    { "asop.shard_persisted",         nullptr, 0, 0, ResolveRip<kShardPersisted>,       { "asop.on_request_open" } },
    { "asop.client_gate",             nullptr, 0, 0, ResolveRip<kClientGate>,           { "asop.on_request_open" } },
    { "asop.shard_gate_open",         nullptr, 0, 0, ResolveFn<kGateOpen>,              { "asop.on_request_open" } },
    { "asop.shard_gate_validation",   nullptr, 0, 0, ResolveFn<kGateValidation>,        { "asop.validate_caller" } },
    // list
    { "asop.fetch_vehicles",          nullptr, 0, 0, ResolveFn<kFetchVehicles>,         {} },
    { "asop.set_vehicle_data_list",   nullptr, 0, 0, ResolveFn<kSetDataList>,           {} },
    { "asop.set_delivered_or_claimed",nullptr, 0, 0, ResolveFn<kSetDeliveredOrClaimed>, {} },
    { "asop.set_retrieved",           nullptr, 0, 0, ResolveFn<kSetRetrieved>,          {} },
    { "asop.set_spawned",             nullptr, 0, 0, ResolveFn<kSetSpawned>,            {} },
    // deliver, caller lookup
    { "asop.rm_request_deliver",      nullptr, 0, 0, ResolveFn<kDeliver>,               {} },
    { "asop.game",                    nullptr, 0, 0, ResolveRip<kGame>,                 { "asop.rm_request_deliver" } },
    { "asop.validate_caller",         nullptr, 0, 0, ResolveRip<kValidateCaller>,       { "asop.rm_request_deliver" } },
    { "asop.inventory_kind",          nullptr, 0, 0, ResolveInventoryKind,              { "asop.rm_request_deliver" } },
    { "asop.rm_request_deliver_2",    nullptr, 0, 0, ResolveFn<kDeliverSecond>,         {} },
    { "asop.fleet_retrieve",          nullptr, 0, 0, ResolveFn<kFleetRetrieve>,         {} },
    { "atc.get_component",            nullptr, 0, 0, ResolveRip<kAtcGetComponent>,      { "asop.fleet_retrieve" } },
    // retrieve
    { "asop.request_vehicle",         nullptr, 0, 0, ResolveFn<kRequestVehicle>,        {} },
    // claim timeout
    { "insurance.update_pending_requests", nullptr, 0, 0, ResolveFn<kPending>,          {} },
    { "insurance.config",             nullptr, 0, 0, ResolveInsuranceConfig,            { "insurance.update_pending_requests" } },
    // probes
    { "asop.provider_subscribe",      nullptr, 0, 0, ResolveFn<kSubscribe>,             {} },
    { "asop.fetch_event_id",          nullptr, 0, 0, ResolveRip<kFetchEventId>,         { "asop.provider_subscribe" } },
    { "asop.fetch_sender",            nullptr, 0, 0, ResolveFn<kFetchSender>,           {} },
    { "asop.context_sender",          nullptr, 0, 0, ResolveFn<kContextSender>,         {} },
    { "asop.mobiglas_sender",         nullptr, 0, 0, ResolveFn<kMobiglasSender>,        {} },
    { "asop.interaction_trigger",     nullptr, 0, 0, ResolveFn<kInteractionTrigger>,    {} },
    { "asop.set_stored",              nullptr, 0, 0, ResolveFn<kSetStored>,             {} },
    { "asop.locinv_getter",           nullptr, 0, 0, ResolveFn<kLocInvGetter>,          {} },
    { "asop.locinv_dtor",             nullptr, 0, 0, ResolveFn<kLocInvDtor>,            {} },
};
extern const size_t kAsopSignatureCount = sizeof(kAsopSignatures) / sizeof(kAsopSignatures[0]);

namespace asop {

namespace {

constexpr const char* kTerminal[] = {
    "asop.on_request_open", "asop.client_gate", "asop.shard_gate_open", "asop.shard_gate_validation",
    "asop.validate_caller",
};
constexpr const char* kCaller[] = { "asop.rm_request_deliver", "asop.game" };
constexpr const char* kList[] = {
    "asop.fetch_vehicles", "asop.set_vehicle_data_list", "asop.set_delivered_or_claimed", "asop.set_retrieved",
    "asop.set_spawned",
};
constexpr const char* kDeliverRows[] = {
    "asop.rm_request_deliver", "asop.rm_request_deliver_2", "asop.game", "asop.inventory_kind", "atc.store_vehicle",
    "atc.vehicle_owner", "asop.fleet_retrieve", "atc.get_component",
};
constexpr const char* kClaimTimeout[] = { "insurance.update_pending_requests", "insurance.config", "asop.fetch_vehicles" };
constexpr const char* kRetrieve[] = {
    "asop.request_vehicle", "atc.process_request", "atc.queue_spawn_ship", "atc.request_cancel",
    "atc.on_vehicle_spawn_cancelled", "asop.fleet_retrieve", "atc.get_component", "landing.unstow_result", "landing.unstow_success",
    "respawn.on_vehicle_spawned", "asop.set_retrieved", "asop.set_spawned", "asop.set_delivered_or_claimed",
};
constexpr const char* kLift[] = {
    "lift.spawn_on_platform", "lift.close_request", "lift.open_request", "lift.manager_close_handler",
};
constexpr const char* kStore[] = {
    "atc.store_token_lambda", "atc.store_vehicle", "atc.vehicle_owner", "asop.fleet_retrieve", "atc.get_component",
    "lift.close_request", "lift.open_request", "lift.manager_close_handler",
};
constexpr const char* kInstance[] = {
    "hangar.services_hub_user", "hangar.services_hub", "hangar.request_instance", "hangar.iim_find_hangars",
    "hangar.iim_unstow_hangar", "hangar.iim_creation_batch", "hangar.entity_system", "hangar.iim_type_id",
    "hangar.request_permissions", "hangar.queue_instance", "hangar.teardown_conditions_met",
    "hangar.bubble_update_instance", "hangar.bubble_map_find",
};
constexpr const char* kTokens[] = { "atc.change_token_state", "atc.clear_token", "landing.on_reserving_entity_changed" };
constexpr const char* kDiagnostics[] = {
    "asop.shard_persisted", "asop.provider_subscribe", "asop.fetch_event_id", "asop.fetch_sender",
    "asop.context_sender", "asop.mobiglas_sender", "asop.interaction_trigger", "asop.set_stored",
    "atc.request_taking_off", "atc.rm_request_permission", "atc.on_permission_requested", "atc.notify_player",
    "atc.rm_multicast_notify_player", "hangar.permissions_continuation",
};

constexpr Capability kCaps[] = {
    { "asop.terminal",     kTerminal,     std::size(kTerminal),     "rc1" },
    { "asop.caller",       kCaller,       std::size(kCaller),       "rc2" },
    { "asop.list",         kList,         std::size(kList),         "rc4" },
    { "asop.deliver",      kDeliverRows,  std::size(kDeliverRows),  "rc3" },
    { "asop.claim_timeout",kClaimTimeout, std::size(kClaimTimeout), "rc5" },
    { "asop.retrieve",     kRetrieve,     std::size(kRetrieve),     "rc6 rc12 rc14-rc18" },
    { "hangar.lift",       kLift,         std::size(kLift),         "rc13" },
    { "atc.store",         kStore,        std::size(kStore),        "rc19" },
    { "hangar.instance",   kInstance,     std::size(kInstance),     "rc7-rc11" },
    { "atc.tokens",        kTokens,       std::size(kTokens),       "rc20-rc22" },
    { "asop.diagnostics",  kDiagnostics,  std::size(kDiagnostics),  "-" },
};

}  // namespace

const Capability* Capabilities(size_t& count) {
    count = std::size(kCaps);
    return kCaps;
}

}  // namespace asop

}  // namespace sco::game
