#pragma once
// Addresses behind offline ship terminals (ASOP), ship lifts, personal hangars and ATC. Resolved by
// a host registry's Resolve(); the rows are in src/game/asop_sigs.cpp (terminal, list, deliver, retrieve,
// insurance), src/game/atc_sigs.cpp (ATC data manager) and src/game/hangar_sigs.cpp (hangar
// instances, ship lifts, landing areas). docs/game/asop.md lists every row with its pattern source,
// its checks and the root-cause labels (rc1..rc22) it serves.
//
// Rows are grouped into capabilities: a feature asks for its capability's rows with
// sco::caps::SetFromSignatures(c.name, c.rows, c.count) and runs only when that is ready, so one
// broken group disables one feature. A row may be in several groups.
//
// Resolve before patching or hooking: the rows match the game's original bytes (a 5-byte hook
// jmp over a prologue, or the OnRequestOpen patch at +0x95E, makes a later resolution fail them).
#include <cstddef>
#include <cstdint>

namespace sco::game::asop {

struct Capability {
    const char*        name;    // "asop.terminal"
    const char* const* rows;    // signature ids, all registered by RegisterGameSignatures(registry)
    size_t             count;
    const char*        causes;  // root-cause labels it addresses, "rc1" / "rc7-rc11"
};

// Every ASOP / hangar / ATC capability, in a fixed order.
const Capability* Capabilities(size_t& count);

// Values the rows pin with byte checks: when the row is OK the game uses exactly these.
constexpr uint32_t kOpenAtcReload       = 0x6C7;   // OnRequestOpen: mov rdi, [rbp-0x80] (asop.on_request_open)
constexpr uint32_t kOpenPatchSite       = 0xA15;   // OnRequestOpen: server half's jmp (E9 rel32) ...
constexpr uint32_t kOpenExit            = 0xEA6;   //   ... to the function's exit
constexpr uint32_t kOpenClientHalf      = 0xA1A;   // OnRequestOpen: client half, cmp byte [client gate], 0
constexpr uint32_t kOpenClientMgrLoad   = 0xAC9;   // OnRequestOpen: mov rcx, [g_clientMgr]
constexpr uint32_t kOpenClientActorCall = 0xAD0;   // OnRequestOpen: call GetClientActorPtr (lea rbx, [rcx+disp32] at +0x06)
constexpr uint32_t kCallerLookupSlot    = 0xB8;    // pGame vtable: remote-method caller lookup (asop.rm_request_deliver +0x4C)
constexpr uint32_t kInventoryConfigSlot = 0x1D8;   // pGame vtable: inventory configuration object (+0xF6)
constexpr uint32_t kInventoryLookupSlot = 0x08;    // its GetPersonalLocationInventoryConfiguration (+0x119)
constexpr uint32_t kInventoryResultOk   = 0x50;    // result buffer [rbp+0x110], success byte [rbp+0x160] (+0x103, +0x123)
constexpr uint32_t kKioskUser           = 0xA38;   // kiosk: current user entity handle (asop.on_request_open +0xFC)
constexpr uint32_t kKioskAtc            = 0xA68;   // kiosk: ATC entity id (asop.request_vehicle +0x2F, asop.on_request_open +0x263)
constexpr uint32_t kKioskLocation       = 0xA58;   // kiosk: location id written by the server half (asop.on_request_open +0xA0F)
constexpr uint32_t kKioskRetrieving     = 0xA98;   // kiosk: vehicle being retrieved (asop.request_vehicle +0x12F, +0x1A4, +0x5E6)
constexpr uint32_t kInsuranceRequestTimeout = 0x48; // SInsuranceComponentConfig: the request timeout that gates Deliver -> retrievable, int32 seconds, default 120 (insurance.update_pending_requests +0x239 reads it; this is the pre-PTU-5.0 kInsuranceTimeout)
constexpr uint32_t kInsuranceTimeout    = 0x70;    // SInsuranceComponentConfig: a second request timeout, int32 seconds, default 60 (insurance.update_pending_requests +0x7D) - NOT the one that gates Deliver -> retrievable
constexpr uint32_t kDeferredUnstow      = 0x348;   // landing area component: deferred unstow vehicle id (landing.unstow_success +0x119)
constexpr uint32_t kLiftSendEventSlot   = 0x398;   // entity system vtable: send a component event (lift.close_request +0x132)

}  // namespace sco::game::asop
