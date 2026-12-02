#include <algorithm>
#include <iterator>
#include <optional>

#if __has_include("Zydis/Zydis.h")
#include "Zydis/Zydis.h"
#elif __has_include("Zydis.h")
#include "Zydis.h"
#else
#error "Zydis not found"
#endif

#include "safetyhook/allocator.hpp"
#include "safetyhook/common.hpp"
#include "safetyhook/os.hpp"
#include "safetyhook/utility.hpp"

#include "safetyhook/inline_hook.hpp"

namespace safetyhook {

#pragma pack(push, 1)
struct JmpE9 {
    uint8_t opcode{0xE9};
    uint32_t offset{0};
};

#if SAFETYHOOK_ARCH_X86_64
struct JmpFF {
    uint8_t opcode0{0xFF};
    uint8_t opcode1{0x25};
    uint32_t offset{0};
};

struct TrampolineEpilogueE9 {
    JmpE9 jmp_to_original{};
    JmpFF jmp_to_destination{};
    uint64_t destination_address{};
};

struct TrampolineEpilogueFF {
    JmpFF jmp_to_original{};
    uint64_t original_address{};
};
#elif SAFETYHOOK_ARCH_X86_32
struct TrampolineEpilogueE9 {
    JmpE9 jmp_to_original{};
    JmpE9 jmp_to_destination{};
};
#endif
#pragma pack(pop)

#if SAFETYHOOK_ARCH_X86_64
static auto make_jmp_ff(uint8_t* src, uint8_t* dst, uint8_t* data) {
    JmpFF jmp{};

    jmp.offset = static_cast<uint32_t>(data - src - sizeof(jmp));
    store(data, dst);

    return jmp;
}

[[nodiscard]] static std::expected<void, InlineHook::Error> emit_jmp_ff(
    uint8_t* src, uint8_t* dst, uint8_t* data, size_t size = sizeof(JmpFF)) {
    if (size < sizeof(JmpFF)) {
        return std::unexpected{InlineHook::Error::not_enough_space(dst)};
    }

    if (size > sizeof(JmpFF)) {
        std::fill_n(src, size, static_cast<uint8_t>(0x90));
    }

    store(src, make_jmp_ff(src, dst, data));

    return {};
}
#endif

constexpr auto make_jmp_e9(uint8_t* src, uint8_t* dst) {
    JmpE9 jmp{};

    jmp.offset = static_cast<uint32_t>(dst - src - sizeof(jmp));

    return jmp;
}

[[nodiscard]] static std::expected<void, InlineHook::Error> emit_jmp_e9(
    uint8_t* src, uint8_t* dst, size_t size = sizeof(JmpE9)) {
    if (size < sizeof(JmpE9)) {
        return std::unexpected{InlineHook::Error::not_enough_space(dst)};
    }

    if (size > sizeof(JmpE9)) {
        std::fill_n(src, size, static_cast<uint8_t>(0x90));
    }

    store(src, make_jmp_e9(src, dst));

    return {};
}

static bool init_decoder(ZydisDecoder* decoder) {
    ZyanStatus status;

#if SAFETYHOOK_ARCH_X86_64
    status = ZydisDecoderInit(decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
#elif SAFETYHOOK_ARCH_X86_32
    status = ZydisDecoderInit(decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
#endif

    return ZYAN_SUCCESS(status);
}

static bool decode(ZydisDecodedInstruction* ix, uint8_t* ip) {
    ZydisDecoder decoder{};

    if (!init_decoder(&decoder)) {
        return false;
    }

    return ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, nullptr, ip, 15, ix));
}

// Same as above, but also fills `ops` (ZYDIS_MAX_OPERAND_COUNT entries).
static bool decode(ZydisDecodedInstruction* ix, ZydisDecodedOperand* ops, uint8_t* ip) {
    ZydisDecoder decoder{};

    if (!init_decoder(&decoder)) {
        return false;
    }

    return ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, ip, 15, ix, ops));
}

#if SAFETYHOOK_ARCH_X86_32
static std::optional<uint8_t> x86_get_pc_thunk_register(uint8_t* ip, const ZydisDecodedInstruction& ix) {
    if (ix.mnemonic != ZYDIS_MNEMONIC_CALL || ix.raw.imm[0].size != 32) {
        return std::nullopt;
    }

    const auto* thunk_ip = ip + ix.length + static_cast<int32_t>(ix.raw.imm[0].value.s);
    ZydisDecodedInstruction mov_ix{};
    ZydisDecodedInstruction ret_ix{};

    if (!decode(&mov_ix, const_cast<uint8_t*>(thunk_ip)) ||
        !decode(&ret_ix, const_cast<uint8_t*>(thunk_ip + mov_ix.length))) {
        return std::nullopt;
    }

    // GNU i386 PIC thunks have this body: mov r32, [esp]; ret.
    if (mov_ix.mnemonic != ZYDIS_MNEMONIC_MOV || mov_ix.length != 3 || ret_ix.mnemonic != ZYDIS_MNEMONIC_RET ||
        ret_ix.length != 1 || thunk_ip[0] != 0x8B || thunk_ip[2] != 0x24 || thunk_ip[mov_ix.length] != 0xC3) {
        return std::nullopt;
    }

    const auto modrm = thunk_ip[1];

    if ((modrm & 0xC7) != 0x04) {
        return std::nullopt;
    }

    return (modrm >> 3) & 0x07;
}

static void emit_mov_r32_imm32(uint8_t* ip, uint8_t reg, uint8_t* value) {
    *ip = static_cast<uint8_t>(0xB8 + reg);
    store(ip + 1, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(value)));
}
#endif

std::expected<InlineHook, InlineHook::Error> InlineHook::create(void* target, void* destination, Flags flags) {
    return create(Allocator::global(), target, destination, flags);
}

std::expected<InlineHook, InlineHook::Error> InlineHook::create(
    const std::shared_ptr<Allocator>& allocator, void* target, void* destination, Flags flags) {
    InlineHook hook{};

    if (const auto setup_result =
            hook.setup(allocator, reinterpret_cast<uint8_t*>(target), reinterpret_cast<uint8_t*>(destination));
        !setup_result) {
        return std::unexpected{setup_result.error()};
    }

    if (!(flags & StartDisabled)) {
        if (auto enable_result = hook.enable(); !enable_result) {
            return std::unexpected{enable_result.error()};
        }
    }

    return hook;
}

InlineHook::InlineHook(InlineHook&& other) noexcept {
    *this = std::move(other);
}

InlineHook& InlineHook::operator=(InlineHook&& other) noexcept {
    if (this != &other) {
        destroy();

        std::scoped_lock lock{m_mutex, other.m_mutex};

        m_target = other.m_target;
        m_destination = other.m_destination;
        m_trampoline = std::move(other.m_trampoline);
        m_trampoline_size = other.m_trampoline_size;
        m_original_bytes = std::move(other.m_original_bytes);
        m_ip_map = std::move(other.m_ip_map);
        m_relocated_size = other.m_relocated_size;
        m_patch_bytes = std::move(other.m_patch_bytes);
        m_enabled = other.m_enabled;
        m_type = other.m_type;

        other.m_target = nullptr;
        other.m_destination = nullptr;
        other.m_trampoline_size = 0;
        other.m_relocated_size = 0;
        other.m_enabled = false;
        other.m_type = Type::Unset;
    }

    return *this;
}

InlineHook::~InlineHook() {
    destroy();
}

void InlineHook::reset() {
    *this = {};
}

bool InlineHook::reset_after(InFlight& in_flight, std::chrono::milliseconds timeout) {
    // Restore the target first so no new thread enters, then give the ones already inside time to leave.
    const auto disable_result = disable();
    const auto drained = in_flight.wait_idle(timeout);
    const bool safe_to_free = disable_result.has_value() && drained;

    if (!safe_to_free) {
        leak_trampoline();
    }

    reset();

    return safe_to_free;
}

std::expected<void, InlineHook::Error> InlineHook::setup(
    const std::shared_ptr<Allocator>& allocator, uint8_t* target, uint8_t* destination) {
    m_target = target;
    m_destination = destination;

    if (auto e9_result = e9_hook(allocator); !e9_result) {
#if SAFETYHOOK_ARCH_X86_64
        // The far jump only helps when no trampoline could be placed within +-2GB of the target. Every other failure
        // (undecodable bytes, too little space, IP-relative instruction out of range, unsupported instruction) would
        // hit the far hook just the same, and its error would hide the real reason, so the E9 error is returned.
        if (e9_result.error().type != Error::BAD_ALLOCATION) {
            return e9_result;
        }

        if (auto ff_result = ff_hook(allocator); !ff_result) {
            return e9_result;
        }
#elif SAFETYHOOK_ARCH_X86_32
        return e9_result;
#endif
    }

    return {};
}

// True if `ix` is `lea r,[r+0]` (any SIB form without an index). GNU as emits this as multi-byte padding in 32-bit
// code, e.g. lea esi,[esi+eiz*1+0].
static bool is_self_lea_nop(const ZydisDecodedInstruction& ix, const ZydisDecodedOperand* ops) {
    if (ix.mnemonic != ZYDIS_MNEMONIC_LEA || ix.operand_count_visible != 2) {
        return false;
    }

    const auto& dst = ops[0];
    const auto& mem = ops[1];

    if (dst.type != ZYDIS_OPERAND_TYPE_REGISTER || mem.type != ZYDIS_OPERAND_TYPE_MEMORY ||
        mem.mem.index != ZYDIS_REGISTER_NONE || (mem.mem.disp.has_displacement && mem.mem.disp.value != 0)) {
        return false;
    }

    // The same register can appear at two widths (lea esi,[rsi+0] in 64-bit mode), so compare the full registers.
#if SAFETYHOOK_ARCH_X86_64
    constexpr auto mode = ZYDIS_MACHINE_MODE_LONG_64;
#elif SAFETYHOOK_ARCH_X86_32
    constexpr auto mode = ZYDIS_MACHINE_MODE_LEGACY_32;
#endif

    return ZydisRegisterGetLargestEnclosing(mode, mem.mem.base) ==
           ZydisRegisterGetLargestEnclosing(mode, dst.reg.value);
}

// True if [ip, end) holds only int3/nop/self-lea instructions, i.e. the alignment padding compilers put between
// functions.
static bool is_padding(uint8_t* ip, const uint8_t* end) {
    ZydisDecodedInstruction ix{};
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};

    while (ip < end) {
        if (!decode(&ix, ops, ip)) {
            return false;
        }

        if (ix.mnemonic != ZYDIS_MNEMONIC_INT3 && ix.mnemonic != ZYDIS_MNEMONIC_NOP && !is_self_lea_nop(ix, ops)) {
            return false;
        }

        ip += ix.length;
    }

    return true;
}

// True if `ix` is a ret reached straight from the function entry while the hook still needs bytes up to `end` that are
// not int3/nop padding: those bytes most likely belong to the next function. After a branch the ret may just be a
// skipped early exit with the real code behind it, so `saw_branch` turns the check off.
static bool steals_past_function_end(
    const ZydisDecodedInstruction& ix, uint8_t* ip, const uint8_t* end, bool saw_branch) {
    if (saw_branch || ix.mnemonic != ZYDIS_MNEMONIC_RET) {
        return false;
    }

    return !is_padding(ip + ix.length, end);
}

// True for the short branches that have no 0F-prefixed near form: loopne, loope, loop and jrcxz/jecxz.
static bool is_short_loop_or_jcxz(const ZydisDecodedInstruction& ix) {
    return ix.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT && ix.opcode >= 0xE0 && ix.opcode <= 0xE3;
}

static bool is_short_jcc(const ZydisDecodedInstruction& ix) {
    return ix.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT && ix.opcode >= 0x70 && ix.opcode <= 0x7F;
}

std::expected<void, InlineHook::Error> InlineHook::e9_hook(const std::shared_ptr<Allocator>& allocator) {
    m_original_bytes.clear();
    m_ip_map.clear();

    // Where each stolen instruction starts in the original code and in the trampoline. Relocated instructions can be
    // longer than the originals, so a branch into the stolen range has to be translated through this table.
    struct StolenInstruction {
        ptrdiff_t original_offset;
        ptrdiff_t trampoline_offset;
    };

    std::vector<StolenInstruction> stolen{};
    ptrdiff_t relocated_size = 0;

    std::vector<uint8_t*> desired_addresses{m_target};
    ZydisDecodedInstruction ix{};
    bool saw_branch = false;

    for (auto ip = m_target; ip < m_target + sizeof(JmpE9); ip += ix.length) {
        if (!decode(&ix, ip)) {
            return std::unexpected{Error::failed_to_decode_instruction(ip)};
        }

        if (steals_past_function_end(ix, ip, m_target + sizeof(JmpE9), saw_branch)) {
            return std::unexpected{Error::not_enough_space(ip)};
        }

        // Only jumps can skip over an early ret; a call returns to the ret right after it.
        saw_branch =
            saw_branch || ix.meta.category == ZYDIS_CATEGORY_COND_BR || ix.meta.category == ZYDIS_CATEGORY_UNCOND_BR;

        stolen.push_back({ip - m_target, relocated_size});
        m_original_bytes.insert(m_original_bytes.end(), ip, ip + ix.length);

        ptrdiff_t relocated_length = ix.length;
        const auto is_relative = (ix.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0;

        if (is_relative) {
            if (ix.raw.disp.size == 32) {
                const auto target_address = ip + ix.length + static_cast<int32_t>(ix.raw.disp.value);
                desired_addresses.emplace_back(target_address);
            } else if (ix.raw.imm[0].size == 32) {
                const auto target_address = ip + ix.length + static_cast<int32_t>(ix.raw.imm[0].value.s);
                desired_addresses.emplace_back(target_address);
            } else if (ix.meta.category == ZYDIS_CATEGORY_COND_BR && ix.meta.branch_type == ZYDIS_BRANCH_TYPE_SHORT) {
                const auto target_address = ip + ix.length + static_cast<int32_t>(ix.raw.imm[0].value.s);
                desired_addresses.emplace_back(target_address);

                if (is_short_jcc(ix)) {
                    relocated_length = 6; // jcc rel32 (0F 8x).
                } else if (is_short_loop_or_jcxz(ix) && ix.length == 2) {
                    relocated_length = 9; // op +2; jmp +5; jmp rel32.
                } else {
                    return std::unexpected{Error::unsupported_instruction_in_trampoline(ip)};
                }
            } else if (ix.meta.category == ZYDIS_CATEGORY_UNCOND_BR && ix.meta.branch_type == ZYDIS_BRANCH_TYPE_SHORT) {
                const auto target_address = ip + ix.length + static_cast<int32_t>(ix.raw.imm[0].value.s);
                desired_addresses.emplace_back(target_address);
                relocated_length = 5; // jmp rel32.
            } else {
                return std::unexpected{Error::unsupported_instruction_in_trampoline(ip)};
            }
        }

        relocated_size += relocated_length;
    }

    m_trampoline_size = relocated_size + sizeof(TrampolineEpilogueE9);
    m_relocated_size = static_cast<size_t>(relocated_size);

    for (const auto& entry : stolen) {
        m_ip_map.push_back({static_cast<size_t>(entry.original_offset), static_cast<size_t>(entry.trampoline_offset)});
    }

    auto trampoline_allocation = allocator->allocate_near(desired_addresses, m_trampoline_size);

    if (!trampoline_allocation) {
        return std::unexpected{Error::bad_allocation(trampoline_allocation.error())};
    }

    m_trampoline = std::move(*trampoline_allocation);

    const auto stolen_size = static_cast<ptrdiff_t>(m_original_bytes.size());

    // Returns the address a relocated branch must use for a target in the original code. Targets inside the stolen
    // range live in the trampoline now; a target in the middle of a stolen instruction cannot be translated.
    const auto translate_target = [&](uint8_t* target_address, uint8_t*& translated) {
        const auto offset = target_address - m_target;

        if (offset < 0 || offset >= stolen_size) {
            translated = target_address;
            return true;
        }

        for (const auto& entry : stolen) {
            if (entry.original_offset == offset) {
                translated = m_trampoline.data() + entry.trampoline_offset;
                return true;
            }
        }

        return false;
    };

    const auto fits_disp32 = []([[maybe_unused]] ptrdiff_t disp) {
        // On 32-bit targets every displacement fits, and comparing would only trigger -Wtype-limits.
        if constexpr (sizeof(ptrdiff_t) <= sizeof(int32_t)) {
            return true;
        } else {
            return disp >= INT32_MIN && disp <= INT32_MAX;
        }
    };

    const auto fail = [&](Error error) {
        m_trampoline.free();
        return std::unexpected{error};
    };

    for (auto ip = m_target, tramp_ip = m_trampoline.data(); ip < m_target + stolen_size; ip += ix.length) {
        if (!decode(&ix, ip)) {
            return fail(Error::failed_to_decode_instruction(ip));
        }

        const auto is_relative = (ix.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0;

#if SAFETYHOOK_ARCH_X86_32
        if (auto thunk_reg = x86_get_pc_thunk_register(ip, ix); thunk_reg) {
            emit_mov_r32_imm32(tramp_ip, *thunk_reg, ip + ix.length);
            tramp_ip += ix.length;
            continue;
        }
#endif

        if (is_relative && ix.raw.disp.size == 32) {
            // RIP-relative operand: keep addressing the same absolute address from the trampoline.
            std::copy_n(ip, ix.length, tramp_ip);
            const auto target_address = ip + ix.length + ix.raw.disp.value;
            const auto new_disp = target_address - (tramp_ip + ix.length);

            if (!fits_disp32(new_disp)) {
                return fail(Error::ip_relative_instruction_out_of_range(ip));
            }

            store(tramp_ip + ix.raw.disp.offset, static_cast<int32_t>(new_disp));
            tramp_ip += ix.length;
        } else if (is_relative && ix.raw.imm[0].size == 32) {
            std::copy_n(ip, ix.length, tramp_ip);
            uint8_t* target_address = ip + ix.length + ix.raw.imm[0].value.s;

            if (ix.meta.branch_type != ZYDIS_BRANCH_TYPE_NONE && !translate_target(target_address, target_address)) {
                return fail(Error::unsupported_instruction_in_trampoline(ip));
            }

            const auto new_disp = target_address - (tramp_ip + ix.length);

            if (!fits_disp32(new_disp)) {
                return fail(Error::ip_relative_instruction_out_of_range(ip));
            }

            store(tramp_ip + ix.raw.imm[0].offset, static_cast<int32_t>(new_disp));
            tramp_ip += ix.length;
        } else if (ix.meta.category == ZYDIS_CATEGORY_COND_BR && ix.meta.branch_type == ZYDIS_BRANCH_TYPE_SHORT) {
            uint8_t* target_address = ip + ix.length + ix.raw.imm[0].value.s;

            if (!translate_target(target_address, target_address)) {
                return fail(Error::unsupported_instruction_in_trampoline(ip));
            }

            if (is_short_loop_or_jcxz(ix)) {
                // loop/jrcxz only exist as rel8: keep the instruction but make it hop over a short jump to a near jump.
                //   <op> +2 ; jmp +5 ; jmp rel32
                const auto new_disp = target_address - (tramp_ip + 9);

                if (!fits_disp32(new_disp)) {
                    return fail(Error::ip_relative_instruction_out_of_range(ip));
                }

                tramp_ip[0] = ix.opcode;
                tramp_ip[1] = 0x02;
                tramp_ip[2] = 0xEB;
                tramp_ip[3] = 0x05;
                tramp_ip[4] = 0xE9;
                store(tramp_ip + 5, static_cast<int32_t>(new_disp));
                tramp_ip += 9;
            } else {
                const auto new_disp = target_address - (tramp_ip + 6);

                if (!fits_disp32(new_disp)) {
                    return fail(Error::ip_relative_instruction_out_of_range(ip));
                }

                *tramp_ip = 0x0F;
                *(tramp_ip + 1) = 0x10 + ix.opcode;
                store(tramp_ip + 2, static_cast<int32_t>(new_disp));
                tramp_ip += 6;
            }
        } else if (ix.meta.category == ZYDIS_CATEGORY_UNCOND_BR && ix.meta.branch_type == ZYDIS_BRANCH_TYPE_SHORT) {
            uint8_t* target_address = ip + ix.length + ix.raw.imm[0].value.s;

            if (!translate_target(target_address, target_address)) {
                return fail(Error::unsupported_instruction_in_trampoline(ip));
            }

            const auto new_disp = target_address - (tramp_ip + 5);

            if (!fits_disp32(new_disp)) {
                return fail(Error::ip_relative_instruction_out_of_range(ip));
            }

            *tramp_ip = 0xE9;
            store(tramp_ip + 1, static_cast<int32_t>(new_disp));
            tramp_ip += 5;
        } else {
            std::copy_n(ip, ix.length, tramp_ip);
            tramp_ip += ix.length;
        }
    }

    auto trampoline_epilogue = reinterpret_cast<TrampolineEpilogueE9*>(
        m_trampoline.address() + m_trampoline_size - sizeof(TrampolineEpilogueE9));

    // jmp from trampoline to original.
    auto src = reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_original);
    auto dst = m_target + m_original_bytes.size();

    const auto jmp_to_orig_disp = dst - (src + sizeof(JmpE9));
    const auto target_to_tramp_disp =
        reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_destination) - (m_target + sizeof(JmpE9));

    if (!fits_disp32(jmp_to_orig_disp) || !fits_disp32(target_to_tramp_disp)) {
        return fail(Error::bad_allocation(Allocator::Error::NO_MEMORY_IN_RANGE));
    }

    if (auto result = emit_jmp_e9(src, dst); !result) {
        return fail(result.error());
    }

    // jmp from trampoline to destination.
    src = reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_destination);
    dst = m_destination;

#if SAFETYHOOK_ARCH_X86_64
    auto data = reinterpret_cast<uint8_t*>(&trampoline_epilogue->destination_address);

    if (auto result = emit_jmp_ff(src, dst, data); !result) {
        return fail(result.error());
    }
#elif SAFETYHOOK_ARCH_X86_32
    if (auto result = emit_jmp_e9(src, dst); !result) {
        return fail(result.error());
    }
#endif

    m_type = Type::E9;

    return {};
}

#if SAFETYHOOK_ARCH_X86_64
std::expected<void, InlineHook::Error> InlineHook::ff_hook(const std::shared_ptr<Allocator>& allocator) {
    m_original_bytes.clear();
    m_ip_map.clear();
    m_trampoline_size = sizeof(TrampolineEpilogueFF);
    ZydisDecodedInstruction ix{};
    bool saw_branch = false;

    for (auto ip = m_target; ip < m_target + sizeof(JmpFF) + sizeof(uintptr_t); ip += ix.length) {
        if (!decode(&ix, ip)) {
            return std::unexpected{Error::failed_to_decode_instruction(ip)};
        }

        if (steals_past_function_end(ix, ip, m_target + sizeof(JmpFF) + sizeof(uintptr_t), saw_branch)) {
            return std::unexpected{Error::not_enough_space(ip)};
        }

        // Only jumps can skip over an early ret; a call returns to the ret right after it.
        saw_branch =
            saw_branch || ix.meta.category == ZYDIS_CATEGORY_COND_BR || ix.meta.category == ZYDIS_CATEGORY_UNCOND_BR;

        // We can't support any instruction that is IP relative here because
        // ff_hook should only be called if e9_hook failed indicating that
        // we're likely outside the +- 2GB range.
        if (ix.attributes & ZYDIS_ATTRIB_IS_RELATIVE) {
            return std::unexpected{Error::ip_relative_instruction_out_of_range(ip)};
        }

        // The FF trampoline copies the stolen bytes unchanged, so offsets are the same on both sides.
        m_ip_map.push_back({m_original_bytes.size(), m_original_bytes.size()});
        m_original_bytes.insert(m_original_bytes.end(), ip, ip + ix.length);
        m_trampoline_size += ix.length;
    }

    m_relocated_size = m_original_bytes.size();

    auto trampoline_allocation = allocator->allocate(m_trampoline_size);

    if (!trampoline_allocation) {
        return std::unexpected{Error::bad_allocation(trampoline_allocation.error())};
    }

    m_trampoline = std::move(*trampoline_allocation);

    std::copy(m_original_bytes.begin(), m_original_bytes.end(), m_trampoline.data());

    const auto trampoline_epilogue =
        reinterpret_cast<TrampolineEpilogueFF*>(m_trampoline.data() + m_trampoline_size - sizeof(TrampolineEpilogueFF));

    // jmp from trampoline to original.
    auto src = reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_original);
    auto dst = m_target + m_original_bytes.size();
    auto data = reinterpret_cast<uint8_t*>(&trampoline_epilogue->original_address);

    if (auto result = emit_jmp_ff(src, dst, data); !result) {
        return std::unexpected{result.error()};
    }

    m_type = Type::FF;

    return {};
}
#endif

static bool is_readable_range(uint8_t* address, size_t size) {
    if (address == nullptr || size == 0) {
        return false;
    }

    const auto start = vm_query(address);

    if (!start || start->is_free || !start->access.read) {
        return false;
    }

    const auto end = vm_query(address + size - 1);

    return end && !end->is_free && end->access.read;
}

std::expected<void, InlineHook::Error> InlineHook::enable() {
    std::scoped_lock lock{m_mutex};

    if (m_enabled) {
        return {};
    }

    // Pre-check before unprotecting and installing a trap so an already-modified target does not redirect running
    // threads into a stale trampoline. Re-checked inside run_fn to cover concurrent modifications.
    if (is_readable_range(m_target, m_original_bytes.size()) &&
        !std::equal(m_original_bytes.begin(), m_original_bytes.end(), m_target)) {
        return std::unexpected{Error::target_modified(m_target)};
    }

    std::optional<Error> error;

    // jmp from original to trampoline.
    auto trap_result = trap_threads(
        m_target, m_original_bytes.size(), m_trampoline.data(), m_relocated_size, m_ip_map, [this, &error] {
            // Somebody else may have patched the function since the prologue was captured. Writing over their bytes
            // would corrupt their hook, and our trampoline would no longer match the code it replaces.
            if (!std::equal(m_original_bytes.begin(), m_original_bytes.end(), m_target)) {
                error = Error::target_modified(m_target);
                return;
            }

            if (m_type == Type::E9) {
                auto trampoline_epilogue = reinterpret_cast<TrampolineEpilogueE9*>(
                    m_trampoline.address() + m_trampoline_size - sizeof(TrampolineEpilogueE9));

                if (auto result = emit_jmp_e9(m_target,
                        reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_destination), m_original_bytes.size());
                    !result) {
                    error = result.error();
                }
            }

#if SAFETYHOOK_ARCH_X86_64
            if (m_type == Type::FF) {
                if (auto result =
                        emit_jmp_ff(m_target, m_destination, m_target + sizeof(JmpFF), m_original_bytes.size());
                    !result) {
                    error = result.error();
                }
            }
#endif

            if (!error) {
                m_patch_bytes.assign(m_target, m_target + m_original_bytes.size());
            }
        });

    if (!trap_result) {
        return std::unexpected{Error::failed_to_unprotect(m_target)};
    }

    if (error) {
        return std::unexpected{*error};
    }

    m_enabled = true;

    return {};
}

std::expected<void, InlineHook::Error> InlineHook::disable() {
    std::scoped_lock lock{m_mutex};

    if (!m_enabled) {
        return {};
    }

    // Pre-check before trapping the trampoline so an overwritten target does not redirect trampoline threads back into
    // another hooker's patch. Re-checked inside run_fn to cover concurrent modifications.
    if (is_readable_range(m_target, m_patch_bytes.size()) &&
        !std::equal(m_patch_bytes.begin(), m_patch_bytes.end(), m_target)) {
        return std::unexpected{Error::target_modified(m_target)};
    }

    bool target_modified = false;

    // A thread stopped inside the trampoline goes back to the matching instruction of the original code.
    std::vector<IpMapping> trampoline_to_target{};
    trampoline_to_target.reserve(m_ip_map.size());

    for (const auto& entry : m_ip_map) {
        trampoline_to_target.push_back({entry.to_offset, entry.from_offset});
    }

    auto trap_result = trap_threads(m_trampoline.data(), m_relocated_size, m_target, m_original_bytes.size(),
        trampoline_to_target, [this, &target_modified] {
            // If the bytes are no longer our jump, another hooker patched over it. Restoring the original bytes would
            // erase their hook; their trampoline may also still run through ours, so leave everything as it is.
            if (!std::equal(m_patch_bytes.begin(), m_patch_bytes.end(), m_target)) {
                target_modified = true;
                return;
            }

            std::copy(m_original_bytes.begin(), m_original_bytes.end(), m_target);
        });

    // The original bytes were not written back: the target still jumps into the trampoline.
    if (!trap_result) {
        return std::unexpected{Error::failed_to_unprotect(m_target)};
    }

    if (target_modified) {
        return std::unexpected{Error::target_modified(m_target)};
    }

    m_enabled = false;

    return {};
}

void InlineHook::destroy() {
    auto disable_result = disable();

    std::scoped_lock lock{m_mutex};

    if (!m_trampoline) {
        return;
    }

    if (!disable_result) {
        // The target still jumps into the trampoline. Freeing it would crash the next caller, so the trampoline
        // (and its allocator) is leaked on purpose.
        leak_trampoline();
        return;
    }

    m_trampoline.free();
}

void InlineHook::leak_trampoline() {
    std::scoped_lock lock{m_mutex};

    if (m_trampoline) {
        [[maybe_unused]] auto* leaked = new Allocation{std::move(m_trampoline)};
    }

    m_enabled = false;
}
} // namespace safetyhook
