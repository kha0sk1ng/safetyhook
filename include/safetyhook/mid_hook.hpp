/// @file safetyhook/mid_hook.hpp
/// @brief Mid function hooking class.

#pragma once

#ifndef SAFETYHOOK_USE_CXXMODULES
#include <chrono>
#include <cstdint>
#include <memory>
#else
import std.compat;
#endif

#include "safetyhook/allocator.hpp"
#include "safetyhook/common.hpp"
#include "safetyhook/context.hpp"
#include "safetyhook/in_flight.hpp"
#include "safetyhook/inline_hook.hpp"
#include "safetyhook/utility.hpp"

namespace safetyhook {

/// @brief A MidHook destination function.
/// @details Contract (x86_64 Windows stub; other targets are similar unless noted):
/// - Called by the stub on the hooked thread, synchronously, with a Context holding the registers at the hook point.
///   There is no locking: the function may run concurrently on several threads and must be thread-safe.
/// - The stack is 16-byte aligned at the call with 32 bytes of shadow space, as the Windows x64 ABI requires.
///   DF is cleared by the stub before the call (the caller's DF is restored from ctx.rflags on exit).
/// - It must not throw: the stub has no unwind info, so exceptions cannot propagate through it. Stack walks that go
///   through the stub also stop there.
/// - It must not unhook or destroy its own MidHook, and must not block waiting for another thread to leave the hook.
/// - Only the integer registers, rflags and the low 128 bits of xmm0-15 are saved and restored. YMM upper halves, ZMM,
///   k-masks and MXCSR are NOT saved: do not run AVX/AVX-512 code in the callback unless it preserves them.
/// - Non-volatile registers need not be preserved by the callback itself; the stub restores all of them from Context.
using MidHookFn = void (*)(Context& ctx);

/// @brief A mid function hook.
/// @details See MidHookFn for what the destination may do. Lifetime: destroying or reset()ing the hook first restores
/// the target bytes, then frees the stub. A thread already executing inside the stub or the callback at that moment is
/// not waited for, so make sure no thread can be inside it before destroying the hook.
class SAFETYHOOK_API MidHook final {
public:
    /// @brief Error type for MidHook.
    struct Error {
        /// @brief The type of error.
        enum : uint8_t {
            BAD_ALLOCATION,
            BAD_INLINE_HOOK,
        } type;

        /// @brief Extra error information.
        union {
            Allocator::Error allocator_error;    ///< Allocator error information.
            InlineHook::Error inline_hook_error; ///< InlineHook error information.
        };

        /// @brief The name of the error, for logs. A BAD_INLINE_HOOK error also names the inner error. Points to a
        /// string literal.
        [[nodiscard]] const char* name() const noexcept {
            switch (type) {
            case BAD_ALLOCATION:
                return "bad_allocation";
            case BAD_INLINE_HOOK:
                switch (inline_hook_error.type) {
                case InlineHook::Error::BAD_ALLOCATION:
                    return "bad_inline_hook:bad_allocation";
                case InlineHook::Error::FAILED_TO_DECODE_INSTRUCTION:
                    return "bad_inline_hook:failed_to_decode_instruction";
                case InlineHook::Error::SHORT_JUMP_IN_TRAMPOLINE:
                    return "bad_inline_hook:short_jump_in_trampoline";
                case InlineHook::Error::IP_RELATIVE_INSTRUCTION_OUT_OF_RANGE:
                    return "bad_inline_hook:ip_relative_instruction_out_of_range";
                case InlineHook::Error::UNSUPPORTED_INSTRUCTION_IN_TRAMPOLINE:
                    return "bad_inline_hook:unsupported_instruction_in_trampoline";
                case InlineHook::Error::FAILED_TO_UNPROTECT:
                    return "bad_inline_hook:failed_to_unprotect";
                case InlineHook::Error::NOT_ENOUGH_SPACE:
                    return "bad_inline_hook:not_enough_space";
                case InlineHook::Error::TARGET_MODIFIED:
                    return "bad_inline_hook:target_modified";
                }

                return "bad_inline_hook";
            }

            return "unknown";
        }

        /// @brief Create a BAD_ALLOCATION error.
        /// @param err The Allocator::Error that failed.
        /// @return The new BAD_ALLOCATION error.
        [[nodiscard]] static Error bad_allocation(Allocator::Error err) {
            Error error{};
            error.type = BAD_ALLOCATION;
            error.allocator_error = err;
            return error;
        }

        /// @brief Create a BAD_INLINE_HOOK error.
        /// @param err The InlineHook::Error that failed.
        /// @return The new BAD_INLINE_HOOK error.
        [[nodiscard]] static Error bad_inline_hook(InlineHook::Error err) {
            Error error{};
            error.type = BAD_INLINE_HOOK;
            error.inline_hook_error = err;
            return error;
        }
    };

    /// @brief Flags for MidHook.
    enum Flags : int {
        Default = 0,       ///< Default flags.
        StartDisabled = 1, ///< Start the hook disabled.
    };

    /// @brief Creates a new MidHook object.
    /// @param target The address of the function to hook.
    /// @param destination_fn The destination function.
    /// @param flags The flags to use.
    /// @return The MidHook object or a MidHook::Error if an error occurred.
    /// @note This will use the default global Allocator.
    /// @note If you don't care about error handling, use the easy API (safetyhook::create_mid).
    [[nodiscard]] static std::expected<MidHook, Error> create(
        void* target, MidHookFn destination_fn, Flags flags = Default);

    /// @brief Creates a new MidHook object.
    /// @param target The address of the function to hook.
    /// @param destination_fn The destination function.
    /// @param flags The flags to use.
    /// @return The MidHook object or a MidHook::Error if an error occurred.
    /// @note This will use the default global Allocator.
    /// @note If you don't care about error handling, use the easy API (safetyhook::create_mid).
    template <typename T>
    [[nodiscard]] static std::expected<MidHook, Error> create(
        T target, MidHookFn destination_fn, Flags flags = Default) {
        return create(reinterpret_cast<void*>(target), destination_fn, flags);
    }

    /// @brief Creates a new MidHook object with a given Allocator.
    /// @param allocator The Allocator to use.
    /// @param target The address of the function to hook.
    /// @param destination_fn The destination function.
    /// @param flags The flags to use.
    /// @return The MidHook object or a MidHook::Error if an error occurred.
    /// @note If you don't care about error handling, use the easy API (safetyhook::create_mid).
    [[nodiscard]] static std::expected<MidHook, Error> create(
        const std::shared_ptr<Allocator>& allocator, void* target, MidHookFn destination_fn, Flags flags = Default);

    /// @brief Creates a new MidHook object with a given Allocator.
    /// @tparam T The type of the function to hook.
    /// @param allocator The Allocator to use.
    /// @param target The address of the function to hook.
    /// @param destination_fn The destination function.
    /// @param flags The flags to use.
    /// @return The MidHook object or a MidHook::Error if an error occurred.
    /// @note If you don't care about error handling, use the easy API (safetyhook::create_mid).
    template <typename T>
    [[nodiscard]] static std::expected<MidHook, Error> create(
        const std::shared_ptr<Allocator>& allocator, T target, MidHookFn destination_fn, Flags flags = Default) {
        return create(allocator, reinterpret_cast<void*>(target), destination_fn, flags);
    }

    MidHook() = default;
    MidHook(const MidHook&) = delete;
    MidHook(MidHook&& other) noexcept;
    MidHook& operator=(const MidHook&) = delete;
    MidHook& operator=(MidHook&& other) noexcept;
    /// @brief Destroys the hook: restores the target first, then frees the stub (or leaks both if unhooking fails).
    ~MidHook();

    /// @brief Reset the hook.
    /// @details This will remove the hook and free the stub.
    /// @note This is called automatically in the destructor.
    void reset();

    /// @brief Unhooks, waits for threads inside the hook to leave, then releases the stub and trampoline.
    /// @details See InlineHook::reset_after. On timeout the stub and trampoline are leaked on purpose.
    /// @return true if nobody was inside the hook, false if memory was leaked.
    bool reset_after(InFlight& in_flight, std::chrono::milliseconds timeout);

    /// @brief Get a pointer to the target.
    /// @return A pointer to the target.
    [[nodiscard]] uint8_t* target() const { return m_target; }

    /// @brief Get the address of the target.
    /// @return The address of the target.
    [[nodiscard]] uintptr_t target_address() const { return reinterpret_cast<uintptr_t>(m_target); }

    /// @brief Get the destination function.
    /// @return The destination function.
    [[nodiscard]] MidHookFn destination() const { return m_destination; }

    /// @brief Returns a vector containing the original bytes of the target function.
    /// @return A vector of the original bytes of the target function.
    [[nodiscard]] const auto& original_bytes() const { return m_hook.m_original_bytes; }

    /// @brief Tests if the hook is valid.
    /// @return true if the hook is valid, false otherwise.
    explicit operator bool() const { return static_cast<bool>(m_stub); }

    /// @brief Enable the hook.
    [[nodiscard]] std::expected<void, Error> enable();

    /// @brief Disable the hook.
    [[nodiscard]] std::expected<void, Error> disable();

    /// @brief Check if the hook is enabled.
    [[nodiscard]] bool enabled() const { return m_hook.enabled(); }

private:
    // Member order matters: members are destroyed in reverse order, so m_hook (which restores the target bytes) must be
    // declared AFTER m_stub (which frees the stub the patched target jumps to).
    uint8_t* m_target{};
    MidHookFn m_destination{};
    Allocation m_stub{};
    InlineHook m_hook{};

    std::expected<void, Error> setup(
        const std::shared_ptr<Allocator>& allocator, uint8_t* target, MidHookFn destination);
    void destroy();
};
} // namespace safetyhook
