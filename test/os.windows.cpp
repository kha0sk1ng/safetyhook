// Tests for the Windows OS layer (trap_threads, shutdown).
#include <atomic>
#include <cstdint>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <gtest/gtest.h>
#include <safetyhook.hpp>

namespace {

struct Pages {
    uint8_t* from{};
    uint8_t* to{};

    Pages(DWORD from_protect, DWORD to_protect) {
        from = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        to = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        DWORD old{};
        VirtualProtect(from, 0x1000, from_protect, &old);
        VirtualProtect(to, 0x1000, to_protect, &old);
    }

    ~Pages() {
        VirtualFree(from, 0, MEM_RELEASE);
        VirtualFree(to, 0, MEM_RELEASE);
    }

    Pages(const Pages&) = delete;
    Pages& operator=(const Pages&) = delete;
};

struct WriteProbe {
    volatile uint8_t* address;
    std::atomic<bool> reached_seh;
};

// clang-cl without /EHa only catches SEH exceptions raised inside a call, so the faulting store lives in its own
// non-inlined function.
SAFETYHOOK_NOINLINE void write_byte(volatile uint8_t* address) {
    *address = 1;
}

DWORD WINAPI write_probe_thread(LPVOID param) {
    auto* probe = static_cast<WriteProbe*>(param);

    __try {
        write_byte(probe->address);
    } __except (
        GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        probe->reached_seh = true;
    }

    return 0;
}

SAFETYHOOK_NOINLINE void call_code(void (*fn)()) {
    fn();
}

DWORD WINAPI exec_probe_thread(LPVOID param) {
    auto* probe = static_cast<WriteProbe*>(param);

    __try {
        call_code(reinterpret_cast<void (*)()>(const_cast<uint8_t*>(probe->address)));
    } __except (
        GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        probe->reached_seh = true;
    }

    return 0;
}

} // namespace

TEST(TrapThreads, WriteFaultOnFormerTrapPageReachesSeh) {
    Pages pages{PAGE_READONLY, PAGE_READWRITE};

    ASSERT_TRUE(safetyhook::trap_threads(pages.from, pages.to, 8, [] {}).has_value());

    // The trap window is closed, so a genuine write fault on the (read-only again) page must not be swallowed
    // by the trap handler. A stale trap makes the faulting thread spin forever.
    WriteProbe probe{pages.from, false};
    auto* thread = CreateThread(nullptr, 0, write_probe_thread, &probe, 0, nullptr);
    ASSERT_NE(thread, nullptr);

    auto wait = WaitForSingleObject(thread, 2000);

    if (wait == WAIT_TIMEOUT) {
        TerminateThread(thread, 1);
    }

    CloseHandle(thread);

    EXPECT_EQ(wait, WAIT_OBJECT_0);
    EXPECT_TRUE(probe.reached_seh);
}

TEST(TrapThreads, ExecuteFaultOnNonExecutableFormerTrapPageReachesSeh) {
    Pages pages{PAGE_READWRITE, PAGE_READWRITE};
    pages.from[0] = 0xC3;

    ASSERT_TRUE(safetyhook::trap_threads(pages.from, pages.to, 8, [] {}).has_value());

    // The page is non-executable, so a genuine DEP fault on a former trap page must reach SEH instead of spinning.
    WriteProbe probe{pages.from, false};
    auto* thread = CreateThread(nullptr, 0, exec_probe_thread, &probe, 0, nullptr);
    ASSERT_NE(thread, nullptr);

    auto wait = WaitForSingleObject(thread, 2000);

    if (wait == WAIT_TIMEOUT) {
        TerminateThread(thread, 1);
    }

    CloseHandle(thread);

    EXPECT_EQ(wait, WAIT_OBJECT_0);
    EXPECT_TRUE(probe.reached_seh);
}

TEST(TrapThreads, FailsWithoutRunningWhenFromIsNotCommitted) {
    auto* reserved = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_RESERVE, PAGE_NOACCESS));
    Pages pages{PAGE_READWRITE, PAGE_READWRITE};
    bool ran = false;

    auto result = safetyhook::trap_threads(reserved, pages.to, 8, [&ran] { ran = true; });

    VirtualFree(reserved, 0, MEM_RELEASE);

    EXPECT_FALSE(result.has_value());
    EXPECT_FALSE(ran);
}

TEST(TrapThreads, FailsWithoutRunningWhenToIsNotCommitted) {
    auto* reserved = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_RESERVE, PAGE_NOACCESS));
    Pages pages{PAGE_READWRITE, PAGE_READWRITE};
    bool ran = false;

    auto result = safetyhook::trap_threads(pages.from, reserved, 8, [&ran] { ran = true; });

    VirtualFree(reserved, 0, MEM_RELEASE);

    EXPECT_FALSE(result.has_value());
    EXPECT_FALSE(ran);
}

TEST(TrapThreads, ShutdownTwiceThenTrapStillWorks) {
    Pages pages{PAGE_READONLY, PAGE_READWRITE};
    bool ran = false;

    ASSERT_TRUE(safetyhook::trap_threads(pages.from, pages.to, 8, [] {}).has_value());

    safetyhook::shutdown();
    safetyhook::shutdown();

    auto result = safetyhook::trap_threads(pages.from, pages.to, 8, [&ran, &pages] {
        pages.from[0] = 0xCC;
        ran = true;
    });

    EXPECT_TRUE(result.has_value());
    EXPECT_TRUE(ran);
    EXPECT_EQ(pages.from[0], 0xCC);
}

namespace {

// mov eax, 42; 9x nop; ret. Long enough for both E9 and FF hooks, first instruction ends on a 5-byte boundary.
struct CodePage {
    uint8_t* code{};

    CodePage() {
        code = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        const uint8_t bytes[] = {
            0xB8, 0x2A, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3};
        memset(code, 0xCC, 0x1000);
        memcpy(code, bytes, sizeof(bytes));
        FlushInstructionCache(GetCurrentProcess(), code, 0x1000);
    }

    ~CodePage() { VirtualFree(code, 0, MEM_RELEASE); }

    void decommit() const { VirtualFree(code, 0x1000, MEM_DECOMMIT); }

    CodePage(const CodePage&) = delete;
    CodePage& operator=(const CodePage&) = delete;
};

int hooked_fn() {
    return 7;
}

} // namespace

TEST(InlineHookTrap, EnableReportsErrorWhenTargetCannotBeUnprotected) {
    CodePage page;
    auto hook = safetyhook::InlineHook::create(page.code, hooked_fn, safetyhook::InlineHook::StartDisabled);
    ASSERT_TRUE(hook.has_value());

    page.decommit();

    auto result = hook->enable();

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().type, safetyhook::InlineHook::Error::FAILED_TO_UNPROTECT);
    EXPECT_FALSE(hook->enabled());
}

TEST(InlineHookTrap, DisableReportsErrorAndKeepsTrampolineWhenTargetCannotBeRestored) {
    CodePage page;
    // A private allocator: once nothing references it, its memory is released, so a freed trampoline is visible.
    auto allocator = safetyhook::Allocator::create();
    auto hook = safetyhook::InlineHook::create(allocator, page.code, hooked_fn);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());
    ASSERT_TRUE(hook->enabled());

    auto* trampoline = hook->trampoline().data();

    page.decommit();

    auto result = hook->disable();

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().type, safetyhook::InlineHook::Error::FAILED_TO_UNPROTECT);
    EXPECT_TRUE(hook->enabled());

    // The target still jumps into the trampoline, so destroying the hook must not free it.
    hook->reset();

    MEMORY_BASIC_INFORMATION mbi{};
    ASSERT_NE(VirtualQuery(trampoline, &mbi, sizeof(mbi)), 0u);
    EXPECT_EQ(mbi.State, static_cast<DWORD>(MEM_COMMIT));
}

namespace {

// Writes `bytes` into the (RWX) test page the way a third-party hooker would, bypassing SafetyHook.
void poke(uint8_t* where, std::initializer_list<uint8_t> bytes) {
    std::copy(bytes.begin(), bytes.end(), where);
    FlushInstructionCache(GetCurrentProcess(), where, bytes.size());
}

} // namespace

TEST(InlineHookTarget, EnableRefusesWhenTargetBytesChangedSinceCreate) {
    CodePage page;
    auto hook = safetyhook::InlineHook::create(page.code, hooked_fn, safetyhook::InlineHook::StartDisabled);
    ASSERT_TRUE(hook.has_value());

    // Somebody else hooked the function after we captured its prologue: writing our jump would corrupt theirs.
    poke(page.code, {0xE9, 0x01, 0x02, 0x03, 0x04});

    auto result = hook->enable();

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().type, safetyhook::InlineHook::Error::TARGET_MODIFIED);
    EXPECT_FALSE(hook->enabled());
    EXPECT_EQ(page.code[1], 0x01);
}

TEST(InlineHookTarget, DisableRefusesWhenTargetWasPatchedByAnotherHooker) {
    CodePage page;
    auto hook = safetyhook::InlineHook::create(page.code, hooked_fn);
    ASSERT_TRUE(hook.has_value());
    ASSERT_TRUE(hook->enabled());

    poke(page.code, {0xE9, 0x01, 0x02, 0x03, 0x04});

    auto result = hook->disable();

    // Restoring our saved bytes would erase the other hook and leave it half-working.
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().type, safetyhook::InlineHook::Error::TARGET_MODIFIED);
    EXPECT_TRUE(hook->enabled());
    EXPECT_EQ(page.code[1], 0x01);
}

TEST(InlineHookTarget, DisableSucceedsWhenTargetIsUntouched) {
    CodePage page;
    auto hook = safetyhook::InlineHook::create(page.code, hooked_fn);
    ASSERT_TRUE(hook.has_value());

    EXPECT_TRUE(hook->disable().has_value());
    EXPECT_EQ(page.code[0], 0xB8);
    EXPECT_TRUE(hook->enable().has_value());
}

TEST(InlineHookTarget, FunctionShorterThanJumpIsRejectedInsteadOfStealingNextFunction) {
    CodePage page;
    // `ret` followed by the start of an unrelated function: neither hook type may take bytes past the ret.
    poke(page.code, {0xC3, 0x55, 0x48, 0x89, 0xE5, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
                        0x90, 0x90, 0x90, 0x90});

    auto hook = safetyhook::InlineHook::create(page.code, hooked_fn, safetyhook::InlineHook::StartDisabled);

    ASSERT_FALSE(hook.has_value());
    EXPECT_EQ(hook.error().type, safetyhook::InlineHook::Error::NOT_ENOUGH_SPACE);
}

TEST(InlineHookTarget, ReturnFollowedByInt3PaddingIsHookable) {
    CodePage page;
    poke(page.code, {0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC});

    auto hook = safetyhook::InlineHook::create(page.code, hooked_fn, safetyhook::InlineHook::StartDisabled);

    EXPECT_TRUE(hook.has_value());
}

TEST(InlineHookTarget, FunctionEndingAtTheLastReadableByteOfAPageIsHookable) {
    auto* base = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    ASSERT_NE(base, nullptr);
    DWORD old{};
    ASSERT_TRUE(VirtualProtect(base + 0x1000, 0x1000, PAGE_NOACCESS, &old));

    auto* code = base + 0x1000 - 6;
    poke(code, {0x90, 0x90, 0x90, 0x90, 0x90, 0xC3});

    auto hook = safetyhook::InlineHook::create(code, hooked_fn, safetyhook::InlineHook::StartDisabled);
    EXPECT_TRUE(hook.has_value());

    hook->reset();
    VirtualFree(base, 0, MEM_RELEASE);
}

TEST(HookInFlight, InlineResetAfterFreesTrampolineWhenNobodyIsInside) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto hook = safetyhook::InlineHook::create(allocator, page.code, hooked_fn);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    auto* trampoline = hook->trampoline().data();
    safetyhook::InFlight in_flight;

    EXPECT_TRUE(hook->reset_after(in_flight, std::chrono::milliseconds{100}));
    EXPECT_EQ(page.code[0], 0xB8);

    MEMORY_BASIC_INFORMATION mbi{};
    ASSERT_NE(VirtualQuery(trampoline, &mbi, sizeof(mbi)), 0u);
    EXPECT_NE(mbi.State, static_cast<DWORD>(MEM_COMMIT));
}

TEST(HookInFlight, InlineResetAfterKeepsTrampolineWhileSomebodyIsInside) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto hook = safetyhook::InlineHook::create(allocator, page.code, hooked_fn);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    auto* trampoline = hook->trampoline().data();
    safetyhook::InFlight in_flight;
    auto guard = in_flight.enter();

    // A thread is still running inside the hook: the target is restored, but the trampoline it will return through
    // must stay mapped.
    EXPECT_FALSE(hook->reset_after(in_flight, std::chrono::milliseconds{20}));
    EXPECT_EQ(page.code[0], 0xB8);

    MEMORY_BASIC_INFORMATION mbi{};
    ASSERT_NE(VirtualQuery(trampoline, &mbi, sizeof(mbi)), 0u);
    EXPECT_EQ(mbi.State, static_cast<DWORD>(MEM_COMMIT));
}

TEST(HookInFlight, MidResetAfterReportsTimeoutAndRestoresTarget) {
    CodePage page;
    auto hook = safetyhook::MidHook::create(page.code, +[](safetyhook::Context&) {});
    ASSERT_TRUE(hook.has_value());
    ASSERT_NE(page.code[0], 0xB8);

    safetyhook::InFlight in_flight;
    auto guard = in_flight.enter();

    EXPECT_FALSE(hook->reset_after(in_flight, std::chrono::milliseconds{20}));
    EXPECT_EQ(page.code[0], 0xB8);

    guard = {};
    EXPECT_TRUE(hook->reset_after(in_flight, std::chrono::milliseconds{20}));
}

TEST(InlineHookTarget, ReturnFollowedByLeaPaddingIsHookable) {
    CodePage page;
    // GNU as pads 32-bit code with self-lea no-ops: lea esi,[esi+eiz*1+0] and lea esi,[esi+0].
    poke(page.code, {0xC3, 0x8D, 0x74, 0x26, 0x00, 0x8D, 0xB6, 0x00, 0x00, 0x00, 0x00});

    auto hook = safetyhook::InlineHook::create(page.code, hooked_fn, safetyhook::InlineHook::StartDisabled);

    EXPECT_TRUE(hook.has_value());
}

namespace {

struct SpinProbe {
    void (*entry)();
    std::atomic<bool> crashed;
    DWORD code;
    void* address;
};

LONG record_crash(SpinProbe* probe, EXCEPTION_POINTERS* info) {
    probe->code = info->ExceptionRecord->ExceptionCode;
    probe->address = info->ExceptionRecord->ExceptionAddress;
    return EXCEPTION_EXECUTE_HANDLER;
}

DWORD WINAPI spin_thread(LPVOID param) {
    auto* probe = static_cast<SpinProbe*>(param);

    __try {
        probe->entry();
    } __except (record_crash(probe, GetExceptionInformation())) {
        probe->crashed = true;
    }

    return 0;
}

} // namespace

// Relocated short jumps grow from 2 to 5 bytes, so a thread stopped on an instruction boundary after the first one
// must be moved to the matching boundary of the trampoline, not to the same byte offset.
//
// The trap technique can only move a thread that faults while the pages are not executable. A thread spinning in a
// two-byte self-loop is sometimes never observed during the window (measured: about 2-3% of runs, the first handler
// call arrived after the window had closed) and then runs the patched bytes mid-instruction. That is a limit of the
// technique, not of the offset map, so one attempt may crash for reasons unrelated to what is tested here. The bug this
// test guards against crashed in every attempt, so the test fails only when all of them crash.
namespace {

// Returns true if a thread parked on the grown instruction survived both enable and disable.
bool spin_thread_survives_enable_and_disable() {
    CodePage page;
    // +0 jmp +0 (to +2); +2 jmp -2 (to itself, the thread spins here); +4 nop.
    poke(page.code, {0xEB, 0x00, 0xEB, 0xFE, 0x90});

    SpinProbe probe{reinterpret_cast<void (*)()>(page.code), false, 0, nullptr};
    auto* thread = CreateThread(nullptr, 0, spin_thread, &probe, 0, nullptr);

    if (thread == nullptr) {
        return false;
    }

    Sleep(50);

    bool survived = false;

    if (auto hook = safetyhook::InlineHook::create(page.code, hooked_fn, safetyhook::InlineHook::StartDisabled);
        hook.has_value() && hook->enable().has_value()) {
        Sleep(100);
        const bool alive_after_enable = !probe.crashed && WaitForSingleObject(thread, 0) == WAIT_TIMEOUT;

        survived = alive_after_enable && hook->disable().has_value();

        if (survived) {
            Sleep(100);
            survived = !probe.crashed && WaitForSingleObject(thread, 0) == WAIT_TIMEOUT;
        }
    }

    TerminateThread(thread, 0);
    WaitForSingleObject(thread, 1000);
    CloseHandle(thread);
    return survived;
}

} // namespace

TEST(InlineHookTarget, ThreadStoppedAfterGrownInstructionIsMovedToTheRelocatedInstruction) {
    constexpr int attempts = 8;
    bool survived = false;

    for (int i = 0; i < attempts && !survived; i++) {
        survived = spin_thread_survives_enable_and_disable();
    }

    EXPECT_TRUE(survived) << "the thread crashed in all " << attempts
                          << " attempts, so it was moved into the middle of an instruction";
}

TEST(InlineHookTarget, ReturnFollowedByNopPaddingIsHookable) {
    CodePage page;
    // gcc/clang pad with multi-byte nops instead of int3.
    poke(page.code, {0xC3, 0x0F, 0x1F, 0x00, 0x66, 0x90, 0x90, 0x90});

    auto hook = safetyhook::InlineHook::create(page.code, hooked_fn, safetyhook::InlineHook::StartDisabled);

    EXPECT_TRUE(hook.has_value());
}

TEST(InlineHookTarget, CallBeforeRetDoesNotHideFunctionEnd) {
    CodePage page;
    // `call rax/eax; ret` (3 bytes) followed by the prologue of an unrelated function: call returns to the ret.
    poke(page.code, {0xFF, 0xD0, 0xC3, 0x55, 0x48, 0x89, 0xE5, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90});

    auto hook = safetyhook::InlineHook::create(page.code, hooked_fn, safetyhook::InlineHook::StartDisabled);

    ASSERT_FALSE(hook.has_value());
    EXPECT_EQ(hook.error().type, safetyhook::InlineHook::Error::NOT_ENOUGH_SPACE);
}

TEST(HookInFlight, InlineResetAfterReturnsFalseAndKeepsTrampolineWhenDisableFails) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto hook = safetyhook::InlineHook::create(allocator, page.code, hooked_fn);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    auto* trampoline = hook->trampoline().data();
    page.decommit();

    safetyhook::InFlight in_flight;
    EXPECT_FALSE(hook->reset_after(in_flight, std::chrono::milliseconds{20}));

    MEMORY_BASIC_INFORMATION mbi{};
    ASSERT_NE(VirtualQuery(trampoline, &mbi, sizeof(mbi)), 0u);
    EXPECT_EQ(mbi.State, static_cast<DWORD>(MEM_COMMIT));
}

TEST(HookInFlight, MidResetKeepsStubAndTrampolineWhenDisableFails) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto probe = allocator->allocate(16);
    ASSERT_TRUE(probe.has_value());
    auto* stub_slot = probe->data();
    probe->free();

    // MidHook allocates its stub first, so it takes `stub_slot`.
    auto hook = safetyhook::MidHook::create(allocator, page.code, +[](safetyhook::Context&) {});
    ASSERT_TRUE(hook.has_value());

    page.decommit();
    hook->reset();

    // If m_stub had been freed back to the freelist on disable() failure, the next allocation would reuse stub_slot.
    auto next_alloc = allocator->allocate(16);
    ASSERT_TRUE(next_alloc.has_value());
    EXPECT_NE(next_alloc->data(), stub_slot);
    next_alloc->free();

    allocator.reset();

    MEMORY_BASIC_INFORMATION mbi{};
    ASSERT_NE(VirtualQuery(stub_slot, &mbi, sizeof(mbi)), 0u);
    EXPECT_EQ(mbi.State, static_cast<DWORD>(MEM_COMMIT));
}

TEST(HookInFlight, MidResetAfterReturnsFalseAndKeepsMemoryWhenDisableFails) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto probe = allocator->allocate(16);
    ASSERT_TRUE(probe.has_value());
    auto* allocator_block = probe->data();
    probe->free();

    auto hook = safetyhook::MidHook::create(allocator, page.code, +[](safetyhook::Context&) {});
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    page.decommit();

    safetyhook::InFlight in_flight;
    EXPECT_FALSE(hook->reset_after(in_flight, std::chrono::milliseconds{20}));

    MEMORY_BASIC_INFORMATION mbi{};
    ASSERT_NE(VirtualQuery(allocator_block, &mbi, sizeof(mbi)), 0u);
    EXPECT_EQ(mbi.State, static_cast<DWORD>(MEM_COMMIT));
}

TEST(HookInFlight, MidResetAfterKeepsMemoryWhenTimedOut) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto probe = allocator->allocate(16);
    ASSERT_TRUE(probe.has_value());
    auto* allocator_block = probe->data();
    probe->free();

    auto hook = safetyhook::MidHook::create(allocator, page.code, +[](safetyhook::Context&) {});
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    safetyhook::InFlight in_flight;
    auto guard = in_flight.enter();

    EXPECT_FALSE(hook->reset_after(in_flight, std::chrono::milliseconds{20}));
    EXPECT_EQ(page.code[0], 0xB8);

    MEMORY_BASIC_INFORMATION mbi{};
    ASSERT_NE(VirtualQuery(allocator_block, &mbi, sizeof(mbi)), 0u);
    EXPECT_EQ(mbi.State, static_cast<DWORD>(MEM_COMMIT));
}
