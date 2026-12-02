#include <cstdint>
#include <cstring>
#include <string_view>

#include <gtest/gtest.h>
#include <safetyhook.hpp>
#include <xbyak/xbyak.h>

#if SAFETYHOOK_ARCH_X86_64

using namespace std::literals;
using namespace Xbyak::util;

void asciiz(Xbyak::CodeGenerator& cg, const char* str) {
    while (*str) {
        cg.db(*str++);
    }

    cg.db(0);
}

TEST(InlineHookX64, FunctionWithRIPRelativeOperandIsHooked) {
    Xbyak::CodeGenerator cg{};
    Xbyak::Label str_label{};

    cg.lea(rax, ptr[rip + str_label]);
    cg.ret();

    for (auto i = 0; i < 10; ++i) {
        cg.nop(10, false);
    }

    cg.L(str_label);
    asciiz(cg, "Hello");

    const auto fn = cg.getCode<const char* (*)()>();

    EXPECT_EQ(fn(), "Hello"sv);

    SafetyHookInline hook;

    struct Hook {
        static const char* fn() { return "Hello, world!"; }
    };

    auto hook_result = SafetyHookInline::create(fn, Hook::fn);

    ASSERT_TRUE(hook_result.has_value());

    hook = std::move(*hook_result);

    EXPECT_EQ(fn(), "Hello, world!"sv);

    hook.reset();

    EXPECT_EQ(fn(), "Hello"sv);
}

TEST(InlineHookX64, FunctionWithNoNearbyMemoryIsHooked) {
    Xbyak::CodeGenerator cg{5'000'000'000}; // 5 GB
    Xbyak::Label start{};

    cg.nop(2'500'000'000, false); // 2.5 GB
    cg.L(start);

#if SAFETYHOOK_OS_WINDOWS
    cg.mov(dword[rsp + 8], ecx);
    cg.mov(eax, dword[rsp + 8]);
    cg.imul(eax, dword[rsp + 8]);
#elif SAFETYHOOK_OS_LINUX
    cg.mov(eax, edi);
    cg.imul(eax, edi);
#endif

    cg.ret();
    cg.int3(); // Alignment padding like a compiler emits: the 14-byte far jump reaches past this short function.
    cg.nop(16, false);

    auto fn = reinterpret_cast<int (*)(int)>(const_cast<uint8_t*>(start.getAddress()));

    EXPECT_EQ(fn(2), 4);
    EXPECT_EQ(fn(3), 9);
    EXPECT_EQ(fn(4), 16);

    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Hook {
        static int fn(int a) { return hook_ptr->call<int>(a) * a; }
    };

    auto hook_result = SafetyHookInline::create(fn, Hook::fn);

    ASSERT_TRUE(hook_result.has_value());

    hook = std::move(*hook_result);

    EXPECT_EQ(fn(2), 8);
    EXPECT_EQ(fn(3), 27);
    EXPECT_EQ(fn(4), 64);

    hook.reset();

    EXPECT_EQ(fn(2), 4);
    EXPECT_EQ(fn(3), 9);
    EXPECT_EQ(fn(4), 16);
}

namespace {
struct RelocationHooks {
    static int destination() { return 0; }
};

int32_t read_i32(const uint8_t* p) {
    int32_t v{};
    std::memcpy(&v, p, sizeof(v));
    return v;
}
} // namespace

#if SAFETYHOOK_OS_WINDOWS
// The first argument is passed in rcx on Windows x64, which jrcxz and loop read.
TEST(InlineHookX64, JrcxzInStolenBytesIsRelocated) {
    Xbyak::CodeGenerator cg{};
    Xbyak::Label zero{};

    cg.jrcxz(zero);
    cg.mov(eax, 1);
    cg.ret();
    cg.L(zero);
    cg.xor_(eax, eax);
    cg.ret();

    const auto fn = cg.getCode<int (*)(uint64_t)>();

    ASSERT_EQ(fn(0), 0);
    ASSERT_EQ(fn(5), 1);

    auto hook_result = SafetyHookInline::create(fn, RelocationHooks::destination, SafetyHookInline::StartDisabled);

    ASSERT_TRUE(hook_result.has_value());

    // jrcxz has no 0F-prefixed near form, so the trampoline must expand it instead of emitting 0F F3.
    EXPECT_EQ(hook_result->original<int (*)(uint64_t)>()(0), 0);
    EXPECT_EQ(hook_result->original<int (*)(uint64_t)>()(5), 1);
}

TEST(InlineHookX64, LoopJumpingBackIntoStolenBytesIsRelocated) {
    Xbyak::CodeGenerator cg{};
    Xbyak::Label again{};

    cg.xor_(eax, eax);
    cg.L(again);
    const auto* start = cg.getCurr();
    cg.inc(eax);
    cg.db(0xE2); // loop again (rel8)
    cg.db(static_cast<uint8_t>(-4));
    cg.nop(1, false);
    cg.ret();

    // Hook the instruction after "xor eax, eax" so that inc, loop and nop are stolen.
    auto hook_result = SafetyHookInline::create(
        const_cast<uint8_t*>(start), RelocationHooks::destination, SafetyHookInline::StartDisabled);

    ASSERT_TRUE(hook_result.has_value());

    // fn(n) counts n iterations; the loop target is the first stolen instruction and must point into the trampoline.
    const auto fn = hook_result->original<int (*)(uint64_t)>();
    Xbyak::CodeGenerator caller{};
    caller.mov(r11, reinterpret_cast<uintptr_t>(fn));
    caller.xor_(eax, eax);
    caller.jmp(r11);
    EXPECT_EQ(caller.getCode<int (*)(uint64_t)>()(3), 3);
}
#endif

TEST(InlineHookX64, ShortBranchBackIntoStolenBytesFollowsGrownInstruction) {
    Xbyak::CodeGenerator cg{};
    Xbyak::Label loop{};
    Xbyak::Label done{};

    cg.test(ecx, ecx);
    const auto* start = cg.getCurr();
    cg.jz(done, Xbyak::CodeGenerator::T_SHORT); // grows from 2 to 6 bytes in the trampoline
    cg.L(loop);
    cg.dec(ecx);
    cg.jnz(loop, Xbyak::CodeGenerator::T_SHORT); // targets "dec ecx", which moved to trampoline offset 6
    cg.L(done);
    cg.mov(eax, ecx);
    cg.ret();

    auto hook_result = SafetyHookInline::create(
        const_cast<uint8_t*>(start), RelocationHooks::destination, SafetyHookInline::StartDisabled);

    ASSERT_TRUE(hook_result.has_value());

    const auto* tramp = hook_result->trampoline().data();

    ASSERT_EQ(hook_result->original_bytes().size(), 6u);
    // jz near
    EXPECT_EQ(tramp[0], 0x0F);
    EXPECT_EQ(tramp[1], 0x84);
    // dec ecx
    EXPECT_EQ(tramp[6], 0xFF);
    EXPECT_EQ(tramp[7], 0xC9);
    // jnz near back to the dec at offset 6: end of the jnz is offset 14.
    EXPECT_EQ(tramp[8], 0x0F);
    EXPECT_EQ(tramp[9], 0x85);
    EXPECT_EQ(read_i32(tramp + 10), 6 - 14);
}

TEST(InlineHookX64, NearJumpBackIntoStolenBytesTargetsTrampoline) {
    Xbyak::CodeGenerator cg{};
    Xbyak::Label top{};

    const auto* start = cg.getCurr();
    cg.L(top);
    cg.inc(eax);
    cg.jmp(top, Xbyak::CodeGenerator::T_NEAR);
    cg.ret();

    auto hook_result = SafetyHookInline::create(
        const_cast<uint8_t*>(start), RelocationHooks::destination, SafetyHookInline::StartDisabled);

    ASSERT_TRUE(hook_result.has_value());

    const auto* tramp = hook_result->trampoline().data();

    ASSERT_EQ(hook_result->original_bytes().size(), 7u);
    EXPECT_EQ(tramp[2], 0xE9);
    // The jump targets the first trampoline instruction (offset 0), not the patched original bytes.
    EXPECT_EQ(read_i32(tramp + 3), 0 - 7);
}

#endif
