#include <gtest/gtest.h>
#include <safetyhook.hpp>

TEST(MidHook, MidHookToChangeARegister) {
    struct Target {
        SAFETYHOOK_NOINLINE static int SAFETYHOOK_FASTCALL add_42(int a) { return a + 42; }
    };

    using Add42Fn = int(SAFETYHOOK_FASTCALL*)(int);
    // Force a real indirect call so MinGW Release cannot optimize around runtime patching.
    Add42Fn volatile add_42 = Target::add_42;

    EXPECT_EQ(add_42(0), 42);

    SafetyHookMid hook;

    struct Hook {
        static void add_42(SafetyHookContext& ctx) {
#if SAFETYHOOK_OS_WINDOWS
#if SAFETYHOOK_ARCH_X86_64
            ctx.rcx = 1337 - 42;
#elif SAFETYHOOK_ARCH_X86_32
            ctx.ecx = 1337 - 42;
#endif
#elif SAFETYHOOK_OS_LINUX
#if SAFETYHOOK_ARCH_X86_64
            ctx.rdi = 1337 - 42;
#elif SAFETYHOOK_ARCH_X86_32
            *reinterpret_cast<int*>(ctx.esp + 4) = 1337 - 42;
#endif
#endif
        }
    };

    auto hook_result = SafetyHookMid::create(Target::add_42, Hook::add_42);

    ASSERT_TRUE(hook_result.has_value());

    hook = std::move(*hook_result);

    EXPECT_EQ(add_42(1), 1337);

    hook.reset();

    EXPECT_EQ(add_42(2), 44);
}

#if SAFETYHOOK_ARCH_X86_64
TEST(MidHook, MidHookToChangeAnXMMRegister) {
    struct Target {
        SAFETYHOOK_NOINLINE static float SAFETYHOOK_FASTCALL add_42(float a) { return a + 0.42f; }
    };

    using Add42Fn = float(SAFETYHOOK_FASTCALL*)(float);
    // Force a real indirect call so MinGW Release cannot optimize around runtime patching.
    Add42Fn volatile add_42 = Target::add_42;

    EXPECT_FLOAT_EQ(add_42(0.0f), 0.42f);

    SafetyHookMid hook;

    struct Hook {
        static void add_42(SafetyHookContext& ctx) { ctx.xmm0.f32[0] = 1337.0f - 0.42f; }
    };

    auto hook_result = SafetyHookMid::create(Target::add_42, Hook::add_42);

    ASSERT_TRUE(hook_result.has_value());

    hook = std::move(*hook_result);

    EXPECT_FLOAT_EQ(add_42(1.0f), 1337.0f);

    hook.reset();

    EXPECT_FLOAT_EQ(add_42(2.0f), 2.42f);
}
#endif

TEST(MidHook, MidHookEnableAndDisable) {
    struct Target {
        SAFETYHOOK_NOINLINE static int SAFETYHOOK_FASTCALL add_42(int a) {
            volatile int b = a;
            return b + 42;
        }
    };

    using Add42Fn = int(SAFETYHOOK_FASTCALL*)(int);
    // Force a real indirect call so MinGW Release cannot optimize around runtime patching.
    Add42Fn volatile add_42 = Target::add_42;

    EXPECT_EQ(add_42(0), 42);
    EXPECT_EQ(add_42(1), 43);
    EXPECT_EQ(add_42(2), 44);

    SafetyHookMid hook;

    struct Hook {
        static void add_42(SafetyHookContext& ctx) {
#if SAFETYHOOK_OS_WINDOWS
#if SAFETYHOOK_ARCH_X86_64
            ctx.rcx = 1337 - 42;
#elif SAFETYHOOK_ARCH_X86_32
            ctx.ecx = 1337 - 42;
#endif
#elif SAFETYHOOK_OS_LINUX
#if SAFETYHOOK_ARCH_X86_64
            ctx.rdi = 1337 - 42;
#elif SAFETYHOOK_ARCH_X86_32
            *reinterpret_cast<int*>(ctx.esp + 4) = 1337 - 42;
#endif
#endif
        }
    };

    auto hook_result = SafetyHookMid::create(Target::add_42, Hook::add_42, SafetyHookMid::StartDisabled);

    ASSERT_TRUE(hook_result.has_value());

    hook = std::move(*hook_result);

    EXPECT_EQ(add_42(0), 42);
    EXPECT_EQ(add_42(1), 43);
    EXPECT_EQ(add_42(2), 44);

    ASSERT_TRUE(hook.enable().has_value());

    EXPECT_EQ(add_42(1), 1337);
    EXPECT_EQ(add_42(2), 1337);
    EXPECT_EQ(add_42(3), 1337);

    ASSERT_TRUE(hook.disable().has_value());

    EXPECT_EQ(add_42(0), 42);
    EXPECT_EQ(add_42(1), 43);
    EXPECT_EQ(add_42(2), 44);

    hook.reset();

    EXPECT_EQ(add_42(0), 42);
    EXPECT_EQ(add_42(1), 43);
    EXPECT_EQ(add_42(2), 44);
}

#if SAFETYHOOK_ARCH_X86_64 && SAFETYHOOK_OS_WINDOWS
namespace {
constexpr unsigned long long kDirectionFlag = 0x400;
volatile int g_df_seen_in_callback = -1;
} // namespace

#ifdef _MSC_VER
#include <intrin.h>

static unsigned long long read_flags() {
    return __readeflags();
}

static void write_flags(unsigned long long value) {
    __writeeflags(value);
}
#else
// gcc (mingw) has no __readeflags; it only exposes the builtins.
static unsigned long long read_flags() {
    return __builtin_ia32_readeflags_u64();
}

static void write_flags(unsigned long long value) {
    __builtin_ia32_writeeflags_u64(value);
}
#endif

// The Windows x64 ABI requires DF=0 on entry to any function, so the stub must clear it before calling the callback.
TEST(MidHook, CallbackRunsWithDirectionFlagClear) {
    struct Target {
        SAFETYHOOK_NOINLINE static int SAFETYHOOK_FASTCALL add_42(int a) { return a + 42; }
    };

    using Add42Fn = int(SAFETYHOOK_FASTCALL*)(int);
    Add42Fn volatile add_42 = Target::add_42;

    struct Hook {
        static void on_hit(SafetyHookContext& ctx) {
            g_df_seen_in_callback = (read_flags() & kDirectionFlag) ? 1 : 0;
            // The saved flags must still be the caller's flags (DF=1) so they are restored on exit.
            if (!(ctx.rflags & kDirectionFlag)) {
                g_df_seen_in_callback = 2;
            }
        }
    };

    auto hook_result = SafetyHookMid::create(Target::add_42, Hook::on_hit);
    ASSERT_TRUE(hook_result.has_value());
    auto hook = std::move(*hook_result);

    g_df_seen_in_callback = -1;
    write_flags(read_flags() | kDirectionFlag);
    const int result = add_42(1);
    const bool df_after = (read_flags() & kDirectionFlag) != 0;
    write_flags(read_flags() & ~kDirectionFlag);

    EXPECT_EQ(result, 43);
    EXPECT_EQ(g_df_seen_in_callback, 0) << "callback entered with DF=1 (or saved rflags lost DF)";
    EXPECT_TRUE(df_after) << "caller's DF must be restored on exit";
}
#endif
