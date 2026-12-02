#include <string_view>

#include <gtest/gtest.h>

#include <safetyhook.hpp>

TEST(ErrorNames, InlineHookErrorsHaveReadableNames) {
    uint8_t* ip = nullptr;

    EXPECT_EQ(
        std::string_view{
            safetyhook::InlineHook::Error::bad_allocation(safetyhook::Allocator::Error::NO_MEMORY_IN_RANGE).name()},
        "bad_allocation");
    EXPECT_EQ(std::string_view{safetyhook::InlineHook::Error::failed_to_decode_instruction(ip).name()},
        "failed_to_decode_instruction");
    EXPECT_EQ(std::string_view{safetyhook::InlineHook::Error::short_jump_in_trampoline(ip).name()},
        "short_jump_in_trampoline");
    EXPECT_EQ(std::string_view{safetyhook::InlineHook::Error::ip_relative_instruction_out_of_range(ip).name()},
        "ip_relative_instruction_out_of_range");
    EXPECT_EQ(std::string_view{safetyhook::InlineHook::Error::unsupported_instruction_in_trampoline(ip).name()},
        "unsupported_instruction_in_trampoline");
    EXPECT_EQ(std::string_view{safetyhook::InlineHook::Error::failed_to_unprotect(ip).name()}, "failed_to_unprotect");
    EXPECT_EQ(std::string_view{safetyhook::InlineHook::Error::not_enough_space(ip).name()}, "not_enough_space");
    EXPECT_EQ(std::string_view{safetyhook::InlineHook::Error::target_modified(ip).name()}, "target_modified");
}

TEST(ErrorNames, MidHookErrorNamesTheInnerInlineHookError) {
    const auto bad_alloc = safetyhook::MidHook::Error::bad_allocation(safetyhook::Allocator::Error::BAD_VIRTUAL_ALLOC);
    EXPECT_EQ(std::string_view{bad_alloc.name()}, "bad_allocation");

    const auto inner =
        safetyhook::MidHook::Error::bad_inline_hook(safetyhook::InlineHook::Error::not_enough_space(nullptr));
    EXPECT_EQ(std::string_view{inner.name()}, "bad_inline_hook:not_enough_space");
}
