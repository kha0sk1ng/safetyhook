#include <gtest/gtest.h>
#include <safetyhook.hpp>

TEST(Allocator, AllocatorReusesFreedMemory) {
    const auto allocator = safetyhook::Allocator::create();
    auto first_allocation = allocator->allocate(128);

    ASSERT_TRUE(first_allocation.has_value());

    const auto first_allocation_address = first_allocation->address();
    const auto second_allocation = allocator->allocate(256);

    ASSERT_TRUE(second_allocation.has_value());
    EXPECT_NE(second_allocation->address(), first_allocation_address);

    first_allocation->free();

    const auto third_allocation = allocator->allocate(64);

    ASSERT_TRUE(third_allocation.has_value());
    EXPECT_EQ(third_allocation->address(), first_allocation_address);

    const auto fourth_allocation = allocator->allocate(64);

    ASSERT_TRUE(fourth_allocation.has_value());
    EXPECT_EQ(fourth_allocation->address(), third_allocation->address() + 64);
}

#ifdef _WIN32
#include <Windows.h>

namespace {
constexpr size_t K64 = 0x10000;

// A 2 MiB address window split into reserved guard pieces so tests know exactly where the free holes are.
// Pieces are reserved at granule-aligned addresses; the free tail of a granule that holds a small reservation
// is reported as MEM_FREE with an unaligned start, which is what the unaligned-hole test relies on.
class Window {
public:
    Window() {
        // Find a free 2 MiB range, then give it back and re-reserve pieces of it at exact addresses.
        auto* p = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x200000, MEM_RESERVE, PAGE_NOACCESS));
        EXPECT_NE(p, nullptr);
        if (p == nullptr)
            return;
        VirtualFree(p, 0, MEM_RELEASE);
        m_base = p;
    }

    ~Window() {
        for (auto* piece : m_pieces)
            VirtualFree(piece, 0, MEM_RELEASE);
    }

    Window(const Window&) = delete;
    Window& operator=(const Window&) = delete;

    uint8_t* at(size_t offset) const { return m_base + offset; }

    void reserve(size_t offset, size_t size) {
        auto* p = static_cast<uint8_t*>(VirtualAlloc(at(offset), size, MEM_RESERVE, PAGE_NOACCESS));
        ASSERT_EQ(p, at(offset));
        m_pieces.push_back(p);
    }

private:
    uint8_t* m_base{};
    std::vector<uint8_t*> m_pieces{};
};
} // namespace

// The only aligned free block lies inside a hole whose start is not granule aligned (it follows a 4 KiB
// reservation). The forward search must align up inside the hole instead of probing the unaligned start.
TEST(Allocator, FindsAlignedBlockInHoleWithUnalignedStart) {
    Window w;
    ASSERT_NE(w.at(0), nullptr);
    w.reserve(0, 0x110000);       // guard below
    w.reserve(0x110000, 0x1000);  // desired address; leaves [0x111000, 0x120000) free (unaligned start)
    w.reserve(0x130000, 0xD0000); // guard above
    // Free: [0x111000, 0x130000). Aligned 64 KiB blocks: 0x120000 only.

    const auto allocator = safetyhook::Allocator::create();
    auto result = allocator->allocate_near({w.at(0x110000)}, K64, 0x20000);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->data(), w.at(0x120000));
}

// The nearest free granule is too small for the request; the backward search must keep stepping down past a
// failed attempt in a free region (AllocationBase of a free region is 0) and find the larger hole below.
TEST(Allocator, BackwardSearchContinuesPastFreeRegion) {
    Window w;
    ASSERT_NE(w.at(0), nullptr);
    w.reserve(0, 0x100000); // guard below
    // Free: [0x100000, 0x120000) -- the only 128 KiB block.
    w.reserve(0x120000, 0x1000);  // leaves [0x121000, 0x130000) free
    w.reserve(0x130000, 0x1000);  // desired address; leaves [0x131000, 0x140000) free
    w.reserve(0x140000, 0xC0000); // guard above

    const auto allocator = safetyhook::Allocator::create();
    auto result = allocator->allocate_near({w.at(0x130000)}, 2 * K64, 0x40000);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->data(), w.at(0x100000));
}

// Two separate OS allocations that are adjacent in memory: freeing a block at the start of the second one
// must return it to the second allocation's freelist, not extend the first one's.
TEST(Allocator, FreeAtAdjacentBlockBoundaryGoesToCorrectMemory) {
    Window w;
    ASSERT_NE(w.at(0), nullptr);
    w.reserve(0, 0x100000);       // guard below
    w.reserve(0x120000, 0xE0000); // guard above; free hole is exactly [0x100000, 0x120000)

    const auto allocator = safetyhook::Allocator::create();
    const std::vector<uint8_t*> target{w.at(0x100000)};
    constexpr size_t dist = 0x30000;

    auto a = allocator->allocate_near(target, 40 * 1024, dist);
    ASSERT_TRUE(a.has_value());
    ASSERT_EQ(a->data(), w.at(0x100000));

    auto b = allocator->allocate_near(target, 40 * 1024, dist);
    ASSERT_TRUE(b.has_value());
    ASSERT_EQ(b->data(), w.at(0x110000)); // new OS block, adjacent to the first

    b->free();

    // 60 KiB must come from the second block (64 KiB free there), never from a freelist that spans both.
    auto c = allocator->allocate_near(target, 60 * 1024, dist);
    ASSERT_TRUE(c.has_value());
    EXPECT_EQ(c->data(), w.at(0x110000));
}
#endif
