#include <algorithm>
#include <functional>
#include <limits>

#include "safetyhook/common.hpp"
#include "safetyhook/os.hpp"
#include "safetyhook/utility.hpp"

#include "safetyhook/allocator.hpp"

namespace safetyhook {
Allocation::Allocation(Allocation&& other) noexcept {
    *this = std::move(other);
}

Allocation& Allocation::operator=(Allocation&& other) noexcept {
    if (this != &other) {
        free();

        m_allocator = std::move(other.m_allocator);
        m_address = other.m_address;
        m_size = other.m_size;

        other.m_address = nullptr;
        other.m_size = 0;
    }

    return *this;
}

Allocation::~Allocation() {
    free();
}

void Allocation::free() {
    if (m_allocator && m_address != nullptr && m_size != 0) {
        m_allocator->free(m_address, m_size);
        m_address = nullptr;
        m_size = 0;
        m_allocator.reset();
    }
}

Allocation::Allocation(std::shared_ptr<Allocator> allocator, uint8_t* address, size_t size) noexcept
    : m_allocator{std::move(allocator)}, m_address{address}, m_size{size} {
}

std::shared_ptr<Allocator> Allocator::global() {
    static std::weak_ptr<Allocator> global_allocator{};
    static std::mutex global_allocator_mutex{};

    std::scoped_lock lock{global_allocator_mutex};

    if (auto allocator = global_allocator.lock()) {
        return allocator;
    }

    auto allocator = Allocator::create();

    global_allocator = allocator;

    return allocator;
}

std::shared_ptr<Allocator> Allocator::create() {
    return std::shared_ptr<Allocator>{new Allocator{}};
}

std::expected<Allocation, Allocator::Error> Allocator::allocate(size_t size) {
    return allocate_near({}, size, std::numeric_limits<size_t>::max());
}

std::expected<Allocation, Allocator::Error> Allocator::allocate_near(
    const std::vector<uint8_t*>& desired_addresses, size_t size, size_t max_distance) {
    std::scoped_lock lock{m_mutex};
    return internal_allocate_near(desired_addresses, size, max_distance);
}

void Allocator::free(uint8_t* address, size_t size) {
    std::scoped_lock lock{m_mutex};
    return internal_free(address, size);
}

std::expected<Allocation, Allocator::Error> Allocator::internal_allocate_near(
    const std::vector<uint8_t*>& desired_addresses, size_t size, size_t max_distance) {
    // Align to 2 bytes to pass MFP virtual method check
    // See https://itanium-cxx-abi.github.io/cxx-abi/abi.html#member-function-pointers
    size_t aligned_size = align_up(size, 2);

    // First search through our list of allocations for a free block that is large
    // enough.
    for (const auto& allocation : m_memory) {
        if (allocation->size < aligned_size) {
            continue;
        }

        for (auto node = allocation->freelist.get(); node != nullptr; node = node->next.get()) {
            // Enough room?
            if (static_cast<size_t>(node->end - node->start) < aligned_size) {
                continue;
            }

            const auto address = node->start;

            // Close enough?
            if (!in_range(address, desired_addresses, max_distance)) {
                continue;
            }

            node->start += aligned_size;

            return Allocation{shared_from_this(), address, size};
        }
    }

    // If we didn't find a free block, we need to allocate a new one.
    auto allocation_size = align_up(aligned_size, system_info().allocation_granularity);
    auto allocation_address = allocate_nearby_memory(desired_addresses, allocation_size, max_distance);

    if (!allocation_address) {
        return std::unexpected{allocation_address.error()};
    }

    auto& allocation = m_memory.emplace_back(new Memory);

    allocation->address = *allocation_address;
    allocation->size = allocation_size;
    allocation->freelist = std::make_unique<FreeNode>();
    allocation->freelist->start = *allocation_address + aligned_size;
    allocation->freelist->end = *allocation_address + allocation_size;

    return Allocation{shared_from_this(), *allocation_address, size};
}

void Allocator::internal_free(uint8_t* address, size_t size) {
    // See internal_allocate_near
    size = align_up(size, 2);

    for (const auto& allocation : m_memory) {
        if (allocation->address > address || allocation->address + allocation->size <= address) {
            continue;
        }

        // Find the right place for our new freenode.
        FreeNode* prev{};

        for (auto node = allocation->freelist.get(); node != nullptr; prev = node, node = node->next.get()) {
            if (node->start > address) {
                break;
            }
        }

        // Add new freenode.
        auto free_node = std::make_unique<FreeNode>();

        free_node->start = address;
        free_node->end = address + size;

        if (prev == nullptr) {
            free_node->next.swap(allocation->freelist);
            allocation->freelist.swap(free_node);
        } else {
            free_node->next.swap(prev->next);
            prev->next.swap(free_node);
        }

        combine_adjacent_freenodes(*allocation);
        break;
    }
}

void Allocator::combine_adjacent_freenodes(Memory& memory) {
    for (auto prev = memory.freelist.get(), node = prev; node != nullptr; node = node->next.get()) {
        if (prev->end == node->start) {
            prev->end = node->end;
            prev->next.swap(node->next);
            node->next.reset();
            node = prev;
        } else {
            prev = node;
        }
    }
}

std::expected<uint8_t*, Allocator::Error> Allocator::allocate_nearby_memory(
    const std::vector<uint8_t*>& desired_addresses, size_t size, size_t max_distance) {
    if (desired_addresses.empty()) {
        if (auto result = vm_allocate(nullptr, size, VM_ACCESS_RWX)) {
            return result.value();
        }

        return std::unexpected{Error::BAD_VIRTUAL_ALLOC};
    }

    auto attempt_allocation = [&](uint8_t* p) -> uint8_t* {
        if (!in_range(p, desired_addresses, max_distance)) {
            return nullptr;
        }

        if (auto result = vm_allocate(p, size, VM_ACCESS_RWX)) {
            return result.value();
        }

        return nullptr;
    };

    auto si = system_info();
    auto desired_address = desired_addresses[0];
    auto search_start = si.min_address;
    auto search_end = si.max_address;

    if (static_cast<size_t>(desired_address - search_start) > max_distance) {
        search_start = desired_address - max_distance;
    }

    if (static_cast<size_t>(search_end - desired_address) > max_distance) {
        search_end = desired_address + max_distance;
    }

    search_start = std::max(search_start, si.min_address);
    search_end = std::min(search_end, si.max_address);
    desired_address = align_up(desired_address, si.allocation_granularity);
    // On Windows, vm_query reports RegionSize from align_down(p, page_size) to the end of the region, with
    // AllocationBase == 0 for free regions. On Linux, vm_query reports the full region starting at mbi.address.
    // A candidate block is only tried when it is aligned and fits entirely inside the free region.

    // Search backwards from the desired_address.
    for (auto p = desired_address; p > search_start && in_range(p, desired_addresses, max_distance);) {
        auto result = vm_query(p);

        if (!result) {
            break;
        }

        const auto& mbi = result.value();

        if (!mbi.is_free) {
            // Continue below the allocation that contains p.
            if (mbi.address == nullptr) {
                break;
            }

            p = align_down(mbi.address - 1, si.allocation_granularity);
            continue;
        }

        const auto p_addr = reinterpret_cast<uintptr_t>(p);
#if SAFETYHOOK_OS_WINDOWS
        // p is granule-aligned (and thus page-aligned), so mbi.size is already measured from p.
        const auto remaining = mbi.size;
#else
        const auto base = reinterpret_cast<uintptr_t>(mbi.address);
        const auto remaining = (p_addr >= base && mbi.size > p_addr - base) ? (mbi.size - (p_addr - base)) : 0;
#endif

        if (remaining >= size) {
            if (auto allocation_address = attempt_allocation(p); allocation_address != nullptr) {
                return allocation_address;
            }
        }

        if (p_addr < si.allocation_granularity) {
            break;
        }

        // The region start of a free region is unknown on Windows, so step down one granule at a time.
        p = reinterpret_cast<uint8_t*>(p_addr - si.allocation_granularity);
    }

    // Search forwards from the desired_address.
    const auto search_end_addr = reinterpret_cast<uintptr_t>(search_end);

    for (auto p = desired_address; p < search_end && in_range(p, desired_addresses, max_distance);) {
        auto result = vm_query(p);

        if (!result) {
            break;
        }

        const auto& mbi = result.value();
        const auto p_addr = reinterpret_cast<uintptr_t>(p);
#if SAFETYHOOK_OS_WINDOWS
        const auto base = reinterpret_cast<uintptr_t>(align_down(p, si.page_size));
#else
        const auto base = reinterpret_cast<uintptr_t>(mbi.address);
#endif

        if (mbi.size == 0 || mbi.size > std::numeric_limits<uintptr_t>::max() - base) {
            break;
        }

        const auto region_end_addr = base + mbi.size;

        if (region_end_addr <= p_addr) {
            break;
        }

        if (mbi.is_free) {
            // The region may start at an unaligned address, so use the first aligned block inside it.
            const auto candidate_addr = align_up(p_addr, si.allocation_granularity);

            if (candidate_addr >= p_addr && candidate_addr < region_end_addr &&
                region_end_addr - candidate_addr >= size) {
                if (auto allocation_address = attempt_allocation(reinterpret_cast<uint8_t*>(candidate_addr));
                    allocation_address != nullptr) {
                    return allocation_address;
                }
            }
        }

        if (region_end_addr >= search_end_addr) {
            break;
        }

        p = reinterpret_cast<uint8_t*>(region_end_addr);
    }

    return std::unexpected{Error::NO_MEMORY_IN_RANGE};
}

bool Allocator::in_range(uint8_t* address, const std::vector<uint8_t*>& desired_addresses, size_t max_distance) {
    return std::all_of(desired_addresses.begin(), desired_addresses.end(), [&](const auto& desired_address) {
        const size_t delta = (address > desired_address) ? address - desired_address : desired_address - address;
        return delta <= max_distance;
    });
}

Allocator::Memory::~Memory() {
    vm_free(address);
}
} // namespace safetyhook