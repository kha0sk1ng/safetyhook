#include <atomic>
#include <map>
#include <memory>
#include <mutex>

#include "safetyhook/common.hpp"
#include "safetyhook/utility.hpp"

#if SAFETYHOOK_OS_WINDOWS

#ifndef NOMINMAX
#define NOMINMAX
#endif

#if __has_include(<Windows.h>)
#include <Windows.h>
#elif __has_include(<windows.h>)
#include <windows.h>
#else
#error "Windows.h not found"
#endif

#include "safetyhook/os.hpp"

namespace safetyhook {
std::expected<uint8_t*, OsError> vm_allocate(uint8_t* address, size_t size, VmAccess access) {
    DWORD protect = 0;

    if (access == VM_ACCESS_R) {
        protect = PAGE_READONLY;
    } else if (access == VM_ACCESS_RW) {
        protect = PAGE_READWRITE;
    } else if (access == VM_ACCESS_RX) {
        protect = PAGE_EXECUTE_READ;
    } else if (access == VM_ACCESS_RWX) {
        protect = PAGE_EXECUTE_READWRITE;
    } else {
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    auto* result = VirtualAlloc(address, size, MEM_COMMIT | MEM_RESERVE, protect);

    if (result == nullptr) {
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    return static_cast<uint8_t*>(result);
}

void vm_free(uint8_t* address) {
    VirtualFree(address, 0, MEM_RELEASE);
}

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, VmAccess access) {
    DWORD protect = 0;

    if (access == VM_ACCESS_R) {
        protect = PAGE_READONLY;
    } else if (access == VM_ACCESS_RW) {
        protect = PAGE_READWRITE;
    } else if (access == VM_ACCESS_RX) {
        protect = PAGE_EXECUTE_READ;
    } else if (access == VM_ACCESS_RWX) {
        protect = PAGE_EXECUTE_READWRITE;
    } else {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return vm_protect(address, size, protect);
}

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, uint32_t protect) {
    DWORD old_protect = 0;

    if (VirtualProtect(address, size, protect, &old_protect) == FALSE) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return old_protect;
}

std::expected<VmBasicInfo, OsError> vm_query(uint8_t* address) {
    MEMORY_BASIC_INFORMATION mbi{};
    auto result = VirtualQuery(address, &mbi, sizeof(mbi));

    if (result == 0) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    VmAccess access{};
    access.read = (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0;
    access.write = (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) != 0;
    access.execute = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0;

    VmBasicInfo info{};
    info.address = static_cast<uint8_t*>(mbi.AllocationBase);
    info.size = mbi.RegionSize;
    info.access = access;
    info.is_free = mbi.State == MEM_FREE;

    return info;
}

bool vm_is_readable(uint8_t* address, size_t size) {
    return IsBadReadPtr(address, size) == FALSE;
}

bool vm_is_writable(uint8_t* address, size_t size) {
    return IsBadWritePtr(address, size) == FALSE;
}

bool vm_is_executable(uint8_t* address) {
    // Check if the address is in a valid module allowing us to potentially skip a heavier memory query.
    HMODULE image{};
    if (!GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPTSTR>(address), &image) ||
        image == nullptr) {
        return vm_query(address).value_or(VmBasicInfo{}).access.execute;
    }

    // Just check if the section is executable.
    const auto* image_base = reinterpret_cast<uint8_t*>(image);
    const auto* dos_hdr = reinterpret_cast<const IMAGE_DOS_HEADER*>(image_base);

    if (dos_hdr->e_magic != IMAGE_DOS_SIGNATURE) {
        return vm_query(address).value_or(VmBasicInfo{}).access.execute;
    }

    const auto* nt_hdr = reinterpret_cast<const IMAGE_NT_HEADERS*>(image_base + dos_hdr->e_lfanew);

    if (nt_hdr->Signature != IMAGE_NT_SIGNATURE) {
        return vm_query(address).value_or(VmBasicInfo{}).access.execute;
    }

    const auto* section = IMAGE_FIRST_SECTION(nt_hdr);

    for (auto i = 0; i < nt_hdr->FileHeader.NumberOfSections; ++i, ++section) {
        if (address >= image_base + section->VirtualAddress &&
            address < image_base + section->VirtualAddress + section->Misc.VirtualSize) {
            return (section->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        }
    }

    return vm_query(address).value_or(VmBasicInfo{}).access.execute;
}

SystemInfo system_info() {
    SystemInfo info{};

    SYSTEM_INFO si{};
    GetSystemInfo(&si);

    info.page_size = si.dwPageSize;
    info.allocation_granularity = si.dwAllocationGranularity;
    info.min_address = static_cast<uint8_t*>(si.lpMinimumApplicationAddress);
    info.max_address = static_cast<uint8_t*>(si.lpMaximumApplicationAddress);

    return info;
}

struct TrapInfo {
    uint8_t* from_page_start;
    uint8_t* from_page_end;
    uint8_t* from;
    uint8_t* to_page_start;
    uint8_t* to_page_end;
    uint8_t* to;
    size_t from_len;
    size_t to_len;
    std::vector<IpMapping> mappings;
    // The window is over. A thread can still be delivered an execute fault that was raised while the pages were not
    // executable, so a closed trap keeps redirecting threads, but only for execute faults. Everything else, such as a
    // genuine write fault on the page, must reach the thread's own handlers.
    bool closed;
};

class TrapManager final {
public:
    static std::mutex mutex;
    static std::unique_ptr<TrapManager> instance;
    // Set during static destruction under mutex; trap_threads then runs without a trap instead of recreating the VEH.
    static bool is_destructed;
    // Counts threads currently inside trap_handler so shutdown() can wait for them before module unload.
    static std::atomic<size_t> active_handlers;

    TrapManager() { m_trap_veh = AddVectoredExceptionHandler(1, trap_handler); }
    ~TrapManager() {
        if (m_trap_veh != nullptr) {
            RemoveVectoredExceptionHandler(m_trap_veh);
        }
    }

    TrapManager(const TrapManager&) = delete;
    TrapManager& operator=(const TrapManager&) = delete;

    TrapInfo* find_trap(uint8_t* address, bool closed) {
        auto search = std::find_if(m_traps.begin(), m_traps.end(), [address, closed](auto& trap) {
            return trap.second.closed == closed && address >= trap.second.from &&
                   address < trap.second.from + trap.second.from_len;
        });

        if (search == m_traps.end()) {
            return nullptr;
        }

        return &search->second;
    }

    TrapInfo* find_trap_page(uint8_t* address, bool closed) {
        auto search = std::find_if(m_traps.begin(), m_traps.end(), [address, closed](auto& trap) {
            return trap.second.closed == closed && address >= trap.second.from_page_start &&
                   address < trap.second.from_page_end;
        });

        if (search != m_traps.end()) {
            return &search->second;
        }

        search = std::find_if(m_traps.begin(), m_traps.end(), [address, closed](auto& trap) {
            return trap.second.closed == closed && address >= trap.second.to_page_start &&
                   address < trap.second.to_page_end;
        });

        if (search != m_traps.end()) {
            return &search->second;
        }

        return nullptr;
    }

    void add_trap(uint8_t* from, size_t from_len, uint8_t* to, size_t to_len, size_t page_size,
        std::span<const IpMapping> mappings) {
        TrapInfo info{};
        info.from_page_start = align_down(from, page_size);
        info.from_page_end = align_up(from + from_len, page_size);
        info.from = from;
        info.to_page_start = align_down(to, page_size);
        info.to_page_end = align_up(to + to_len, page_size);
        info.to = to;
        info.from_len = from_len;
        info.to_len = to_len;
        info.mappings.assign(mappings.begin(), mappings.end());

        // Windows are serialized, so every other trap is closed. Drop older closed traps whose patched or trampoline
        // byte ranges overlap the new one (e.g. disable reversing enable, or a reused allocator slot), while keeping
        // unrelated hooks that merely share a 4 KiB page.
        std::erase_if(m_traps, [&info](const auto& entry) {
            const auto& other = entry.second;
            const auto overlaps = [](const uint8_t* a_start, const uint8_t* a_end, const uint8_t* b_start,
                                      const uint8_t* b_end) { return a_start < b_end && b_start < a_end; };

            return overlaps(info.from, info.from + info.from_len, other.from, other.from + other.from_len) ||
                   overlaps(info.from, info.from + info.from_len, other.to, other.to + other.to_len) ||
                   overlaps(info.to, info.to + info.to_len, other.from, other.from + other.from_len) ||
                   overlaps(info.to, info.to + info.to_len, other.to, other.to + other.to_len);
        });

        m_traps.insert_or_assign(from, std::move(info));
    }

    void close_trap(uint8_t* from, bool clear_mappings = false) {
        if (auto it = m_traps.find(from); it != m_traps.end()) {
            it->second.closed = true;

            if (clear_mappings) {
                it->second.mappings.clear();
                it->second.to_page_start = nullptr;
                it->second.to_page_end = nullptr;
            }
        }
    }

    void remove_trap(uint8_t* from) { m_traps.erase(from); }

private:
    std::map<uint8_t*, TrapInfo> m_traps;
    PVOID m_trap_veh{};

    static bool is_page_executable_now(uint8_t* address) {
        MEMORY_BASIC_INFORMATION mbi{};

        if (VirtualQuery(address, &mbi, sizeof(mbi)) == 0 || mbi.State != MEM_COMMIT) {
            return false;
        }

        constexpr DWORD exec_mask = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        return (mbi.Protect & exec_mask) != 0 && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0;
    }

    static void apply_mappings(PCONTEXT ctx, const TrapInfo& trap) {
#if SAFETYHOOK_ARCH_X86_64
        const auto initial_ip = ctx->Rip;
#elif SAFETYHOOK_ARCH_X86_32
        const auto initial_ip = ctx->Eip;
#endif
        for (const auto& mapping : trap.mappings) {
            if (initial_ip == reinterpret_cast<uintptr_t>(trap.from + mapping.from_offset)) {
                fix_ip(ctx, trap.from + mapping.from_offset, trap.to + mapping.to_offset);
                break;
            }
        }
    }

    static LONG CALLBACK trap_handler(PEXCEPTION_POINTERS exp) {
        struct ActiveGuard {
            ActiveGuard() { active_handlers.fetch_add(1, std::memory_order_acq_rel); }
            ~ActiveGuard() { active_handlers.fetch_sub(1, std::memory_order_release); }
        } active_guard;

        auto exception_code = exp->ExceptionRecord->ExceptionCode;

        if (exception_code != EXCEPTION_ACCESS_VIOLATION || exp->ExceptionRecord->NumberParameters < 2) {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        std::scoped_lock lock{mutex};

        // shutdown() may have released the instance while this handler was waiting for the lock.
        if (instance == nullptr) {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        // ExceptionInformation[0]: 0 = read, 1 = write, 8 = execute (DEP).
        constexpr ULONG_PTR execute_fault = 8;
        const bool exec_fault = exp->ExceptionRecord->ExceptionInformation[0] == execute_fault;
        auto* faulting_address = reinterpret_cast<uint8_t*>(exp->ExceptionRecord->ExceptionInformation[1]);

        // Check active (open) traps first so an open window on a shared page takes precedence over closed traps.
        if (auto* trap = instance->find_trap(faulting_address, false); trap != nullptr) {
            apply_mappings(exp->ContextRecord, *trap);
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        if (instance->find_trap_page(faulting_address, false) != nullptr) {
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        // Closed traps only handle late execute faults whose page is already executable again. If the page is currently
        // non-executable (e.g. freed and reused as data), let the genuine DEP fault reach normal exception handlers.
        if (!exec_fault || !is_page_executable_now(faulting_address)) {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        if (auto* trap = instance->find_trap(faulting_address, true); trap != nullptr) {
            if (!trap->mappings.empty() && is_page_executable_now(trap->to)) {
                apply_mappings(exp->ContextRecord, *trap);
            }

            return EXCEPTION_CONTINUE_EXECUTION;
        }

        if (instance->find_trap_page(faulting_address, true) != nullptr) {
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        return EXCEPTION_CONTINUE_SEARCH;
    }
};

std::mutex TrapManager::mutex;
std::unique_ptr<TrapManager> TrapManager::instance;
bool TrapManager::is_destructed = false;
std::atomic<size_t> TrapManager::active_handlers{0};

// Defined after TrapManager::instance, so it is destroyed first: from then on trap_threads stops creating traps.
static struct TrapManagerExitGuard {
    TrapManagerExitGuard() = default;
    TrapManagerExitGuard(const TrapManagerExitGuard&) = delete;
    TrapManagerExitGuard& operator=(const TrapManagerExitGuard&) = delete;
    ~TrapManagerExitGuard() {
        std::scoped_lock lock{TrapManager::mutex};
        TrapManager::is_destructed = true;
    }
} trap_manager_exit_guard;

void find_me() {
}

static std::mutex virtual_protect_mutex;

std::expected<void, OsError> trap_threads(uint8_t* from, uint8_t* to, size_t len, const std::function<void()>& run_fn) {
    std::vector<IpMapping> identity{};
    identity.reserve(len);

    for (size_t i = 0; i < len; i++) {
        identity.push_back({i, i});
    }

    return trap_threads(from, len, to, len, identity, run_fn);
}

std::expected<void, OsError> trap_threads(uint8_t* from, size_t from_len, uint8_t* to, size_t to_len,
    std::span<const IpMapping> mappings, const std::function<void()>& run_fn) {
    MEMORY_BASIC_INFORMATION find_me_mbi{};
    MEMORY_BASIC_INFORMATION from_mbi{};
    MEMORY_BASIC_INFORMATION to_mbi{};

    if (VirtualQuery(reinterpret_cast<void*>(find_me), &find_me_mbi, sizeof(find_me_mbi)) == 0 ||
        VirtualQuery(from, &from_mbi, sizeof(from_mbi)) == 0 || VirtualQuery(to, &to_mbi, sizeof(to_mbi)) == 0) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    if (from_mbi.State != MEM_COMMIT || to_mbi.State != MEM_COMMIT) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    auto new_protect = PAGE_READWRITE;

    if (from_mbi.AllocationBase == find_me_mbi.AllocationBase || to_mbi.AllocationBase == find_me_mbi.AllocationBase) {
        new_protect = PAGE_EXECUTE_READWRITE;
    }

    auto si = system_info();
    auto* from_page_start = align_down(from, si.page_size);
    auto* from_page_end = align_up(from + from_len, si.page_size);
    auto* vp_start = reinterpret_cast<uint8_t*>(&VirtualProtect);
    auto* vp_end = vp_start + 0x20;

    if (!(from_page_end < vp_start || vp_end < from_page_start)) {
        new_protect = PAGE_EXECUTE_READWRITE;
    }

    // Make sure we aren't working on a different address in the same memory page on a different thread.
    std::scoped_lock vp_lock{virtual_protect_mutex};

    // The trap must only live while the pages are unprotected. A stale trap would make the handler swallow
    // genuine access violations on those pages forever (the faulting thread spins on EXCEPTION_CONTINUE_EXECUTION).
    bool trapped = false;

    {
        std::scoped_lock lock{TrapManager::mutex};

        if (!TrapManager::is_destructed) {
            if (TrapManager::instance == nullptr) {
                TrapManager::instance = std::make_unique<TrapManager>();
            }

            TrapManager::instance->add_trap(from, from_len, to, to_len, si.page_size, mappings);
            trapped = true;
        }
    }

    enum class TrapDisposition {
        Remove,
        CloseWithoutMappings,
        Close,
    };

    struct TrapGuard {
        uint8_t* from;
        bool active;
        TrapDisposition disposition{TrapDisposition::Remove};

        ~TrapGuard() {
            if (!active) {
                return;
            }

            std::scoped_lock lock{TrapManager::mutex};

            if (TrapManager::instance == nullptr) {
                return;
            }

            switch (disposition) {
            case TrapDisposition::Remove:
                TrapManager::instance->remove_trap(from);
                break;
            case TrapDisposition::CloseWithoutMappings:
                TrapManager::instance->close_trap(from, true);
                break;
            case TrapDisposition::Close:
                TrapManager::instance->close_trap(from, false);
                break;
            }
        }
    } trap_guard{from, trapped};

    DWORD from_protect{};
    DWORD to_protect{};

    if (!VirtualProtect(from, from_len, new_protect, &from_protect)) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    // `from` is now unprotected, so even if `to` fails a thread may receive a late execute fault on `from`.
    trap_guard.disposition = TrapDisposition::CloseWithoutMappings;

    if (!VirtualProtect(to, to_len, new_protect, &to_protect)) {
        VirtualProtect(from, from_len, from_protect, &from_protect);
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    trap_guard.disposition = TrapDisposition::Close;

    if (run_fn) {
        run_fn();
    }

    // run_fn has already written the bytes, so the caller's change took effect and is reported as success. If the old
    // protection cannot be restored, fall back to RWX: new_protect may be PAGE_READWRITE, and leaving code pages
    // non-executable would crash the next thread that runs them.
    DWORD unused{};

    if (!VirtualProtect(to, to_len, to_protect, &unused)) {
        VirtualProtect(to, to_len, PAGE_EXECUTE_READWRITE, &unused);
    }

    if (!VirtualProtect(from, from_len, from_protect, &unused)) {
        VirtualProtect(from, from_len, PAGE_EXECUTE_READWRITE, &unused);
    }

    return {};
}

void shutdown() {
    std::unique_ptr<TrapManager> released;

    {
        // Serialize with trap_threads so the VEH is never removed while pages are non-executable.
        std::scoped_lock vp_lock{virtual_protect_mutex};
        std::scoped_lock lock{TrapManager::mutex};
        released = std::move(TrapManager::instance);
    }

    // Remove the VEH outside the locks so a handler already waiting on TrapManager::mutex sees a null instance and
    // exits without deadlocking, then wait for any in-flight handler calls to finish.
    released.reset();

    while (TrapManager::active_handlers.load(std::memory_order_acquire) != 0) {
        SwitchToThread();
    }
}

void fix_ip(ThreadContext thread_ctx, uint8_t* old_ip, uint8_t* new_ip) {
    auto* ctx = reinterpret_cast<CONTEXT*>(thread_ctx);

#if SAFETYHOOK_ARCH_X86_64
    auto ip = ctx->Rip;
#elif SAFETYHOOK_ARCH_X86_32
    auto ip = ctx->Eip;
#endif

    if (ip == reinterpret_cast<uintptr_t>(old_ip)) {
        ip = reinterpret_cast<uintptr_t>(new_ip);
    }

#if SAFETYHOOK_ARCH_X86_64
    ctx->Rip = ip;
#elif SAFETYHOOK_ARCH_X86_32
    ctx->Eip = ip;
#endif
}

} // namespace safetyhook

#endif
