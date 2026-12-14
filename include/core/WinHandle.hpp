#pragma once

#include <windows.h>
#include <ntsecapi.h>
#include <memory>

namespace winsidshift {

struct HandleDeleter {
    void operator()(HANDLE h) const noexcept {
        if (h != nullptr && h != INVALID_HANDLE_VALUE) {
            ::CloseHandle(h);
        }
    }
};
using UniqueHandle = std::unique_ptr<void, HandleDeleter>;

struct RegKeyDeleter {
    void operator()(HKEY key) const noexcept {
        if (key != nullptr) {
            ::RegCloseKey(key);
        }
    }
};
using UniqueRegKey = std::unique_ptr<HKEY__, RegKeyDeleter>;

struct ScHandleDeleter {
    void operator()(SC_HANDLE h) const noexcept {
        if (h != nullptr) {
            ::CloseServiceHandle(h);
        }
    }
};
using UniqueScHandle = std::unique_ptr<SC_HANDLE__, ScHandleDeleter>;

struct LsaHandleDeleter {
    void operator()(LSA_HANDLE h) const noexcept {
        if (h != nullptr) {
            ::LsaClose(h);
        }
    }
};
using UniqueLsaHandle = std::unique_ptr<void, LsaHandleDeleter>;

struct LsaMemoryDeleter {
    void operator()(void* ptr) const noexcept {
        if (ptr != nullptr) {
            ::LsaFreeMemory(ptr);
        }
    }
};
using UniqueLsaMemory = std::unique_ptr<void, LsaMemoryDeleter>;

struct LocalMemDeleter {
    void operator()(void* ptr) const noexcept {
        if (ptr != nullptr) {
            ::LocalFree(ptr);
        }
    }
};

template <typename T = void>
using UniqueLocalMem = std::unique_ptr<T, LocalMemDeleter>;

struct FindHandleDeleter {
    void operator()(HANDLE h) const noexcept {
        if (h != nullptr && h != INVALID_HANDLE_VALUE) {
            ::FindClose(h);
        }
    }
};
using UniqueFindHandle = std::unique_ptr<void, FindHandleDeleter>;

} // namespace winsidshift
