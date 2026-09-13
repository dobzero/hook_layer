#pragma once

#include <unordered_map>
#include <filesystem>
#include <stdint.h>
#include <string>

class BaseLibrary {
public:
    BaseLibrary(const char * lib_name, bool preload_symbols=true);
    ~BaseLibrary();

    void * locate_addr_of(const char * symbol_name);
    explicit operator bool() const {
        return lib_fd > 0;
    }

private:
    std::unordered_map<std::string, std::pair<void *, size_t>> symbol_lookup;
    uintptr_t valid_lib=0, lib_text_offset=0;

    int lib_fd=0;
    std::optional<std::filesystem::path> installed_lib_path;
};
