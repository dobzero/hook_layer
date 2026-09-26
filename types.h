#pragma once
#include <unordered_map>
#include <optional>
#include <cstdint>
#include <string>
#include <vector>
#include <array>

namespace hook_layer {

enum class InstructionType {
    Other /* anything else */, B, BL, B_COND, CBZ, CBNZ, TBZ, TBNZ, ADR, ADRP, LDR, LDRSW
};
enum class InstructionClassLevel {
    Normal, // no dependencies, could be copied without problems
    PcRelative, // branches are also pc relative
    Branch
};
struct Arm64_Instruction {
    uint32_t inst_arch=0;

    InstructionType type_{};
    InstructionClassLevel class_level{};

};
class Decoder {
public:
    Decoder(uint64_t pc, uint32_t *, size_t size);


    static InstructionType get_instruction_type(uint32_t inst);
    static InstructionClassLevel get_instruction_class(InstructionType type);

    [[nodiscard]] std::pair<std::array<uint32_t, 5>, size_t> fix_instruction_with_pc(uint32_t instruction, uint64_t from_pc, uint64_t to_pc) const;

    Arm64_Instruction from_void(void * rx_func_addr) const;

    std::unordered_map<uint64_t, Arm64_Instruction> decoded_instructions;
};
enum class InstallationType {
    LinkBranch,
    ArbitraryBranch,
};

struct Trampoline_Info {
    void *begin;
    size_t length; // count of instructions used by this trampoline
    void * origin; // allow uninstall later

    std::array<uint32_t, 20> backup;
    size_t backup_length;

    InstallationType installation_type;

    auto & emplace_back(const uint32_t value) {
        return static_cast<uint32_t*>(begin)[length++]=value;
    }
    auto & emplace_backup(const uint32_t value) {
        return backup[backup_length++]=value;
    }
};

class Relocator {
public:
    explicit Relocator(size_t min_size, size_t trampoline_size=4096*2);

    void resize();
    void * reallocate_block(void * rx_func_addr, void * replace_func, const Decoder & irs_addr, const std::string &func_addr_name);

    void erase_block(void * rx_func_addr);
    [[nodiscard]] auto already_in(const std::string &trampoline_name) const {
        return trampoline_map.contains(trampoline_name);
    }

private:
    void * get_trampoline(size_t tr_i=0);

    void *trampolines=nullptr; // mmap with X bit set
    size_t min_trampoline_size;
    size_t capacity;

    std::unordered_map<std::string, Trampoline_Info> trampoline_map;
};

class Hook {
public:
    explicit Hook(size_t install_n_hooks);

    auto install_hook_type(auto rx_func_addr, auto replace_func, auto trampoline) {
        install_hook(reinterpret_cast<void *>(rx_func_addr), reinterpret_cast<void *>(replace_func), reinterpret_cast<void **>(trampoline));
    }
    bool install_hook(void * rx_func_addr, void * replace_func, void **trampoline);
    void remove_hook(void * rx_func_addr);
private:
    static size_t offset_of_ret(const uint32_t * p_addr);

    std::optional<Relocator> relocator;
};
}
