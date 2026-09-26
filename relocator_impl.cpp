#include "types.h"
#include "encoder.h"



#include <sys/mman.h>
#include <algorithm>
#include <ranges>



namespace hook_layer {
Relocator::Relocator(const size_t min_size, const size_t trampoline_size) :
    min_trampoline_size(trampoline_size), capacity(min_size) {

    resize();
}

void Relocator::resize() {
    const auto size=capacity*2;
    const auto trampoline_size=size*min_trampoline_size;

    void *trs=mmap(nullptr, trampoline_size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (trs==MAP_FAILED) {
        return;
    }
    trampolines=trs;
    capacity=size;
}

auto modify_rwx_address_for_store_data=[](auto func_addr, bool execute) {
    const auto memory_page = reinterpret_cast<uintptr_t>(func_addr)&0xFFFFFFFFFFFFF000;

    auto protection = PROT_READ | PROT_EXEC | (!execute?PROT_WRITE:0);
    mprotect(reinterpret_cast<void *>(memory_page), 8096, protection);
    if (execute)
        __builtin___clear_cache(
                reinterpret_cast<char *>(memory_page), reinterpret_cast<char *>(memory_page + 8096));
};

static auto install_hook(const InstallationType type, uint32_t *in_func, const uintptr_t target, auto &&callback) {
    uint64_t pc = target;

    size_t in_index=0;
    auto modify_origin = [&](const uint32_t emplace_value) {
        auto * target_origin = &in_func[in_index++];
        callback(*target_origin, reinterpret_cast<uintptr_t>(target_origin), pc);
        pc += 4;
        *target_origin=emplace_value;
    };

    modify_rwx_address_for_store_data(in_func, false);
    if (type!=InstallationType::ArbitraryBranch) {
        modify_origin(0xA9BF7BFD); // stp x29, x30, [sp, #-16]!
        modify_origin(0x910003FD); // mov x29, sp
        auto from_pc = reinterpret_cast<intptr_t>(in_func);
        modify_origin(BL(static_cast<intptr_t>(target)-from_pc-8 /* 8 because this bl instruction place + next pc instruction address */ ));

        modify_origin(0x910003BF); // mov sp, x29
        modify_origin(0xA8C17BFD); // ldp x29, x30, [sp], #16
        modify_origin(0xD65F03C0); // ret
    } else {
        modify_origin(MOVZ_X16_low16(target));

        for(size_t i=1;i<4;i++) {
            modify_origin (MOVK_X16(target >> (i * 16), i * 16));
        }

        modify_origin( BR_X16());
    }

    modify_rwx_address_for_store_data(in_func, true); // also flushes the i-cache
}

void * Relocator::reallocate_block(void *rx_func_addr, void *replace_func, const Decoder &irs_addr, const std::string &func_addr_name) {

    if (trampoline_map.contains(func_addr_name))
        return nullptr;
    auto &trampoline = trampoline_map[func_addr_name];
    trampoline=Trampoline_Info{
        .begin = get_trampoline(), .origin = rx_func_addr
    };

    auto *uint_rx_func = static_cast<uint32_t *>(rx_func_addr);
    const auto addr_diff=reinterpret_cast<intptr_t>(rx_func_addr)-reinterpret_cast<intptr_t>(replace_func);
    const auto type_install = trampoline.installation_type = [](const intptr_t addr_length, const Arm64_Instruction &first_type) {
        if ((addr_length >= -0x08000000) && (addr_length <= 0x07FFFFFC)) {
            if (first_type.type_!=InstructionType::B)
                return InstallationType::LinkBranch;
        }
        return InstallationType::ArbitraryBranch;
    }(addr_diff, irs_addr.from_void(rx_func_addr));

    size_t rx_length=0; // next valid instruction
    install_hook(type_install, uint_rx_func, reinterpret_cast<uintptr_t>(replace_func), [&trampoline, &rx_length, &irs_addr](const auto instruction, const auto from_pc, const auto target_pc) {
        if (const auto [inst, size]=irs_addr.fix_instruction_with_pc(instruction, from_pc, target_pc); size) {
            trampoline.emplace_backup(instruction);
            for (const auto &inst_ : std::span(inst.data(), size)) {
                trampoline.emplace_back(inst_);
            }
            rx_length++;
        }
    });
    uint32_t * rx_func_next_addr=uint_rx_func+rx_length;
    uint64_t arbitrary_count=0;
    install_hook(InstallationType::ArbitraryBranch, static_cast<uint32_t *>(trampoline.begin)+trampoline.length,
        reinterpret_cast<uintptr_t>(rx_func_next_addr), [&](const auto instruction, const auto from_pc, const auto target_pc) {
            if (instruction==0&&from_pc&&target_pc)
                arbitrary_count++;
        });
    trampoline.length+=arbitrary_count;

    return trampoline.begin;
}

void Relocator::erase_block(void *rx_func_addr) {
    for (auto trampoline=trampoline_map.begin(); trampoline!=trampoline_map.end(); ++trampoline) {
        if (trampoline->second.origin!=rx_func_addr)
            continue;

        if (trampoline->second.backup_length) {
            auto * modified_func = static_cast<uint32_t *>(rx_func_addr);
            modify_rwx_address_for_store_data(modified_func, false);
            for (const auto inst:std::span(trampoline->second.backup.data(), trampoline->second.backup_length))
                *modified_func++=inst; // restore original function
            modified_func-=trampoline->second.backup_length;
            modify_rwx_address_for_store_data(modified_func, true);
        }
        trampoline_map.erase(trampoline);
        break;
    }
}

void * Relocator::get_trampoline(size_t tr_i) {
    for (; tr_i < capacity; tr_i+=min_trampoline_size) {
        void * tr = static_cast<uint8_t *>(trampolines)+tr_i;

        auto installed_with_this_trampoline = std::ranges::find_if(trampoline_map, [&](const auto &installed) {
            return installed.second.begin==tr;
        });
        if (installed_with_this_trampoline!=trampoline_map.end())
            continue;

        return tr;
    }
    resize();
    return get_trampoline(tr_i);
}
}
