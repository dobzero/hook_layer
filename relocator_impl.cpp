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


using I_T=InstallationType;

static auto install_hook(const InstallationType type, uint32_t *in_func, const uintptr_t target, auto &&callback) {
    uint64_t pc = target;
    callback(in_func[0], reinterpret_cast<uint64_t>(in_func), pc);

    switch (type) {
        case I_T::FasterBranch: {
            in_func[0]=B(target); // target - pc
            break;
        }
        case I_T::LinkBranch: {
            in_func[0]=BL(target);
            break;
        }
        case I_T::ArbitraryBranch: {
            for(size_t i=1;i<6;i++) {
                    callback(in_func[i], reinterpret_cast<uint64_t>(in_func)+i, pc += 4);
            }
            in_func[0]=MOVZ_low16(target);

            for(size_t i=1;i<5;i++)
                in_func[i]=MOVK(target>>i*16, i*16);

            in_func[6]=BR_X0();

            break;
        }
        default: break;
    }
}

void * Relocator::reallocate_block(void *rx_func_addr, void *replace_func, const Decoder &irs_addr, const std::string &func_addr_name) {

    if (trampoline_map.contains(func_addr_name))
        return nullptr;
    auto &trampoline = trampoline_map[func_addr_name];
    trampoline=Trampoline_Info{
        .begin = get_trampoline(), .origin = rx_func_addr
    };

    auto *uint_rx_func = static_cast<uint32_t *>(rx_func_addr);
    const auto addr_diff=reinterpret_cast<ssize_t>(replace_func)-reinterpret_cast<ssize_t>(rx_func_addr);
    const auto type_install = trampoline.installation_type = [](const ssize_t addr_length, const Arm64_Instruction &first_type) {
        if ((addr_length > -0x08000000) && (addr_length <= 0x08000000)) {
            if (first_type.type_!=InstructionType::B)
                return I_T::LinkBranch;
            return I_T::FasterBranch;
        }
        return I_T::ArbitraryBranch;
    }(addr_diff, irs_addr.from_void(rx_func_addr));

    install_hook(type_install, uint_rx_func, reinterpret_cast<uintptr_t>(replace_func), [&trampoline, &irs_addr](const auto instruction, const auto from_pc, const auto target_pc) {
        if (const auto [inst, size]=irs_addr.fix_instruction_with_pc(from_pc, target_pc); size) {
            trampoline.emplace_backup(instruction);
            for (const auto &inst_ : std::span(inst.data(), size)) {
                trampoline.emplace_back(inst_);
            }

        }
    });
    const size_t length=type_install==I_T::ArbitraryBranch?6:1;
    uint32_t * rx_func_next_addr=uint_rx_func+length;
    install_hook(type_install, static_cast<uint32_t *>(trampoline.begin)+trampoline.length,
        reinterpret_cast<uintptr_t>(rx_func_next_addr), []([[maybe_unused]] const auto instruction, [[maybe_unused]] const auto from_pc, [[maybe_unused]] const auto target_pc) {

        });
    trampoline.length+=length;

    return trampoline.begin;
}

void Relocator::erase_block(void *rx_func_addr) {
    for (auto trampoline=trampoline_map.begin(); trampoline!=trampoline_map.end(); ++trampoline) {
        if (trampoline->second.origin!=rx_func_addr)
            continue;

        if (trampoline->second.backup_length) {
            auto * modified_func = static_cast<uint32_t *>(rx_func_addr);
            for (const auto inst:std::span(trampoline->second.backup.data(), trampoline->second.backup_length))
                *modified_func++=inst; // restore original function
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
