#include "types.h"
#include <span>

#include "encoder.h"

namespace hook_layer {
InstructionType Decoder::get_instruction_type(const uint32_t inst) {
    if ((inst & 0x7C000000) == 0x14000000)
        return InstructionType::B;
    if ((inst & 0xFC000000) == 0x94000000)
        return InstructionType::BL;
    if ((inst & 0xFF000010) == 0x54000000)
        return InstructionType::B_COND;
    if ((inst & 0x7E000000) == 0x34000000) {
        if ((inst >> 24)&1)
            return InstructionType::CBNZ;
        return InstructionType::CBZ;
    }
    if ((inst & 0x7E000000) == 0x36000000) {
        if ((inst >> 24)&1)
            return InstructionType::TBNZ;
        return InstructionType::TBZ;
    }
    if ((inst & 0x9F000000) == 0x10000000)
        return InstructionType::ADR;
    if ((inst & 0x9F000000) == 0x90000000)
        return InstructionType::ADRP;
    if ((inst & 0x3B000000) == 0x18000000)
        return InstructionType::LDR;
    if ((inst & 0xFF000000) == 0x98000000)
        return InstructionType::LDRSW;

    return InstructionType::Other;
}

InstructionClassLevel Decoder::get_instruction_class(const InstructionType type) {
    switch (type) {
        case InstructionType::B:
        case InstructionType::BL:
        case InstructionType::B_COND:
        case InstructionType::CBZ:
        case InstructionType::TBZ:
        case InstructionType::CBNZ:
        case InstructionType::TBNZ:
            return InstructionClassLevel::Branch;
        case InstructionType::ADR:
        case InstructionType::ADRP:
        case InstructionType::LDR:
        case InstructionType::LDRSW:
            return InstructionClassLevel::PcRelative;
        case InstructionType::Other:
            break;
    }
    return InstructionClassLevel::Normal;
}

std::pair<std::array<uint32_t, 5>, size_t> Decoder::fix_instruction_with_pc(const uint32_t instruction, const uint64_t from_pc, const uint64_t to_pc) const {
    std::array<uint32_t, 5> result={};
    size_t size=0;

    const auto inst_it = decoded_instructions.find(from_pc);
    if (inst_it==decoded_instructions.end()) {
        return {};
    }

    if (inst_it->second.class_level!=InstructionClassLevel::Normal) {
        switch (inst_it->second.type_) {
            case InstructionType::B: {
                auto offset = static_cast<int64_t>(instruction & 0x03FFFFFF);
                if (offset & (1 << 25))
                    offset |= ~0x03FFFFFFLL;
                offset <<= 2;

                result[size++]=B(static_cast<int64_t>(to_pc) + offset);
                break;
            }
            default: {}
        }
    } else {
        result[size++]=inst_it->second.inst_arch;
    }

    return std::make_pair(result, size);
}

Arm64_Instruction Decoder::from_void(void *rx_func_addr) const {
    if (const auto counter=reinterpret_cast<uintptr_t>(rx_func_addr); decoded_instructions.contains(counter))
        return decoded_instructions.at(counter);
    return {};
}

Decoder::Decoder(uint64_t pc, uint32_t *addr, const size_t size) {
    const auto span_addr = std::span(addr, size);
    this->decoded_instructions.reserve(size); // ret not included
    for (const auto &instruction_type : span_addr) {
        const auto type = get_instruction_type(instruction_type);
        const auto type_class = get_instruction_class(type);

        this->decoded_instructions.emplace(pc, Arm64_Instruction{
            .inst_arch = instruction_type, .type_ = type, .class_level = type_class
        });

        pc += 0x4U;
    }
}

}
