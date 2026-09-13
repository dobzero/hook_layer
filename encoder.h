#pragma once
#include <cstdint>


namespace hook_layer {
static uint32_t B(const uint32_t offset) {
    const auto imm26=offset>>2;
    return 0x14000000 | (imm26 & 0x03FFFFFF);
}
static uint32_t BL(const uint32_t offset) {
    const auto imm26=offset>>2;
    return 0x94000000 | (imm26 & 0x03FFFFFF);
}
static uint32_t MOVZ_X16_low16(const uint16_t imm16) {
    return 0xD2800000 | (imm16<<5) | 16;
}
static uint32_t MOVK_X16(const uint16_t imm16, const uint32_t shift_bits) {
    const uint32_t shift = [&shift_bits]() {
        if (shift_bits==16)
            return 1;
        if (shift_bits==32)
            return 2;
        if (shift_bits==48)
            return 3;
        return 0; // inv
    }();
    return 0xF2800000 | (shift<<21) | (static_cast<uint32_t>(imm16)<<5) | 16; // 0 means X0 register
}

static uint32_t BR_X16() {
    return 0xD61F0200;
}

}
