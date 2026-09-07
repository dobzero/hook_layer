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
static uint32_t MOVZ_low16(const uint16_t imm16) {
    return 0xD2800000 | (imm16<<5);
}
static uint32_t MOVK(const uint16_t imm16, const uint32_t shift_bits) {
    return 0xF2800000 | (shift_bits<<21) | (imm16<<8) | 0; // 0 means X0 register
}

static uint32_t BR_X0() {
    return 0xD61F0000;
}

}
