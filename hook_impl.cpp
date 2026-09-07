#include <format>
#include <dlfcn.h>

#include <cxxabi.h>
#include "types.h"

hook_layer::Hook::Hook(size_t install_n_hooks) : relocator(install_n_hooks) {
}

bool hook_layer::Hook::install_hook(void *rx_func_addr, void *replace_func, void **trampoline) {
    auto * p_addr = static_cast<uint32_t *>(rx_func_addr);
    const auto * p_end_addr = p_addr+offset_of_ret(p_addr);

    const Decoder function_irs(reinterpret_cast<uint64_t>(p_addr), p_addr, p_end_addr-p_addr);

    const std::string rx_func_addr_name = [&rx_func_addr]() -> std::string {
        Dl_info info;
        int32_t result=0;
        if (dladdr(rx_func_addr, &info) && info.dli_sname)
            if (const auto *demangled=abi::__cxa_demangle(info.dli_sname, nullptr, nullptr, &result))
                if (demangled&&!result)
                    return demangled;
        return std::format("{:X}", reinterpret_cast<uintptr_t>(rx_func_addr));
    }();

    *trampoline = relocator->reallocate_block(rx_func_addr, replace_func, function_irs, rx_func_addr_name);
    return trampoline!=nullptr;
}

void hook_layer::Hook::remove_hook(void *rx_func_addr) {
    relocator->erase_block(rx_func_addr);
}

size_t hook_layer::Hook::offset_of_ret(const uint32_t *p_addr) {
    for (const uint32_t *p=p_addr; p; p++)
        if (*p==0xD65F03C0)
            return p-p_addr;
    return -1;
}
