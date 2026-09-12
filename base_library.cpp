#include "base_library.h"

#include <thread>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <elf.h>

auto lookup_all_symbols = [](int library, void * lib_loaded, auto &&callback) {
    struct stat st={};
    fstat(library, &st);
    auto *elf_hdr = reinterpret_cast<Elf64_Ehdr *>(mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, library, 0));
    auto * elf_bytes = reinterpret_cast<const uint8_t*>(elf_hdr);

    auto *sections = reinterpret_cast<const Elf64_Shdr *>(elf_bytes + elf_hdr->e_shoff);
    auto *sections_str_tab = reinterpret_cast<const char *>(elf_bytes + sections[elf_hdr->e_shstrndx].sh_offset);
    std::pair<const Elf64_Shdr *, const Elf64_Shdr *> sym_tab;
    std::pair<const Elf64_Shdr *, const Elf64_Shdr *> dyn_sym_tab;

    for (int i = 0; i < elf_hdr->e_shnum; i++) {
        if (sections[i].sh_type == SHT_SYMTAB) {
            sym_tab = std::make_pair(&sections[i], &sections[sections[i].sh_link]);
        }
        else if (sections[i].sh_type == SHT_DYNSYM) {
            dyn_sym_tab = std::make_pair(&sections[i], &sections[sections[i].sh_link]);
        }
    }

    auto lookup_next_symbols = [&](std::pair<const Elf64_Shdr *, const Elf64_Shdr *> * section) {
        auto *sym_table = reinterpret_cast<const Elf64_Sym *>(elf_bytes + section->first->sh_offset);
        auto *str_table = reinterpret_cast<const char *>(elf_bytes + section->second->sh_offset);
        auto total_symbols = section->first->sh_size / section->first->sh_entsize;

        for (int i=0;i<total_symbols;i++) {
            const char *symbol_name = str_table + sym_table[i].st_name;
            if (strlen(symbol_name)==0)
                continue;
            auto * symbol_addr = dlsym(lib_loaded, symbol_name);

            callback(symbol_name, symbol_addr, sym_table[i].st_size);
        }

    };

    munmap(elf_hdr, st.st_size);
};

static uintptr_t Get_Lib(const char * lib_name) {
    char buffer[10240];
    char lib_so[255];
    sprintf(lib_so, "lib%s.so", lib_name);

    while (*lib_name++)
        if (*lib_name == '/'|| *lib_name == '.')
            return 0;

    for (size_t wait_time=100; wait_time*=10;) {
        FILE *fp=fopen("/proc/self/maps", "r");
        while (fgets(buffer, 10240, fp)) {
            if (strstr(buffer, lib_so)) {
                if (strstr(buffer, "r-xp"))
                    return strtoul(buffer, nullptr, 0x10);
            }
            for(size_t i=0;i<10240;i++)*(buffer+i)='\0';
        }
        fclose(fp);
        std::this_thread::yield();
    }
    std::__libcpp_unreachable();
}

BaseLibrary::BaseLibrary(const char * package_name, const char *lib_name, bool preload_symbols) {
    char library_path[1000];
    for (size_t i=0;i<100;i++) {
        sprintf(library_path,"/data/app/%s-%lu/lib/arm64/lib%s.so", package_name, i, lib_name);
        if (access(library_path, F_OK)==0)
            break;
    }
    valid_lib=Get_Lib(lib_name);
    if (!valid_lib)
        return;
    installed_lib_path = library_path;

    if (!exists(installed_lib_path))
        return;

    lib_fd = open(installed_lib_path.c_str(), O_RDONLY);
    lib_loaded = dlopen(installed_lib_path.c_str(), RTLD_LAZY);
    lookup_all_symbols(lib_fd, lib_loaded, [&](const auto & symbol_name, const auto symbol_addr, const auto size) {
        auto local = valid_lib+reinterpret_cast<uintptr_t>(symbol_addr);

        symbol_lookup.emplace(symbol_name, std::make_pair(reinterpret_cast<void *>(local), size));
        return true;
    });
}

void * BaseLibrary::locate_addr_of(const char *locate_symbol) {
    if (symbol_lookup.contains(locate_symbol))
        return symbol_lookup[locate_symbol].first;
    if (lib_fd==-1||!lib_loaded)
        return nullptr;

    lookup_all_symbols(lib_fd, lib_loaded, [&](const auto & symbol_name, const auto & symbol_addr, const auto size){
        if (symbol_lookup.contains(symbol_name))
            return true;

        auto local = valid_lib+reinterpret_cast<uintptr_t>(symbol_addr);
        symbol_lookup.emplace(symbol_name, std::make_pair(reinterpret_cast<void *>(local), size));

        // stop when the locate_symbo has found
        return std::string_view{symbol_name} != locate_symbol;
    });

    return nullptr;
}

BaseLibrary::~BaseLibrary() {
    close(lib_fd);
    dlclose(lib_loaded);
}
