#include "base_library.h"

#include <thread>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <elf.h>

auto lookup_all_symbols = [](int library, auto &&callback) {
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
            auto *sym_section = &sections[sym_table[i].st_shndx];
            uint64_t symbol_address = sym_table[i].st_value;
            bool file_offset = false;
#if ANDROID
            // the way that android maps shared objects is different, so we will look at the offset first
        auto *p_hdr = reinterpret_cast<const Elf64_Phdr *>(elf_bytes + elf_hdr->e_phoff);
            for (int p=0;p<elf_hdr->e_phnum;p++) {
                if (p_hdr[p].p_type!=PT_LOAD)
                    continue;
                if (p_hdr[p].p_vaddr+p_hdr[p].p_memsz == 0)
                    continue;

                if (sym_table[i].st_value > p_hdr[p].p_vaddr &&
                        sym_table[i].st_value < (p_hdr[p].p_vaddr + p_hdr[p].p_memsz)) {

                    symbol_address -= p_hdr[p].p_vaddr;
                    symbol_address += p_hdr[p].p_offset;
                    file_offset=true;
                    break;
                }
            }
#endif
            if (!callback(symbol_name, symbol_address, sym_table[i].st_size, file_offset))
                break;
        }

    };
    if (sym_tab.first&&sym_tab.second)
        lookup_next_symbols(&sym_tab);
    if (dyn_sym_tab.first&&dyn_sym_tab.second)
        lookup_next_symbols(&dyn_sym_tab);

    munmap(elf_hdr, st.st_size);
};

BaseLibrary::BaseLibrary(const char *lib_name, bool preload_symbols) {
    char library_path[1000]={};
    char buffer[10240]={};
    char lib_so[255]={};
    sprintf(lib_so, "lib%s.so", lib_name);

    while (*lib_name++)
        if (*lib_name == '/'|| *lib_name == '.')
            return;

    using namespace std::chrono_literals;
    for (auto sleep_time{2s}; ; sleep_time+=2s) {
        FILE *fp=fopen("/proc/self/maps", "r");
        while (fgets(buffer, 10240, fp)) {
            if (strstr(buffer, lib_so)) {
                if (!installed_lib_path) {
                    strcpy(library_path, strchr(buffer, '/'));
                    *strchr(library_path, '\n') = '\0';
                    if (access(library_path, F_OK)==0)
                        installed_lib_path.emplace(library_path);
                }
                // android 9.0 maps so inside offset 0, but... this is useful by now and beyond android 11+
                if (strstr(buffer, "r-xp")) {
                    valid_lib = strtoul(buffer, nullptr, 0x10);
#if ANDROID
                    memmove(buffer, strchr(buffer, ' ') + 1, 100);
                    memmove(buffer, strchr(buffer, ' ')+1, 100);
                    lib_text_offset=strtoul(buffer, nullptr, 0x10);
#endif
                }
            }
            memset(buffer, 0, sizeof buffer);
        }
        fclose(fp);
        if (valid_lib)
            break;
        std::this_thread::sleep_for(sleep_time);
    }
    if (!valid_lib||!installed_lib_path)
        return;

    lib_fd = open(installed_lib_path->c_str(), O_RDONLY);
    if (!preload_symbols)
        return;
    lookup_all_symbols(lib_fd, [&](const auto & symbol_name, const auto symbol_addr, const auto size, const auto file_offset) {
        auto local = valid_lib-static_cast<uintptr_t>(symbol_addr)-(file_offset?lib_text_offset:0);

        symbol_lookup.emplace(symbol_name, std::make_pair(reinterpret_cast<void *>(local), size));
        return true;
    });
}

void * BaseLibrary::locate_addr_of(const char *locate_symbol) {
    if (symbol_lookup.contains(locate_symbol))
        return symbol_lookup[locate_symbol].first;
    if (lib_fd==-1)
        return nullptr;

    lookup_all_symbols(lib_fd, [&](const auto & symbol_name, const auto symbol_addr, const auto size, const auto file_offset){
        if (!symbol_lookup.contains(symbol_name)) {
            auto local = valid_lib+static_cast<uintptr_t>(symbol_addr)-(file_offset?lib_text_offset:0);
            symbol_lookup.emplace(symbol_name,std::make_pair(reinterpret_cast<void *>(local), size));
            // stop when the locate_symbol has found
            if (std::string_view{symbol_name} != locate_symbol)
                return true;
            return false;
        }
        return true;
    });
    if (auto symbol_it = symbol_lookup.find(locate_symbol); symbol_it != symbol_lookup.end())
        return symbol_it->second.first;

    return nullptr;
}

BaseLibrary::~BaseLibrary() {
    close(lib_fd);
}
