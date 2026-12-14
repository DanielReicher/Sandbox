#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <elf.h>
#include <sys/stat.h>

#define MAX_FINDS 128

//single finding entry.
typedef struct 
{
    const char *category;
    const char *description;
} Finding;

//list of all static analysis findings.
typedef struct 
{
    Finding items[MAX_FINDS];
    int count;
} FindingsList;

//suspicious strings to look for in file.
static const char *SUSPICIOUS_STRINGS[] = {
    // CAP_SYS_ADMIN
    "mount",
    "umount",
    "umount2",
    "pivot_root",
    "unshare",
    "setns",
    "swapon",
    "swapoff",
    "sethostname",
    "setdomainname",
    "bpf",
    "quotactl",

    // CAP_SYS_PTRACE
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kcmp",

    // CAP_NET_RAW
    "SOCK_RAW",
    "SOCK_PACKET",

    // CAP_SYS_MODULE
    "init_module",
    "finit_module",
    "delete_module",

    // CAP_SYS_BOOT
    "reboot",
    "kexec_load",
    "kexec_file_load",

    // CAP_MKNOD
    "mknod",
    "mknodat",

    // CAP_SETUID
    "setuid",
    "seteuid",
    "setreuid",
    "setresuid",
    "setfsuid",

    // CAP_SETGID
    "setgid",
    "setegid",
    "setregid",
    "setresgid",
    "setfsgid",

    // CAP_SETFCAP
    "setxattr",
    "lsetxattr",
    "fsetxattr",

    // extra suspicious strings
    "/bin/sh",
    "/bin/bash",
    "/etc/shadow",
    "/etc/passwd",
    "LD_PRELOAD"
};

//get size of suspicious strings.
#define NUM_SUSPICIOUS (sizeof(SUSPICIOUS_STRINGS) / sizeof(SUSPICIOUS_STRINGS[0]))

//add a finding to findings list.
static void add_finding(FindingsList *finds, const char *category, const char *description)
{
    if (finds->count < MAX_FINDS) 
    {
        finds->items[finds->count].category = category;
        finds->items[finds->count].description = description;
    }
    finds->count++;
}

//search for substring inside binary buffer.
static int buffer_contains(const unsigned char *buf, size_t buf_len, const char *needle)
{
    size_t needle_len = strlen(needle), i = 0;

    if (needle_len == 0 || needle_len > buf_len) 
    {
        return 0;
    }

    for (i = 0; i <= buf_len - needle_len; i++) 
    {
        if (memcmp(buf + i, needle, needle_len) == 0) 
        {
            return 1;
        }
    }
    return 0;
}

//read file to memmory.
static unsigned char* read_entire_file(const char *filepath, size_t *out_size) 
{
    //open file.
    FILE *fp = fopen(filepath, "rb");
    
    //check for error.
    if (!fp) 
    {
        perror("Failed to open file");
        return NULL;
    }

    if (fseek(fp, 0, SEEK_END) != 0) 
    {
        perror("fseek failed");
        fclose(fp);
        return NULL;
    }

    long file_size = ftell(fp);
    if (file_size < 0) 
    {
        perror("ftell failed");
        fclose(fp);
        return NULL;
    }
    rewind(fp);

    size_t alloc_size = (file_size > 0) ? (size_t)file_size : 1;
    unsigned char *buffer = (unsigned char *)malloc(alloc_size);
    if (!buffer) {
        fprintf(stderr, "Memory allocation failed\n");
        fclose(fp);
        return NULL;
    }

    //read file.
    size_t bytes_read = fread(buffer, 1, (size_t)file_size, fp);
    fclose(fp);

    if (bytes_read != (size_t)file_size) {
        fprintf(stderr, "Failed to read entire file\n");
        free(buffer);
        return NULL;
    }

    *out_size = (size_t)file_size;
    return buffer;
}

//check suspicious strings in file.
static int check_suspicious_strings(const unsigned char *file_data, size_t fileSize, FindingsList *finds) 
{
    int foundCount = 0;
    size_t i = 0;

    for (i = 0; i < NUM_SUSPICIOUS; i++) 
    {
        //if found suspicius string - alart.
        if (buffer_contains(file_data, fileSize, SUSPICIOUS_STRINGS[i])) 
        {
            printf("Found suspicious string: \"%s\"\n", SUSPICIOUS_STRINGS[i]);
            add_finding(finds, "STRINGS", SUSPICIOUS_STRINGS[i]);
            foundCount++;
        }
    }

    if (foundCount > 0) 
    {
        printf("Total suspicious strings found: %d\n", foundCount);
        //1 - code is suspicious.
        return 1; 
    }

    //0 - code is safe.
    printf("No suspicious strings found.\n");
    return 0;
}


//check ELF headers, segments and sections.
static void check_elf_file(const unsigned char *file_data, size_t fileSize, FindingsList *finds)
{
    if (fileSize < sizeof(Elf64_Ehdr)) {
        add_finding(finds, "ELF", "File is smaller than ELF64 header");
        return;
    }

    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)file_data;

    //check ELF magic bytes.
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) {
        add_finding(finds, "ELF", "Not a valid ELF binary (invalid magic bytes)");
        return;
    }

    //check 64-bit class and x86_64 architecture.
    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
        add_finding(finds, "ELF", "Binary is not 64-bit (ELFCLASS64)");
        return;
    }

    if (ehdr->e_machine != EM_X86_64) {
        add_finding(finds, "ELF", "Unexpected CPU architecture (not x86_64)");
    }

    //check if section headers were stripped.
    if (ehdr->e_shoff == 0 || ehdr->e_shnum == 0) {
        add_finding(finds, "ELF", "Section headers are stripped (e_shnum == 0)");
    }

    //check program headers for executable stack or RWX segments.
    if (ehdr->e_phoff > 0 && ehdr->e_phentsize == sizeof(Elf64_Phdr) &&
        (size_t)ehdr->e_phoff <= fileSize &&
        (size_t)ehdr->e_phnum <= (fileSize - (size_t)ehdr->e_phoff) / sizeof(Elf64_Phdr)) 
    {
        const Elf64_Phdr *phdr = (const Elf64_Phdr *)(file_data + ehdr->e_phoff);

        for (Elf64_Half i = 0; i < ehdr->e_phnum; i++) {
            if (phdr[i].p_type == PT_GNU_STACK && (phdr[i].p_flags & PF_X)) {
                add_finding(finds, "ELF", "Executable stack detected (PT_GNU_STACK has PF_X)");
            }

            if (phdr[i].p_type == PT_LOAD &&
                (phdr[i].p_flags & PF_W) && (phdr[i].p_flags & PF_X)) {
                add_finding(finds, "ELF", "RWX segment detected (PT_LOAD is writable and executable)");
            }
        }
    }

    //check section names for UPX packer signatures.
    if (ehdr->e_shoff > 0 && ehdr->e_shentsize == sizeof(Elf64_Shdr) &&
        (size_t)ehdr->e_shoff <= fileSize &&
        (size_t)ehdr->e_shnum <= (fileSize - (size_t)ehdr->e_shoff) / sizeof(Elf64_Shdr) &&
        ehdr->e_shstrndx < ehdr->e_shnum) 
    {
        const Elf64_Shdr *shdr = (const Elf64_Shdr *)(file_data + ehdr->e_shoff);
        const Elf64_Shdr *shstr = &shdr[ehdr->e_shstrndx];

        if ((size_t)shstr->sh_offset <= fileSize &&
            (size_t)shstr->sh_size <= fileSize - (size_t)shstr->sh_offset) 
        {
            const char *strtab = (const char *)(file_data + shstr->sh_offset);

            for (Elf64_Half i = 0; i < ehdr->e_shnum; i++) {
                size_t name_off = shdr[i].sh_name;
                if (name_off < shstr->sh_size &&
                    memchr(strtab + name_off, '\0', shstr->sh_size - name_off) != NULL) 
                {
                    const char *sec_name = strtab + name_off;
                    if (strstr(sec_name, "UPX") != NULL || strstr(sec_name, "upx") != NULL) {
                        add_finding(finds, "ELF", "Packed binary section detected (UPX)");
                        break;
                    }
                }
            }
        }
    }
}

//check file metadata and permissions on disk.
static void check_file_finds(const char *filePath, FindingsList *finds)
{
    struct stat st;
    if (stat(filePath, &st) != 0) {
        perror("stat failed");
        return;
    }

    if (!S_ISREG(st.st_mode)) {
        add_finding(finds, "FILE", "Target is not a regular file");
    }

    if (st.st_mode & S_ISUID) {
        add_finding(finds, "FILE", "SUID bit is set (executes with owner privileges)");
    }

    if (st.st_mode & S_ISGID) {
        add_finding(finds, "FILE", "SGID bit is set (executes with group privileges)");
    }
}

//print summary report of all findings.
static void print_findings_report(const FindingsList *finds)
{
    if (finds->count == 0) {
        printf("No suspicious findings detected.\n");
        return;
    }

    printf("\n=== Static Analysis Report (%d findings) ===\n", finds->count);
    int limit = (finds->count < MAX_FINDS) ? finds->count : MAX_FINDS;
    for (int i = 0; i < limit; i++) {
        printf("[%s] %s\n", finds->items[i].category, finds->items[i].description);
    }
}

int main(int argc, char* argv[]) 
{
    size_t fileSize = 0;
    FindingsList finds = {0};

    //get file path from main.
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <file_path>\n", argv[0]);
        //2 - error.
        return 2;
    }

    //open file.
    unsigned char *file_data = read_entire_file(argv[1], &fileSize);
    if (!file_data) 
    {
        return 2;
    }

    //run static checks.
    check_file_finds(argv[1], &finds);
    check_elf_file(file_data, fileSize, &finds);
    check_suspicious_strings(file_data, fileSize, &finds);

    //free file.
    free(file_data);

    print_findings_report(&finds);

    if (finds.count > 0) 
    {
        //1 - code is suspicious.
        return 1; 
    }

    //0 - code is safe.
    return 0;
}