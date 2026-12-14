#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    "fsetxattr"
};

//get size of suspicious strings.
#define NUM_SUSPICIOUS (sizeof(SUSPICIOUS_STRINGS) / sizeof(SUSPICIOUS_STRINGS[0]))


//read file to memmory.
static unsigned char* read_entire_file(const char *filepath, size_t *out_size) 
{
    FILE *fp = fopen(filepath, "rb");
    if (!fp) {
        perror("Failed to open file");
        return NULL;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        perror("fseek failed");
        fclose(fp);
        return NULL;
    }

    long file_size = ftell(fp);
    if (file_size < 0) {
        perror("ftell failed");
        fclose(fp);
        return NULL;
    }
    rewind(fp);

    unsigned char *buffer = (unsigned char *)malloc((size_t)file_size);
    if (!buffer) {
        fprintf(stderr, "Memory allocation failed\n");
        fclose(fp);
        return NULL;
    }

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

ststic int 
int main(int argc, char *argv[]) 
{
    size_t fileSize = 0;
    int foundCount = 0. i = 0;

    //get file path from main.
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <file_path>\n", argv[0]);
        return 2;
    }

    //open file.
    unsigned char *file_data = read_entire_file(argv[1], &file_size);
    if (!file_data) 
    {
        return 2;
    }

    for (i = 0; i < NUM_SUSPICIOUS; i++) 
    {
        //if found suspicius string - alart.
        if (buffer_contains(file_data, file_size, SUSPICIOUS_STRINGS[i])) 
        {
            printf("Found suspicious string: \"%s\"\n", SUSPICIOUS_STRINGS[i]);
            found_count++;
        }
    }

    //free file.
    free(file_data);

    if (found_count > 0) 
    {
        printf("Total suspicious strings found: %d\n", found_count);
        //1 - code is suspicious.
        return 1; 
    }

    //0 - code is safe.
    printf("No suspicious strings found.\n");
    return 0;
}