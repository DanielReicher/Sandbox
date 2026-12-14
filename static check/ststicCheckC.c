#include <stdio.h>
#include <stdlib.h>
#include <string.h>

//suspicious strings to look for in file.
static const char* SUSPICIOUS_STRINGS[] = {
    "example_string_1",
    "example_string_2",
    "example_string_3"
};

//get size of suspicious strings.
#define NUM_SUSPICIOUS (sizeof(SUSPICIOUS_STRINGS) / sizeof(SUSPICIOUS_STRINGS[0]))


// קריאת כל הקובץ לזיכרון
static unsigned char *read_entire_file(const char *filepath, size_t *out_size) {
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

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <file_path>\n", argv[0]);
        return 2;
    }

    size_t file_size = 0;
    unsigned char *file_data = read_entire_file(argv[1], &file_size);
    if (!file_data) {
        return 2;
    }

    int found_count = 0;
    for (size_t i = 0; i < NUM_SUSPICIOUS; i++) {
        if (buffer_contains(file_data, file_size, SUSPICIOUS_STRINGS[i])) {
            printf("[ALERT] Found suspicious string: \"%s\"\n", SUSPICIOUS_STRINGS[i]);
            found_count++;
        }
    }

    free(file_data);

    if (found_count > 0) {
        printf("Total suspicious strings found: %d\n", found_count);
        return 1; // קוד יציאה שמסמן שהקובץ חשוד
    }

    printf("No suspicious strings found.\n");
    return 0; // הקובץ נקי
}