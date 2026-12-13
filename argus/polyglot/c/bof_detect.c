/*
 * argus/polyglot/c/bof_detect.c
 * ------------------------------------------------------------
 * C / C++ role in cybersecurity:
 *   - Exploit development, reverse engineering, memory-vuln research
 *   - Buffer-overflow pattern generation and offset detection
 *
 * This small utility generates a cyclic (de Bruijn) pattern used to
 * find the exact EIP/RIP offset in a buffer overflow.  It is purely
 * a pattern generator - it does not exploit anything by itself.
 * Authorized labs only.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* A-Z, a-z, 0-9 cyclic pattern */
static const char *charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                             "abcdefghijklmnopqrstuvwxyz"
                             "0123456789";

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <length> [eip_value]\n", argv[0]);
        fprintf(stderr, "Example: %s 2000 0x41424344\n", argv[0]);
        return 1;
    }

    int len = atoi(argv[1]);
    if (len <= 0 || len > 100000) {
        fprintf(stderr, "Invalid length\n");
        return 1;
    }

    char *buf = malloc(len + 1);
    if (!buf) { perror("malloc"); return 1; }

    int ci = 0;
    for (int i = 0; i < len; i++) {
        buf[i] = charset[ci % strlen(charset)];
        ci++;
    }
    buf[len] = '\0';

    printf("%s\n", buf);

    /* Optional: find offset of a leaked EIP value inside the pattern */
    if (argc >= 3) {
        const char *needle = argv[2];
        char *found = strstr(buf, needle);
        if (found) {
            printf("[*] Offset of %s: %ld\n", needle, found - buf);
        } else {
            printf("[!] %s not found in pattern\n", needle);
        }
    }

    free(buf);
    return 0;
}
