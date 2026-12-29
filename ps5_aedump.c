/*
 * ps5_aedump.c - PS5 14.22 Aeolia-Struktur-Dump (nach aeoliascan-Treffer)
 * Copyright KernelKatio
 *
 * aeoliascan (29.12.): HIT sig @ 0x7ed09e30 - eine Muster-Tabelle (alle 7
 * SVM-Opcodes, ELF-Magie, J:/, HV-Signatur-Instanzen) in der Aeolia-Region.
 * Die Bloecke 0x7e400000/0x7e500000 sind zu 86/75% gefuellt (Datenbanken).
 *
 * Dieser Payload liefert:
 *   1. Hexdump 0x7ed08000-0x7ed0c000 (16 KB um den Treffer, hex+ascii)
 *   2. ASCII-Strings (>=6 Zeichen) ueber 0x7ed00000-0x7ee00000 (1 MB)
 *   3. ASCII-Strings ueber 0x7e400000-0x7e600000 (2 MB, die dichten Bloecke)
 *   4. Nonzero-Statistik 0x7e400000-0x7e600000 pro 64K
 * panic-frei (seg6, DMAP, wie aeoliascan: 5504 Chunks ohne einen Fail).
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o aedump.elf ps5_aedump.c
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <ps5/kernel.h>

#ifndef DUMP_PORT
#define DUMP_PORT 9997
#endif

#define CHUNK_SIZE 0x4000

static int send_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static void send_str(int fd, const char *s) {
    send_all(fd, s, strlen(s));
}

static int listen_host(uint16_t port) {
    int one = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        printf("aedump: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("aedump: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("aedump: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

static uint64_t find_dmap_base(void) {
    unsigned long proc = kernel_get_proc(0);
    if (!proc) return 0;
    unsigned long vmspace = 0;
    if (kernel_copyout(proc + KERNEL_OFFSET_PROC_P_VMSPACE,
                       &vmspace, sizeof(vmspace))) return 0;
    if (!vmspace) return 0;
    unsigned long pml4u = 0, cr3 = 0;
    if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20,
                       &pml4u, sizeof(pml4u))) return 0;
    if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x28,
                       &cr3, sizeof(cr3))) return 0;
    if (!pml4u || !cr3 || pml4u < cr3) return 0;
    return (uint64_t)(pml4u - cr3);
}

static void dump_range_hex(int nfd, uint64_t dmap_base, uint64_t start,
                           uint64_t len, unsigned char *chunk) {
    char line[160];
    for (uint64_t off = 0; off < len; off += 16) {
        uint64_t kaddr = dmap_base + start + off;
        int rc = kernel_copyout((intptr_t)kaddr, chunk, 16);
        if (rc != 0) {
            snprintf(line, sizeof(line), "D 0x%llx FAIL rc=%d\n",
                     (unsigned long long)(start + off), rc);
            send_str(nfd, line);
            continue;
        }
        int o = 0;
        o += snprintf(line + o, sizeof(line) - (size_t)o,
                      "D 0x%llx:", (unsigned long long)(start + off));
        for (int c = 0; c < 16; c++) {
            o += snprintf(line + o, sizeof(line) - (size_t)o, " %02x",
                          chunk[c]);
        }
        o += snprintf(line + o, sizeof(line) - (size_t)o, "  |");
        for (int c = 0; c < 16; c++) {
            line[o++] = (chunk[c] >= 0x20 && chunk[c] <= 0x7e)
                        ? (char)chunk[c] : '.';
        }
        snprintf(line + o, sizeof(line) - (size_t)o, "|\n");
        send_str(nfd, line);
    }
}

/* Strings (>=6 ASCII) aus einem Bereich listen; max nmax Zeilen */
static void list_strings(int nfd, uint64_t dmap_base, uint64_t start,
                         uint64_t len, int nmax, unsigned char *chunk) {
    char line[300];
    int found = 0;
    char strbuf[128];
    size_t slen = 0;
    uint64_t str_start = 0;

    for (uint64_t off = 0; off < len && found < nmax; off += CHUNK_SIZE) {
        size_t n = (len - off) > CHUNK_SIZE ? CHUNK_SIZE : (size_t)(len - off);
        int rc = kernel_copyout((intptr_t)(dmap_base + start + off),
                                chunk, n);
        if (rc != 0) continue;

        for (size_t i = 0; i < n && found < nmax; i++) {
            unsigned char b = chunk[i];
            if (b >= 0x20 && b <= 0x7e) {
                if (slen == 0) str_start = start + off + i;
                if (slen < sizeof(strbuf) - 1) strbuf[slen++] = (char)b;
                else {
                    /* zu lang: abschneiden und weitersuchen */
                    slen = 0;
                }
            } else {
                if (slen >= 6) {
                    strbuf[slen] = '\0';
                    snprintf(line, sizeof(line), "S 0x%llx %s\n",
                             (unsigned long long)str_start, strbuf);
                    send_str(nfd, line);
                    found++;
                }
                slen = 0;
            }
        }
    }
    snprintf(line, sizeof(line), "strings_done found=%d\n", found);
    send_str(nfd, line);
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "aedump v1\n");

    uint64_t dmap_base = find_dmap_base();
    snprintf(line, sizeof(line), "dmap_base=0x%llx\n",
             (unsigned long long)dmap_base);
    send_str(fd, line);
    if (!dmap_base) {
        send_str(fd, "FATAL dmap_base\nEND\n");
        close(fd);
        return 1;
    }

    unsigned char *chunk = (unsigned char *)malloc(CHUNK_SIZE);
    if (!chunk) {
        send_str(fd, "FATAL malloc\nEND\n");
        close(fd);
        return 1;
    }

    /* 1. Hexdump 16 KB um den Signatur-Treffer */
    send_str(fd, "\n--- hexdump 0x7ed08000-0x7ed0c000 ---\n");
    dump_range_hex(fd, dmap_base, 0x7ed08000ULL, 0x4000, chunk);

    /* 2. Strings ueber 0x7ed00000-0x7ee00000 */
    send_str(fd, "\n--- strings 0x7ed00000-0x7ee00000 ---\n");
    list_strings(fd, dmap_base, 0x7ed00000ULL, 0x100000, 2000, chunk);

    /* 3. Strings ueber die dichten Bloecke 0x7e400000-0x7e600000 */
    send_str(fd, "\n--- strings 0x7e400000-0x7e600000 ---\n");
    list_strings(fd, dmap_base, 0x7e400000ULL, 0x200000, 2000, chunk);

    /* 4. Nonzero-Statistik pro 64K ueber 0x7e400000-0x7e600000 */
    send_str(fd, "\n--- nonzero/64K 0x7e400000-0x7e600000 ---\n");
    for (uint64_t off = 0; off < 0x200000; off += 0x10000) {
        uint64_t nz = 0;
        for (uint64_t c = 0; c < 0x10000; c += CHUNK_SIZE) {
            size_t n = 0x10000 - (size_t)c > CHUNK_SIZE
                       ? CHUNK_SIZE : 0x10000 - (size_t)c;
            if (kernel_copyout((intptr_t)(dmap_base + 0x7e400000ULL + off + c),
                               chunk, n) != 0) continue;
            for (size_t i = 0; i < n; i++) if (chunk[i]) nz++;
        }
        snprintf(line, sizeof(line),
                 "NZ 0x%llx nonzero=%llu/65536\n",
                 (unsigned long long)(0x7e400000ULL + off),
                 (unsigned long long)nz);
        send_str(fd, line);
    }

    send_str(fd, "END\n");
    free(chunk);
    close(fd);
    return 0;
}
