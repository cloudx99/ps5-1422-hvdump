/*
 * ps5_a53scan.c wurde ersetzt durch:
 * ps5_aeoliascan.c - PS5 14.22 Aeolia-Region Scan (DMAP, panic-frei)
 * Copyright KernelKatio
 *
 * Die Aeolia-Region 0x7A200000-0x7F800000 (86 MB, seg6-kernel-verwaltet)
 * ist der A53/Southbridge-Bereich. hvsig suchte dort NUR die 37-Byte-x86-
 * Signatur (0 Treffer) - nie SVM-Opcodes, ELF-Magie, J:/-Strings oder eine
 * Daten-Landkarte. Dieser Payload liefert beides:
 *   - Blockstatistik pro 1 MB (nonzero/sig/svm/elf/jboot) ueber 86 Bloecke
 *   - HIT-Fenster bei Signatur-Treffern (256 B hex+ascii)
 *   - Summary
 * panic-frei: seg6 ist kernel-verwaltet (hvsig scannte 1.3 GB so);
 * kernel_copyout faengt Fehler mit EFAULT ab (Luecke 0x64000000-0x64800000
 * bleibt bewusst draussen - NPT-fatal, ptinject 29.12.).
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o aeoliascan.elf ps5_aeoliascan.c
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
#define SIG_LEN 37
#define AEOLIA_START 0x7A200000ULL
#define AEOLIA_END   0x7F800000ULL
#define BLK_SIZE     0x100000ULL   /* Statistik pro 1 MB */

static const unsigned char signature[SIG_LEN] = {
    0x48,0x79,0x4c,0x6f,0x6e,0x6f,0x6d,0x65,
    0x3a,0x20,0x77,0x72,0x6f,0x6e,0x67,0x20,
    0x6d,0x61,0x67,0x69,0x63,0x0a,0x00,0x48,
    0x56,0x20,0x6c,0x6f,0x61,0x64,0x65,0x72,
    0x2e,0x2e,0x2e,0x0a,0x00
};

static const unsigned char svm_opcodes[7][3] = {
    {0x0f,0x01,0xd8}, {0x0f,0x01,0xda}, {0x0f,0x01,0xdb},
    {0x0f,0x01,0xdc}, {0x0f,0x01,0xdd}, {0x0f,0x01,0xde},
    {0x0f,0x01,0xdf},
};
#define NSVM (sizeof(svm_opcodes) / sizeof(svm_opcodes[0]))

static const unsigned char elf_magic[4] = {0x7f,0x45,0x4c,0x46};
static const unsigned char jboot[3]     = {0x4a,0x3a,0x2f};  /* "J:/" */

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
        printf("aeoliascan: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("aeoliascan: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("aeoliascan: listening on 0.0.0.0:%u\n", port);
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

static int find_sig(const unsigned char *buf, size_t len) {
    if (len < SIG_LEN) return -1;
    for (size_t i = 0; i + SIG_LEN <= len; i++) {
        if (memcmp(buf + i, signature, SIG_LEN) == 0) return (int)i;
    }
    return -1;
}

static int count_occ(const unsigned char *buf, size_t len,
                     const unsigned char *pat, size_t pat_len) {
    if (len < pat_len) return 0;
    int n = 0;
    for (size_t i = 0; i + pat_len <= len; i++) {
        if (memcmp(buf + i, pat, pat_len) == 0) n++;
    }
    return n;
}

static void dump_window(int fd, uint64_t dmap_base, uint64_t start) {
    static unsigned char win[256];
    int rc = kernel_copyout((intptr_t)(dmap_base + start), win, sizeof(win));
    if (rc != 0) {
        char l[128];
        snprintf(l, sizeof(l), "WIN phys=0x%llx FAIL rc=%d\n",
                 (unsigned long long)start, rc);
        send_str(fd, l);
        return;
    }
    for (int row = 0; row < 16; row++) {
        char l[160];
        int o = 0;
        o += snprintf(l + o, sizeof(l) - (size_t)o, "W +0x%03x:", row * 16);
        for (int c = 0; c < 16; c++) {
            o += snprintf(l + o, sizeof(l) - (size_t)o, " %02x", win[row*16 + c]);
        }
        o += snprintf(l + o, sizeof(l) - (size_t)o, "  |");
        for (int c = 0; c < 16; c++) {
            unsigned char b = win[row*16 + c];
            l[o++] = (b >= 0x20 && b <= 0x7e) ? (char)b : '.';
        }
        snprintf(l + o, sizeof(l) - (size_t)o, "|\n");
        send_str(fd, l);
    }
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "aeoliascan v1\n");

    uint64_t dmap_base = find_dmap_base();
    snprintf(line, sizeof(line), "dmap_base=0x%llx\n",
             (unsigned long long)dmap_base);
    send_str(fd, line);
    if (!dmap_base) {
        send_str(fd, "FATAL dmap_base\nEND\n");
        close(fd);
        return 1;
    }
    snprintf(line, sizeof(line), "region=0x%llx-0x%llx\n",
             (unsigned long long)AEOLIA_START, (unsigned long long)AEOLIA_END);
    send_str(fd, line);

    unsigned char *chunk = (unsigned char *)malloc(CHUNK_SIZE);
    unsigned char *window = (unsigned char *)malloc(CHUNK_SIZE + SIG_LEN - 1);
    if (!chunk || !window) {
        send_str(fd, "FATAL malloc\nEND\n");
        close(fd);
        return 1;
    }

    int hits_sig = 0, hits_svm = 0, hits_elf = 0, hits_jboot = 0;
    int ok_chunks = 0, fail_chunks = 0;
    uint64_t nonzero_total = 0, bytes_total = 0;

    uint64_t reg_size = AEOLIA_END - AEOLIA_START;
    for (uint64_t blk = 0; blk < reg_size; blk += BLK_SIZE) {
        uint64_t blk_size = (reg_size - blk) > BLK_SIZE
                            ? BLK_SIZE : (reg_size - blk);
        int b_sig = 0, b_svm = 0, b_elf = 0, b_jboot = 0, b_fail = 0;
        uint64_t b_nonzero = 0;

        size_t tail_len = 0;
        for (uint64_t co = 0; co < blk_size; co += CHUNK_SIZE) {
            size_t n = (blk_size - co) > CHUNK_SIZE
                       ? CHUNK_SIZE : (size_t)(blk_size - co);
            uint64_t phys = AEOLIA_START + blk + co;
            uint64_t kaddr = dmap_base + phys;

            int rc = kernel_copyout((intptr_t)kaddr, chunk, n);
            if (rc != 0) {
                b_fail++;
                tail_len = 0;
                continue;
            }
            ok_chunks++;

            if (tail_len > 0) {
                memcpy(window, chunk - tail_len, tail_len);
            }
            memcpy(window + tail_len, chunk, n);
            size_t wlen = tail_len + n;

            int idx = find_sig(window, wlen);
            if (idx >= 0) {
                uint64_t hit_phys = phys - tail_len + (uint64_t)idx;
                b_sig++;
                hits_sig++;
                snprintf(line, sizeof(line),
                         "HIT sig phys=0x%llx\n",
                         (unsigned long long)hit_phys);
                send_str(fd, line);
                dump_window(fd, dmap_base, hit_phys - 0x40);
            }

            for (size_t s = 0; s < NSVM; s++) {
                b_svm += count_occ(window, wlen, svm_opcodes[s], 3);
            }
            b_elf += count_occ(window, wlen, elf_magic, 4);
            b_jboot += count_occ(window, wlen, jboot, 3);

            for (size_t i = 0; i < n; i++) {
                if (chunk[i] != 0) b_nonzero++;
            }

            if (n >= SIG_LEN - 1) {
                tail_len = SIG_LEN - 1;
                memmove(chunk, chunk + n - tail_len, tail_len);
            } else {
                tail_len = 0;
            }
        }

        hits_svm += b_svm;
        hits_elf += b_elf;
        hits_jboot += b_jboot;
        fail_chunks += b_fail;
        nonzero_total += b_nonzero;
        bytes_total += blk_size;

        snprintf(line, sizeof(line),
                 "BLK phys=0x%llx nonzero=%llu/1048576 sig=%d svm=%d elf=%d jboot=%d fail=%d\n",
                 (unsigned long long)(AEOLIA_START + blk),
                 (unsigned long long)b_nonzero,
                 b_sig, b_svm, b_elf, b_jboot, b_fail);
        send_str(fd, line);
    }

    snprintf(line, sizeof(line),
             "summary sig=%d svm=%d elf=%d jboot=%d nonzero=%llu/%llu ok_chunks=%d fail_chunks=%d\n",
             hits_sig, hits_svm, hits_elf, hits_jboot,
             (unsigned long long)nonzero_total, (unsigned long long)bytes_total,
             ok_chunks, fail_chunks);
    send_str(fd, line);
    send_str(fd, "END\n");
    free(chunk);
    free(window);
    close(fd);
    return 0;
}
