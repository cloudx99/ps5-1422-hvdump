/*
 * ps5_ptinject.c - PS5 14.22 DMAP-PTE-Injektion + HV-Scan
 * Copyright KernelKatio
 *
 * gapscan bewies: 0x64000000-0x64800000 (4x2M) ist komplett aus der
 * Kernel-Seitentabelle entfernt (512x EFAULT), nur die SLB2-Seite
 * 0x64800000 ist gemappt. Der Live-HV versteckt sich genau dort.
 *
 * Dieser Payload:
 *   1. laeuft die Seitentabellenkette cr3 -> PML4 -> PDPT -> PD fuer
 *      die lesbare DMAP-VA von PA 0x64800000 (Template-Eintrag PD[0x124])
 *   2. schreibt 4 neue 2M-Eintraege (PD[0x120..0x123]) mit PA
 *      0x64000000/0x64200000/0x64400000/0x64600000 via kernel_copyin
 *      (Flags vom Template, nur die Adress-Bits getauscht)
 *   3. testet je 2M-Seite einen 16-Byte-Read (PROBE)
 *   4. scannt bei erfolgreichem Mapping den Bereich wie gapscan
 *      (Signatur, SVM-Opcodes, ELF-Magie, J:/, Blockstatistik)
 *
 * Warum ohne Panic-Risiko: kernel_copyout/in fangen Page-Faults mit
 * EFAULT ab (512 Fails in gapscan haben die Konsole nicht gestoert).
 * Falls der Hypervisor den Bereich zusaetzlich in den Nested Page
 * Tables sperrt, liefern die PROBEs nur FAIL — kein Crash.
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o ptinject.elf ps5_ptinject.c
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
#define SIG_OFFSET 0xC25D

/* Template: die lesbare SLB2-2M-Seite am Ende der Luecke */
#define WORK_PA   0x64800000ULL
/* Injektionsziele: die 4 versteckten 2M-Seiten */
#define INJ_START 0x64000000ULL
#define INJ_END   0x64800000ULL

#define PTE_PRESENT  0x1ULL
#define PDE_PS_2M    0x80ULL
#define PA_2M_MASK   0x000FFFFFFFE00000ULL
#define PT_PTR_MASK  0x000FFFFFFFFFF000ULL

static const unsigned char signature[SIG_LEN] = {
    0x48,0x79,0x4c,0x6f,0x6e,0x6f,0x6d,0x65,
    0x3a,0x20,0x77,0x72,0x6f,0x6e,0x67,0x20,
    0x6d,0x61,0x67,0x69,0x63,0x0a,0x00,0x48,
    0x56,0x20,0x6c,0x6f,0x61,0x64,0x65,0x72,
    0x2e,0x2e,0x2e,0x0a,0x00
};

static const unsigned char svm_opcodes[7][3] = {
    {0x0f,0x01,0xd8},  /* VMRUN   */
    {0x0f,0x01,0xda},  /* VMLOAD  */
    {0x0f,0x01,0xdb},  /* VMSAVE  */
    {0x0f,0x01,0xdc},  /* STGI    */
    {0x0f,0x01,0xdd},  /* CLGI    */
    {0x0f,0x01,0xde},  /* SKINIT  */
    {0x0f,0x01,0xdf},  /* INVLPGA */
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
        printf("ptinject: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("ptinject: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("ptinject: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

static uint64_t find_dmap_base(uint64_t *cr3_out) {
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

    if (cr3_out) *cr3_out = (uint64_t)cr3;
    return (uint64_t)(pml4u - cr3);
}

static int kread64(uint64_t kaddr, uint64_t *out) {
    return kernel_copyout((intptr_t)kaddr, out, 8);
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
            char ch = (b >= 0x20 && b <= 0x7e) ? (char)b : '.';
            l[o++] = ch;
        }
        snprintf(l + o, sizeof(l) - (size_t)o, "|\n");
        send_str(fd, l);
    }
}

static void dump_base64(int fd, uint64_t dmap_base, uint64_t base) {
    static unsigned char b[64];
    int rc = kernel_copyout((intptr_t)(dmap_base + base), b, sizeof(b));
    if (rc != 0) {
        char l[128];
        snprintf(l, sizeof(l), "BASE64 phys=0x%llx FAIL rc=%d\n",
                 (unsigned long long)base, rc);
        send_str(fd, l);
        return;
    }
    for (int row = 0; row < 4; row++) {
        char l[128];
        int o = 0;
        o += snprintf(l + o, sizeof(l) - (size_t)o, "B +0x%02x:", row * 16);
        for (int c = 0; c < 16; c++) {
            o += snprintf(l + o, sizeof(l) - (size_t)o, " %02x", b[row*16 + c]);
        }
        snprintf(l + o, sizeof(l) - (size_t)o, "\n");
        send_str(fd, l);
    }
}

/* gapscan-Logik, parameterisiert fuer den injizierten Bereich */
static void scan_region(int fd, uint64_t dmap_base, uint64_t start,
                        uint64_t end, unsigned char *chunk,
                        unsigned char *window) {
    char line[256];
    snprintf(line, sizeof(line),
             "--- scan 0x%llx-0x%llx ---\n",
             (unsigned long long)start, (unsigned long long)end);
    send_str(fd, line);

    int hits_sig = 0, hits_svm = 0, hits_elf = 0, hits_jboot = 0;
    int ok_chunks = 0, fail_chunks = 0;
    uint64_t nonzero_total = 0, bytes_total = 0;

    uint64_t size = end - start;
    for (uint64_t blk = 0; blk < size; blk += 0x10000) {
        size_t blk_size = (size - blk) > 0x10000
                          ? 0x10000 : (size_t)(size - blk);
        int b_sig = 0, b_svm = 0, b_elf = 0, b_jboot = 0, b_fail = 0;
        uint64_t b_nonzero = 0;

        size_t tail_len = 0;
        for (size_t co = 0; co < blk_size; co += CHUNK_SIZE) {
            size_t n = (blk_size - co) > CHUNK_SIZE
                       ? CHUNK_SIZE : blk_size - co;
            uint64_t phys = start + blk + co;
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
                uint64_t base = hit_phys - SIG_OFFSET;
                b_sig++;
                hits_sig++;
                snprintf(line, sizeof(line),
                         "HIT sig phys=0x%llx base=0x%llx\n",
                         (unsigned long long)hit_phys,
                         (unsigned long long)base);
                send_str(fd, line);
                dump_window(fd, dmap_base, hit_phys - 0x40);
                dump_base64(fd, dmap_base, base);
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
                 "BLK phys=0x%llx nonzero=%llu/%u sig=%d svm=%d elf=%d jboot=%d fail=%d\n",
                 (unsigned long long)(start + blk),
                 (unsigned long long)b_nonzero, (unsigned)blk_size,
                 b_sig, b_svm, b_elf, b_jboot, b_fail);
        send_str(fd, line);
    }

    snprintf(line, sizeof(line),
             "summary sig=%d svm=%d elf=%d jboot=%d nonzero=%llu/%llu ok_chunks=%d fail_chunks=%d\n",
             hits_sig, hits_svm, hits_elf, hits_jboot,
             (unsigned long long)nonzero_total, (unsigned long long)bytes_total,
             ok_chunks, fail_chunks);
    send_str(fd, line);
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "ptinject v1\n");

    uint64_t cr3 = 0;
    uint64_t dmap_base = find_dmap_base(&cr3);
    snprintf(line, sizeof(line), "dmap_base=0x%llx cr3=0x%llx\n",
             (unsigned long long)dmap_base, (unsigned long long)cr3);
    send_str(fd, line);
    if (!dmap_base || !cr3) {
        send_str(fd, "FATAL dmap_base\n");
        close(fd);
        return 1;
    }

    uint64_t pml4_pa = cr3 & PT_PTR_MASK;
    uint64_t dmap_work = dmap_base + WORK_PA;
    uint64_t idx4 = (dmap_work >> 39) & 0x1FF;
    uint64_t idx3 = (dmap_work >> 30) & 0x1FF;
    uint64_t idx2 = (dmap_work >> 21) & 0x1FF;
    snprintf(line, sizeof(line),
             "pml4_pa=0x%llx idx4=0x%llx idx3=0x%llx idx2=0x%llx\n",
             (unsigned long long)pml4_pa,
             (unsigned long long)idx4,
             (unsigned long long)idx3,
             (unsigned long long)idx2);
    send_str(fd, line);

    /* Walk: PML4 -> PDPT -> PD (alles ueber DMAP lesbar) */
    uint64_t pml4e = 0, pdpte = 0, template = 0;
    if (kread64(dmap_base + pml4_pa + 8 * idx4, &pml4e) || !(pml4e & PTE_PRESENT)) {
        send_str(fd, "FATAL pml4e\n");
        close(fd);
        return 1;
    }
    uint64_t pdpt_pa = pml4e & PT_PTR_MASK;

    if (kread64(dmap_base + pdpt_pa + 8 * idx3, &pdpte) || !(pdpte & PTE_PRESENT)) {
        send_str(fd, "FATAL pdpte\n");
        close(fd);
        return 1;
    }
    uint64_t pd_pa = pdpte & PT_PTR_MASK;
    snprintf(line, sizeof(line),
             "pml4e=0x%llx pdpt_pa=0x%llx pdpte=0x%llx pd_pa=0x%llx\n",
             (unsigned long long)pml4e, (unsigned long long)pdpt_pa,
             (unsigned long long)pdpte, (unsigned long long)pd_pa);
    send_str(fd, line);

    if (kread64(dmap_base + pd_pa + 8 * idx2, &template) || !(template & PTE_PRESENT)) {
        send_str(fd, "FATAL template\n");
        close(fd);
        return 1;
    }
    snprintf(line, sizeof(line),
             "template PD[0x%llx]=0x%llx present=%d ps=%d pa=0x%llx\n",
             (unsigned long long)idx2, (unsigned long long)template,
             (int)(template & PTE_PRESENT ? 1 : 0),
             (int)(template & PDE_PS_2M ? 1 : 0),
             (unsigned long long)(template & PA_2M_MASK));
    send_str(fd, line);

    if ((template & PA_2M_MASK) != WORK_PA) {
        send_str(fd, "FATAL template_pa_mismatch\n");
        close(fd);
        return 1;
    }

    unsigned char *chunk = (unsigned char *)malloc(CHUNK_SIZE);
    unsigned char *window = (unsigned char *)malloc(CHUNK_SIZE + SIG_LEN - 1);
    if (!chunk || !window) {
        send_str(fd, "FATAL malloc\n");
        close(fd);
        return 1;
    }

    /* 4 Eintraege injizieren: idx2-1..idx2-4 -> PA 0x64600000..0x64000000 */
    for (int step = 1; step <= 4; step++) {
        uint64_t t_idx = idx2 - (uint64_t)step;
        uint64_t t_pa = WORK_PA - ((uint64_t)step << 21);
        uint64_t pd_va = dmap_base + pd_pa + 8 * t_idx;

        uint64_t old = 0;
        int rrc = kread64(pd_va, &old);

        uint64_t newe = (template & ~PA_2M_MASK) | (t_pa & PA_2M_MASK);
        if (!(newe & PDE_PS_2M)) newe |= PDE_PS_2M;

        int wrc = kernel_copyin(&newe, (intptr_t)pd_va, 8);
        uint64_t chk = 0;
        kread64(pd_va, &chk);

        snprintf(line, sizeof(line),
                 "INJECT idx=0x%llx pa=0x%llx old=0x%llx(rrc=%d) new=0x%llx write_rc=%d verify=0x%llx %s\n",
                 (unsigned long long)t_idx, (unsigned long long)t_pa,
                 (unsigned long long)old, rrc,
                 (unsigned long long)newe, wrc,
                 (unsigned long long)chk,
                 (wrc == 0 && chk == newe) ? "OK" : "MISMATCH");
        send_str(fd, line);
    }

    /* Proben: je 2M-Seite einen 16-Byte-Read */
    int probes_ok = 0;
    for (uint64_t pa = INJ_START; pa < INJ_END; pa += 0x200000) {
        unsigned char buf[16];
        int rc = kernel_copyout((intptr_t)(dmap_base + pa), buf, sizeof(buf));
        if (rc == 0) {
            probes_ok++;
            snprintf(line, sizeof(line),
                     "PROBE pa=0x%llx OK hex=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
                     (unsigned long long)pa,
                     buf[0],buf[1],buf[2],buf[3],buf[4],buf[5],buf[6],buf[7],
                     buf[8],buf[9],buf[10],buf[11],buf[12],buf[13],buf[14],buf[15]);
        } else {
            snprintf(line, sizeof(line),
                     "PROBE pa=0x%llx FAIL rc=%d errno=%d\n",
                     (unsigned long long)pa, rc, errno);
        }
        send_str(fd, line);
    }

    if (probes_ok > 0) {
        scan_region(fd, dmap_base, INJ_START, INJ_END, chunk, window);
    } else {
        send_str(fd, "NO_PROBE_OK scan_skipped\n");
    }

    send_str(fd, "END\n");
    free(chunk);
    free(window);
    close(fd);
    return 0;
}
