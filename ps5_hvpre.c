/*
 * ps5_hvpre.c - PS5 14.22 HV preflight v2 (read-only, boot-specific)
 * Copyright KernelKatio
 *
 * v1 (02.01.2027) lieferte nur "hvpre v1" und dann Kernel-Panic. Ursache
 * nicht bewiesen; die fruehere Annahme "SDK-Offsets stale" ist widerlegt
 * (mit args->kdata_base_addr passen die SDK-14.22-Konstanten exakt auf die
 * live gemessenen Werte). v2 macht deshalb jede Kernel-Lesung einzeln
 * sichtbar: STEP-Zeile + kurze Pause VOR dem Read, TCP_NODELAY, strenge
 * Sanity-Checks fuer vmspace/pml4u/cr3/dmap, keine DMAP-Probes im Gap,
 * Tabellen-Phys-Checks im Page-Table-Walk.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <ps5/kernel.h>
#include <ps5/payload.h>

#ifndef DUMP_PORT
#define DUMP_PORT 9997
#endif

#define TARGET_START 0x0000000064000000ULL
#define TARGET_END   0x000000006482C000ULL
#define PTE_P  0x001ULL
#define PTE_RW 0x002ULL
#define PTE_US 0x004ULL
#define PTE_PS 0x080ULL
#define PTE_NX (1ULL<<63)
#define AM_4K  0x000FFFFFFFFFF000ULL
#define AM_2M  0x000FFFFFFFE00000ULL
#define AM_1G  0x000FFFFFFFC0000000ULL
#define MAX_PHYS 0x0000001000000000ULL /* 64 GiB: page-table pages must be RAM */

static int g_fd = -1;
static int g_hits = 0;

static void msleep(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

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

static void S(const char *s) {
    if (g_fd >= 0) send_all(g_fd, s, strlen(s));
}

static void Sf(const char *fmt, ...) {
    char b[640];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    S(b);
}

/* STEP line is sent and given time to leave the box before a risky read. */
static void Step(const char *fmt, ...) {
    char b[640];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    S(b);
    msleep(150);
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
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 1) != 0) {
        close(fd);
        return -1;
    }
    printf("hvpre v2: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    if (cfd >= 0) setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return cfd;
}

static int kread(uint64_t kaddr, void *buf, size_t len) {
    return kernel_copyout((intptr_t)kaddr, buf, len);
}

static int is_kptr(uint64_t p) {
    return p >= 0xffff800000000000ULL;
}

static void report_hit(const char *lvl, uint64_t va, uint64_t pa, uint64_t pte) {
    int p = (pte & PTE_P) != 0, rw = (pte & PTE_RW) != 0, us = (pte & PTE_US) != 0;
    int nx = (pte & PTE_NX) != 0, ps = (pte & PTE_PS) != 0;
    Sf("HIT %s va=0x%llx pa=0x%llx pte=0x%016llx P=%d RW=%d US=%d NX=%d PS=%d\n",
       lvl, (unsigned long long)va, (unsigned long long)pa,
       (unsigned long long)pte, p, rw, us, nx, ps);
    g_hits++;
}

int main(void) {
    g_fd = listen_host(DUMP_PORT);
    if (g_fd < 0) return 1;
    S("hvpre v2\n");
    msleep(150);

    payload_args_t *pa = payload_get_args();
    if (pa) {
        Sf("ARGS kdata=0x%llx kpipe=0x%llx rwpair=%d/%d rwpipe=%d/%d\n",
           (unsigned long long)pa->kdata_base_addr,
           (unsigned long long)pa->kpipe_addr,
           pa->rwpair ? pa->rwpair[0] : -1, pa->rwpair ? pa->rwpair[1] : -1,
           pa->rwpipe ? pa->rwpipe[0] : -1, pa->rwpipe ? pa->rwpipe[1] : -1);
    } else {
        S("ARGS null\n");
    }
    Sf("GLOBALS data=0x%llx text=0x%llx allproc=0x%llx rootvnode=0x%llx secflags=0x%llx vmspace_pmap=0x%llx proc_vmspace=0x%llx\n",
       (unsigned long long)KERNEL_ADDRESS_DATA_BASE,
       (unsigned long long)KERNEL_ADDRESS_TEXT_BASE,
       (unsigned long long)KERNEL_ADDRESS_ALLPROC,
       (unsigned long long)KERNEL_ADDRESS_ROOTVNODE,
       (unsigned long long)KERNEL_ADDRESS_SECURITY_FLAGS,
       (unsigned long long)KERNEL_OFFSET_VMSPACE_VM_PMAP,
       (unsigned long long)KERNEL_OFFSET_PROC_P_VMSPACE);
    msleep(150);

    Step("STEP 1 kread ALLPROC (8B) at 0x%llx\n",
         (unsigned long long)KERNEL_ADDRESS_ALLPROC);
    uint64_t head = 0;
    errno = 0;
    int rc = kread((uint64_t)KERNEL_ADDRESS_ALLPROC, &head, sizeof(head));
    Sf("STEP 1 rc=%d errno=%d head=0x%llx\n", rc, errno, (unsigned long long)head);
    msleep(100);

    Step("STEP 2 kernel_get_proc(0)\n");
    unsigned long proc0 = kernel_get_proc(0);
    Sf("STEP 2 proc0=0x%lx\n", proc0);
    msleep(100);
    if (!is_kptr((uint64_t)proc0)) {
        S("FATAL proc0\nEND\n");
        msleep(150);
        close(g_fd);
        return 0;
    }

    unsigned long vmspace = 0;
    Step("STEP 3 kread vmspace at 0x%llx\n",
         (unsigned long long)(proc0 + (uint64_t)KERNEL_OFFSET_PROC_P_VMSPACE));
    errno = 0;
    rc = kread((uint64_t)(proc0 + (uint64_t)KERNEL_OFFSET_PROC_P_VMSPACE),
               &vmspace, sizeof(vmspace));
    Sf("STEP 3 rc=%d errno=%d vmspace=0x%lx\n", rc, errno, vmspace);
    msleep(100);
    if (rc != 0 || !is_kptr((uint64_t)vmspace)) {
        S("FATAL vmspace\nEND\n");
        msleep(150);
        close(g_fd);
        return 0;
    }

    unsigned long pmap = vmspace + (unsigned long)KERNEL_OFFSET_VMSPACE_VM_PMAP;
    uint64_t pml4u = 0, cr3 = 0;
    Step("STEP 4a kread pml4u at 0x%llx\n", (unsigned long long)(pmap + 0x20));
    errno = 0;
    rc = kread((uint64_t)(pmap + 0x20), &pml4u, sizeof(pml4u));
    Sf("STEP 4a rc=%d errno=%d pml4u=0x%llx\n", rc, errno, (unsigned long long)pml4u);
    msleep(100);
    Step("STEP 4b kread cr3 at 0x%llx\n", (unsigned long long)(pmap + 0x28));
    errno = 0;
    rc = kread((uint64_t)(pmap + 0x28), &cr3, sizeof(cr3));
    Sf("STEP 4b rc=%d errno=%d cr3=0x%llx\n", rc, errno, (unsigned long long)cr3);
    msleep(100);

    if (!is_kptr(pml4u) || (pml4u & 0xfff) != 0 || cr3 == 0 || cr3 >= MAX_PHYS) {
        Sf("FATAL pmap values pml4u=0x%llx cr3=0x%llx\n",
           (unsigned long long)pml4u, (unsigned long long)cr3);
        S("END\n");
        msleep(150);
        close(g_fd);
        return 0;
    }
    uint64_t dmap = pml4u - cr3;
    if (!is_kptr(dmap) || (dmap & 0xffffffffULL) != 0) {
        Sf("FATAL dmap sanity dmap=0x%llx\n", (unsigned long long)dmap);
        S("END\n");
        msleep(150);
        close(g_fd);
        return 0;
    }
    Sf("DMAP base=0x%llx pml4_phys=0x%llx\n",
       (unsigned long long)dmap, (unsigned long long)(cr3 & AM_4K));
    msleep(100);

    uint64_t pml4_phys = cr3 & AM_4K;
    uint64_t pml4[512];
    memset(pml4, 0, sizeof(pml4));
    Step("STEP 5 kread PML4 page (0x1000B) at 0x%llx\n",
         (unsigned long long)(dmap + pml4_phys));
    errno = 0;
    rc = kread(dmap + pml4_phys, pml4, sizeof(pml4));
    Sf("STEP 5 rc=%d errno=%d\n", rc, errno);
    msleep(100);
    if (rc != 0) {
        S("FATAL pml4_read\nEND\n");
        msleep(150);
        close(g_fd);
        return 0;
    }

    int upper_present = 0;
    for (int i = 256; i < 512; i++) {
        if (pml4[i] & PTE_P) upper_present++;
    }
    Sf("PML4 upper present=%d\n", upper_present);

    int fails = 0, badphys = 0, hits_before = 0;
    uint64_t pdpt_reads = 0, pd_reads = 0, pt_reads = 0;
    for (int i = 256; i < 512; i++) {
        uint64_t e4 = pml4[i];
        if (!(e4 & PTE_P)) continue;
        uint64_t va4 = ((uint64_t)i) << 39;
        if (va4 & (1ULL << 47)) va4 |= 0xFFFF000000000000ULL;
        uint64_t pdpt_phys = e4 & AM_4K;
        if (!pdpt_phys || pdpt_phys >= MAX_PHYS || (pdpt_phys & 0xfff) != 0) {
            badphys++;
            continue;
        }
        uint64_t pdpt[512];
        if (kread(dmap + pdpt_phys, pdpt, sizeof(pdpt)) != 0) {
            fails++;
            continue;
        }
        pdpt_reads++;
        for (int j = 0; j < 512; j++) {
            uint64_t e3 = pdpt[j];
            if (!(e3 & PTE_P)) continue;
            uint64_t va3 = va4 | (((uint64_t)j) << 30);
            if (e3 & PTE_PS) {
                uint64_t pa = e3 & AM_1G;
                if (pa >= TARGET_START && pa < TARGET_END) report_hit("1G", va3, pa, e3);
                continue;
            }
            uint64_t pd_phys = e3 & AM_4K;
            if (!pd_phys || pd_phys >= MAX_PHYS || (pd_phys & 0xfff) != 0) {
                badphys++;
                continue;
            }
            uint64_t pd[512];
            if (kread(dmap + pd_phys, pd, sizeof(pd)) != 0) {
                fails++;
                continue;
            }
            pd_reads++;
            for (int k = 0; k < 512; k++) {
                uint64_t e2 = pd[k];
                if (!(e2 & PTE_P)) continue;
                uint64_t va2 = va3 | (((uint64_t)k) << 21);
                if (e2 & PTE_PS) {
                    uint64_t pa = e2 & AM_2M;
                    if (pa >= TARGET_START && pa < TARGET_END) report_hit("2M", va2, pa, e2);
                    continue;
                }
                uint64_t pt_phys = e2 & AM_4K;
                if (!pt_phys || pt_phys >= MAX_PHYS || (pt_phys & 0xfff) != 0) {
                    badphys++;
                    continue;
                }
                uint64_t pt[512];
                if (kread(dmap + pt_phys, pt, sizeof(pt)) != 0) {
                    fails++;
                    continue;
                }
                pt_reads++;
                for (int l = 0; l < 512; l++) {
                    uint64_t e1 = pt[l];
                    if (!(e1 & PTE_P)) continue;
                    uint64_t pa = e1 & AM_4K;
                    if (pa >= TARGET_START && pa < TARGET_END) {
                        uint64_t va1 = va2 | (((uint64_t)l) << 12);
                        report_hit("4K", va1, pa, e1);
                    }
                }
            }
        }
    }
    Sf("WALK pdpt_reads=%llu pd_reads=%llu pt_reads=%llu fails=%d badphys=%d hits=%d\n",
       (unsigned long long)pdpt_reads, (unsigned long long)pd_reads,
       (unsigned long long)pt_reads, fails, badphys, g_hits);
    (void)hits_before;
    S("END\n");
    msleep(200);
    close(g_fd);
    return 0;
}
