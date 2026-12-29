/*
 * ps5_ptwalk.c - PS5 14.22 kernel page-table walker for the HV gap
 *
 * Walks the kernel half of the page tables (PML4 indices 256-511) and reports
 * every virtual address that maps into the physical gap:
 *   0x0064000000 .. 0x006482C000
 *
 * The walker uses the DMAP window to read the page tables themselves:
 *   table_kva = dmap_base + table_phys
 *
 * Build: prospero-clang -O2 -o ptwalk.elf ps5_ptwalk.c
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

#define TARGET_START 0x0000000064000000ULL
#define TARGET_END   0x000000006482C000ULL

#define PTE_PRESENT  0x1ULL
#define PTE_PS       0x80ULL

#define ADDR_MASK_4K  0x000FFFFFFFFFF000ULL
#define ADDR_MASK_2M  0x000FFFFFFFE00000ULL
#define ADDR_MASK_1G  0x000FFFFFFFC0000000ULL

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
        printf("ptwalk: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("ptwalk: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("ptwalk: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

static int kread(uint64_t kaddr, void *buf, size_t len) {
    return kernel_copyout((unsigned long)kaddr, buf, (unsigned long)len);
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

static int hit(uint64_t fd, uint64_t va, uint64_t pa, const char *level) {
    if (pa >= TARGET_START && pa < TARGET_END) {
        char line[256];
        snprintf(line, sizeof(line),
                 "HIT %s va=0x%llx pa=0x%llx\n",
                 level,
                 (unsigned long long)va,
                 (unsigned long long)pa);
        send_str(fd, line);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    send_str(fd, "ptwalk v1\n");

    uint64_t dmap_base = find_dmap_base();
    char line[256];
    snprintf(line, sizeof(line), "dmap_base=0x%llx\n",
             (unsigned long long)dmap_base);
    send_str(fd, line);
    if (!dmap_base) {
        send_str(fd, "FATAL dmap_base\n");
        close(fd);
        return 1;
    }

    unsigned long proc = kernel_get_proc(0);
    if (!proc) {
        send_str(fd, "FATAL proc0\n");
        close(fd);
        return 1;
    }

    unsigned long vmspace = 0;
    if (kernel_copyout(proc + KERNEL_OFFSET_PROC_P_VMSPACE,
                       &vmspace, sizeof(vmspace))) {
        send_str(fd, "FATAL vmspace\n");
        close(fd);
        return 1;
    }

    unsigned long pmap = 0;
    if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP,
                       &pmap, sizeof(pmap))) {
        send_str(fd, "FATAL pmap\n");
        close(fd);
        return 1;
    }

    uint64_t cr3 = 0;
    if (kernel_copyout(pmap + 0x28, &cr3, sizeof(cr3))) {
        send_str(fd, "FATAL cr3\n");
        close(fd);
        return 1;
    }

    snprintf(line, sizeof(line),
             "proc0=0x%lx vmspace=0x%lx pmap=0x%lx cr3=0x%llx\n",
             proc, vmspace, pmap,
             (unsigned long long)cr3);
    send_str(fd, line);

    uint64_t pml4_phys = cr3 & ADDR_MASK_4K;
    uint64_t pml4_kva = dmap_base + pml4_phys;
    uint64_t pml4[512];
    if (kread(pml4_kva, pml4, sizeof(pml4)) != 0) {
        send_str(fd, "FATAL pml4_read\n");
        close(fd);
        return 1;
    }

    int hits = 0;
    for (int i = 256; i < 512; i++) {
        uint64_t pml4e = pml4[i];
        if (!(pml4e & PTE_PRESENT)) continue;

        uint64_t va_base = (uint64_t)i << 39;
        uint64_t pdpt_phys = pml4e & ADDR_MASK_4K;
        uint64_t pdpt_kva = dmap_base + pdpt_phys;
        uint64_t pdpt[512];
        if (kread(pdpt_kva, pdpt, sizeof(pdpt)) != 0) continue;

        for (int j = 0; j < 512; j++) {
            uint64_t pdpte = pdpt[j];
            if (!(pdpte & PTE_PRESENT)) continue;

            uint64_t va = va_base | ((uint64_t)j << 30);

            if (pdpte & PTE_PS) {
                uint64_t pa = pdpte & ADDR_MASK_1G;
                hits += hit(fd, va, pa, "1G");
                continue;
            }

            uint64_t pd_phys = pdpte & ADDR_MASK_4K;
            uint64_t pd_kva = dmap_base + pd_phys;
            uint64_t pd[512];
            if (kread(pd_kva, pd, sizeof(pd)) != 0) continue;

            for (int k = 0; k < 512; k++) {
                uint64_t pde = pd[k];
                if (!(pde & PTE_PRESENT)) continue;

                uint64_t va2 = va | ((uint64_t)k << 21);

                if (pde & PTE_PS) {
                    uint64_t pa = pde & ADDR_MASK_2M;
                    hits += hit(fd, va2, pa, "2M");
                    continue;
                }

                uint64_t pt_phys = pde & ADDR_MASK_4K;
                uint64_t pt_kva = dmap_base + pt_phys;
                uint64_t pt[512];
                if (kread(pt_kva, pt, sizeof(pt)) != 0) continue;

                for (int l = 0; l < 512; l++) {
                    uint64_t pte = pt[l];
                    if (!(pte & PTE_PRESENT)) continue;

                    uint64_t va3 = va2 | ((uint64_t)l << 12);
                    uint64_t pa = pte & ADDR_MASK_4K;
                    hits += hit(fd, va3, pa, "4K");
                }
            }
        }
    }

    snprintf(line, sizeof(line), "hits=%d\n", hits);
    send_str(fd, line);
    send_str(fd, "END\n");
    close(fd);
    return 0;
}
