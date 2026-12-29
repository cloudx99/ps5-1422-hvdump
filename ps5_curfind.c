/*
 * ps5_curfind.c - PS5 14.22 current-process mapping finder for the HV signature page
 *
 * 1. Uses getpid() + kernel_get_proc() to walk the *current* process page tables.
 * 2. Finds the KVA that maps physical page 0x5e7da000.
 * 3. Reads that page and reports the exact offset of the 37-byte hypervisor signature.
 *
 * Build: prospero-clang -O2 -o curfind.elf ps5_curfind.c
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

#define TARGET_PA 0x00000005e7da000ULL

#define SIG_LEN 37
static const unsigned char signature[SIG_LEN] = {
    0x48,0x79,0x4c,0x6f,0x6e,0x6f,0x6d,0x65,
    0x3a,0x20,0x77,0x72,0x6f,0x6e,0x67,0x20,
    0x6d,0x61,0x67,0x69,0x63,0x0a,0x00,0x48,
    0x56,0x20,0x6c,0x6f,0x61,0x64,0x65,0x72,
    0x2e,0x2e,0x2e,0x0a,0x00
};

#define PTE_PRESENT 0x1ULL
#define PTE_PS      0x80ULL
#define ADDR_MASK_4K 0x000FFFFFFFFFF000ULL
#define ADDR_MASK_2M 0x000FFFFFFFE00000ULL
#define ADDR_MASK_1G 0x000FFFFFFFC0000000ULL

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
        printf("curfind: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("curfind: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("curfind: listening on 0.0.0.0:%u\n", port);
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

static int find_sig(const unsigned char *buf, size_t len) {
    if (len < SIG_LEN) return -1;
    for (size_t i = 0; i + SIG_LEN <= len; i++) {
        if (memcmp(buf + i, signature, SIG_LEN) == 0) return (int)i;
    }
    return -1;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    send_str(fd, "curfind v1\n");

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

    pid_t pid = getpid();
    unsigned long proc = kernel_get_proc(pid);
    snprintf(line, sizeof(line),
             "pid=%d proc=0x%lx\n",
             pid, proc);
    send_str(fd, line);
    if (!proc) {
        send_str(fd, "FATAL proc\n");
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

    unsigned long pmap = vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP;

    uint64_t cr3 = 0;
    if (kernel_copyout(pmap + 0x28, &cr3, sizeof(cr3))) {
        send_str(fd, "FATAL cr3\n");
        close(fd);
        return 1;
    }

    snprintf(line, sizeof(line),
             "vmspace=0x%lx pmap=0x%lx cr3=0x%llx\n",
             vmspace, pmap,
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

    uint64_t found_kva = 0;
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
                if (TARGET_PA >= pa && TARGET_PA < pa + 0x40000000ULL) {
                    uint64_t kva = va + (TARGET_PA - pa);
                    snprintf(line, sizeof(line),
                             "HIT 1G kva=0x%llx\n",
                             (unsigned long long)kva);
                    send_str(fd, line);
                    found_kva = kva;
                    hits++;
                }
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
                    if (TARGET_PA >= pa && TARGET_PA < pa + 0x00200000ULL) {
                        uint64_t kva = va2 + (TARGET_PA - pa);
                        snprintf(line, sizeof(line),
                                 "HIT 2M kva=0x%llx\n",
                                 (unsigned long long)kva);
                        send_str(fd, line);
                        found_kva = kva;
                        hits++;
                    }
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
                    if (pa == TARGET_PA) {
                        snprintf(line, sizeof(line),
                                 "HIT 4K kva=0x%llx\n",
                                 (unsigned long long)va3);
                        send_str(fd, line);
                        found_kva = va3;
                        hits++;
                    }
                }
            }
        }
    }

    snprintf(line, sizeof(line), "hits=%d\n", hits);
    send_str(fd, line);

    if (found_kva) {
        unsigned char page[4096];
        int rc = kread(found_kva, page, sizeof(page));
        snprintf(line, sizeof(line),
                 "page_read_rc=%d errno=%d\n",
                 rc, errno);
        send_str(fd, line);

        if (rc == 0) {
            int off = find_sig(page, sizeof(page));
            if (off >= 0) {
                snprintf(line, sizeof(line),
                         "SIG off=0x%x first16=%02x%02x%02x%02x%02x%02x%02x%02x\n",
                         off,
                         page[off],page[off+1],page[off+2],page[off+3],
                         page[off+4],page[off+5],page[off+6],page[off+7]);
                send_str(fd, line);
            } else {
                send_str(fd, "SIG not_found_in_page\n");
            }
        }
    }

    send_str(fd, "END\n");
    close(fd);
    return 0;
}
