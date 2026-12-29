/*
 * ps5_kvapte.c - PS5 14.22 PTE dump for the hypervisor signature KVA
 *
 * Walks the kernel page tables to the PTE for:
 *   kva = 0xff80a03da000
 * and prints the raw PML4E, PDPTE, PDE and PTE values including flags.
 *
 * Build: prospero-clang -O2 -o kvapte.elf ps5_kvapte.c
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

#define TARGET_KVA 0xff80a03da000ULL

#define PTE_PRESENT 0x1ULL
#define PTE_RW      0x2ULL
#define PTE_USER    0x4ULL
#define PTE_PS      0x80ULL
#define PTE_ACCESSED 0x20ULL
#define PTE_DIRTY   0x40ULL
#define PTE_NX      0x8000000000000000ULL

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
        printf("kvapte: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("kvapte: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("kvapte: listening on 0.0.0.0:%u\n", port);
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

static void print_entry(int fd, const char *name, uint64_t entry) {
    char line[512];
    snprintf(line, sizeof(line),
             "%s raw=0x%016llx pa=0x%016llx flags=%s%s%s%s%s%s%s\n",
             name,
             (unsigned long long)entry,
             (unsigned long long)(entry & ADDR_MASK_4K),
             (entry & PTE_PRESENT) ? "P" : "-",
             (entry & PTE_RW) ? "RW" : "RO",
             (entry & PTE_USER) ? "U" : "S",
             (entry & PTE_PS) ? "PS" : "-",
             (entry & PTE_ACCESSED) ? "A" : "-",
             (entry & PTE_DIRTY) ? "D" : "-",
             (entry & PTE_NX) ? "NX" : "X");
    send_str(fd, line);
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    send_str(fd, "kvapte v1\n");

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

    unsigned long pmap = vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP;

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

    uint64_t va = TARGET_KVA;
    int pml4i = (int)((va >> 39) & 0x1ff);
    int pdpti = (int)((va >> 30) & 0x1ff);
    int pdi   = (int)((va >> 21) & 0x1ff);
    int pti   = (int)((va >> 12) & 0x1ff);

    snprintf(line, sizeof(line),
             "kva=0x%llx pml4i=%d pdpti=%d pdi=%d pti=%d\n",
             (unsigned long long)va,
             pml4i, pdpti, pdi, pti);
    send_str(fd, line);

    uint64_t pml4_phys = cr3 & ADDR_MASK_4K;
    uint64_t pml4_kva = dmap_base + pml4_phys;
    uint64_t pml4e = 0;
    if (kread(pml4_kva + (uint64_t)pml4i * 8, &pml4e, sizeof(pml4e)) != 0) {
        send_str(fd, "FATAL pml4e_read\n");
        close(fd);
        return 1;
    }
    print_entry(fd, "PML4E", pml4e);

    if (!(pml4e & PTE_PRESENT)) {
        send_str(fd, "FATAL pml4e_not_present\n");
        close(fd);
        return 1;
    }

    uint64_t pdpt_phys = pml4e & ADDR_MASK_4K;
    uint64_t pdpt_kva = dmap_base + pdpt_phys;
    uint64_t pdpte = 0;
    if (kread(pdpt_kva + (uint64_t)pdpti * 8, &pdpte, sizeof(pdpte)) != 0) {
        send_str(fd, "FATAL pdpte_read\n");
        close(fd);
        return 1;
    }
    print_entry(fd, "PDPTE", pdpte);

    if (!(pdpte & PTE_PRESENT)) {
        send_str(fd, "FATAL pdpte_not_present\n");
        close(fd);
        return 1;
    }

    if (pdpte & PTE_PS) {
        print_entry(fd, "1G_PAGE", pdpte);
        send_str(fd, "END\n");
        close(fd);
        return 0;
    }

    uint64_t pd_phys = pdpte & ADDR_MASK_4K;
    uint64_t pd_kva = dmap_base + pd_phys;
    uint64_t pde = 0;
    if (kread(pd_kva + (uint64_t)pdi * 8, &pde, sizeof(pde)) != 0) {
        send_str(fd, "FATAL pde_read\n");
        close(fd);
        return 1;
    }
    print_entry(fd, "PDE", pde);

    if (!(pde & PTE_PRESENT)) {
        send_str(fd, "FATAL pde_not_present\n");
        close(fd);
        return 1;
    }

    if (pde & PTE_PS) {
        print_entry(fd, "2M_PAGE", pde);
        send_str(fd, "END\n");
        close(fd);
        return 0;
    }

    uint64_t pt_phys = pde & ADDR_MASK_4K;
    uint64_t pt_kva = dmap_base + pt_phys;
    uint64_t pte = 0;
    if (kread(pt_kva + (uint64_t)pti * 8, &pte, sizeof(pte)) != 0) {
        send_str(fd, "FATAL pte_read\n");
        close(fd);
        return 1;
    }
    print_entry(fd, "PTE", pte);

    send_str(fd, "END\n");
    close(fd);
    return 0;
}
