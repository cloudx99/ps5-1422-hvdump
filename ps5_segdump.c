/*
 * ps5_segdump.c - PS5 14.22 vm_phys_segs dumper + DMAP probe
 *
 * Reads the kernel's vm_phys_segs[] array (static VA 0xffffffff8392d9a0 + slide),
 * prints each segment's start/end/domain/free_queues, and probes DMAP readability
 * at the segment start (dmap_base + start).
 *
 * Build: prospero-clang -O2 -o segdump.elf ps5_segdump.c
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

#define STATIC_TEXT_BASE   0xFFFFFFFF80210000ULL
#define STATIC_PHYS_SEGS   0xFFFFFFFF8392D9A0ULL
#define MAX_SEGS           32

struct vm_phys_seg_1422 {
    uint64_t start;       // +0x00
    uint64_t end;         // +0x08
    uint64_t first_page;  // +0x10
    uint32_t domain;      // +0x18
    uint32_t pad;
    uint64_t free_queues; // +0x20
} __attribute__((packed));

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
        printf("segdump: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("segdump: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("segdump: listening on 0.0.0.0:%u\n", port);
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

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    send_str(fd, "segdump v1\n");

    uint64_t text_base = (uint64_t)KERNEL_ADDRESS_TEXT_BASE;
    uint64_t slide = text_base - STATIC_TEXT_BASE;
    char line[512];
    snprintf(line, sizeof(line),
             "text_base=0x%llx slide=0x%llx\n",
             (unsigned long long)text_base,
             (unsigned long long)slide);
    send_str(fd, line);

    uint64_t dmap_base = find_dmap_base();
    snprintf(line, sizeof(line), "dmap_base=0x%llx\n",
             (unsigned long long)dmap_base);
    send_str(fd, line);
    if (!dmap_base) {
        send_str(fd, "FATAL dmap_base\n");
        close(fd);
        return 1;
    }

    uint64_t segs_addr = STATIC_PHYS_SEGS + slide;
    snprintf(line, sizeof(line), "phys_segs=0x%llx\n",
             (unsigned long long)segs_addr);
    send_str(fd, line);

    struct vm_phys_seg_1422 segs[MAX_SEGS];
    memset(segs, 0, sizeof(segs));
    int rc = kernel_copyout((unsigned long)segs_addr, segs, sizeof(segs));
    snprintf(line, sizeof(line), "read_rc=%d errno=%d\n", rc, errno);
    send_str(fd, line);
    if (rc != 0) {
        send_str(fd, "FATAL phys_segs\n");
        close(fd);
        return 1;
    }

    for (int i = 0; i < MAX_SEGS; i++) {
        const struct vm_phys_seg_1422 *s = &segs[i];
        int plausible = (s->start < 0x100000000000ULL &&
                         s->end > s->start &&
                         s->end < 0x100000000000ULL &&
                         (s->end - s->start) < 0x100000000000ULL);
        if (!plausible) continue;

        unsigned char probe[16];
        memset(probe, 0, sizeof(probe));
        int prc = kernel_copyout((unsigned long)(dmap_base + s->start),
                                 probe, sizeof(probe));

        snprintf(line, sizeof(line),
                 "SEG %2d start=0x%012llx end=0x%012llx size=0x%llx domain=%u free=0x%llx dmap=%s",
                 i,
                 (unsigned long long)s->start,
                 (unsigned long long)s->end,
                 (unsigned long long)(s->end - s->start),
                 s->domain,
                 (unsigned long long)s->free_queues,
                 prc == 0 ? "OK" : "FAIL");
        if (prc == 0) {
            snprintf(line + strlen(line), sizeof(line) - strlen(line),
                     " %02x%02x%02x%02x%02x%02x%02x%02x",
                     probe[0],probe[1],probe[2],probe[3],
                     probe[4],probe[5],probe[6],probe[7]);
        } else {
            snprintf(line + strlen(line), sizeof(line) - strlen(line),
                     " rc=%d errno=%d", prc, errno);
        }
        snprintf(line + strlen(line), sizeof(line) - strlen(line), "\n");
        send_str(fd, line);
    }

    send_str(fd, "END\n");
    close(fd);
    return 0;
}
