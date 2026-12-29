/*
 * ps5_hvdump2.c - PS5 14.22 Hypervisor full-region dumper (kernel R/W + DMAP)
 *
 * Dumps the complete primary HV candidate region:
 *   physical 0x64000000 .. 0x6482C000 (0x82C000 bytes, ~8.17 MiB)
 *
 * Uses kernel_copyout() on the FreeBSD amd64 DMAP window:
 *   DMAP_BASE = 0xFFFFF80000000000
 *   kaddr     = DMAP_BASE + phys
 *
 * Listens on TCP 0.0.0.0:9997, accepts one client, then streams the raw
 * region bytes. Capture on the host with:
 *   nc <PS5_IP> 9997 > hv_primary.bin
 *
 * Build (ps5-payload-sdk v0.50):
 *   prospero-clang -O2 -o hvdump2.elf ps5_hvdump2.c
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

#define HV_PHYS_BASE  0x0000000064000000ULL
#define HV_PHYS_SIZE  0x000000000082C000ULL
#define CHUNK         0x4000u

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

static unsigned long long find_dmap_base(void) {
    unsigned long proc = 0;
    unsigned long vmspace = 0;
    unsigned long pml4u = 0;
    unsigned long cr3 = 0;

    proc = kernel_get_proc(0);
    if (!proc) return 0;

    if (kernel_copyout((unsigned long)(proc + KERNEL_OFFSET_PROC_P_VMSPACE),
                       &vmspace, sizeof(vmspace))) return 0;
    if (!vmspace) return 0;

    if (kernel_copyout((unsigned long)(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20),
                       &pml4u, sizeof(pml4u))) return 0;
    if (kernel_copyout((unsigned long)(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x28),
                       &cr3, sizeof(cr3))) return 0;
    if (!pml4u || !cr3 || pml4u < cr3) return 0;

    return (unsigned long long)(pml4u - cr3);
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
        printf("hvdump2: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("hvdump2: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("hvdump2: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) {
        printf("hvdump2: no connection\n");
        return 1;
    }

    printf("hvdump2: starting (fw uid=%d)\n", getuid());

    unsigned long long dmap_base = find_dmap_base();
    if (!dmap_base) {
        const char *msg = "FATAL dmap_base\n";
        send_all(fd, msg, strlen(msg));
        close(fd);
        return 1;
    }
    printf("hvdump2: dmap_base=0x%llx\n", dmap_base);

    unsigned char *buf = (unsigned char *)malloc(CHUNK);
    if (!buf) {
        const char *msg = "FATAL malloc\n";
        send_all(fd, msg, strlen(msg));
        close(fd);
        return 1;
    }

    uint64_t off = 0;
    int failed = 0;

    while (off < HV_PHYS_SIZE) {
        size_t n = (HV_PHYS_SIZE - off) > CHUNK ? CHUNK : (size_t)(HV_PHYS_SIZE - off);
        uint64_t kaddr = dmap_base + HV_PHYS_BASE + off;

        int rc = kernel_copyout((unsigned long)kaddr, buf, (unsigned long)n);
        if (rc != 0) {
            char msg[128];
            snprintf(msg, sizeof(msg), "FAIL off=0x%llx kaddr=0x%llx rc=%d\n",
                     (unsigned long long)off,
                     (unsigned long long)kaddr,
                     rc);
            send_all(fd, msg, strlen(msg));
            failed = 1;
            break;
        }

        if (send_all(fd, buf, n) != 0) {
            failed = 1;
            break;
        }
        off += n;
    }

    if (!failed) {
        const char *msg = "END\n";
        send_all(fd, msg, strlen(msg));
    }

    free(buf);
    close(fd);
    printf("hvdump2: done (off=0x%llx failed=%d)\n",
           (unsigned long long)off, failed);
    return failed ? 1 : 0;
}
