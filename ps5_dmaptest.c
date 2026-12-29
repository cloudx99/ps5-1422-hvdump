/*
 * ps5_dmaptest.c - PS5 14.22 DMAP diagnostic (kernel R/W)
 *
 * 1. Derives the DMAP base from proc0 pmap (pml4u - cr3).
 * 2. Tries to read 16 bytes from:
 *      a) dmap_base + cr3        (the pml4 table itself - must work if DMAP is readable)
 *      b) dmap_base + 0x01000000 (low physical memory)
 *      c) dmap_base + 0x64000000 (primary HV candidate)
 * 3. Streams the results as text over TCP 9997.
 *
 * Build: prospero-clang -O2 -o dmaptest.elf ps5_dmaptest.c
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
        printf("dmaptest: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("dmaptest: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("dmaptest: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

static void report_read(int fd, const char *name, uint64_t kaddr) {
    unsigned char buf[16];
    memset(buf, 0, sizeof(buf));
    int rc = kernel_copyout((unsigned long)kaddr, buf, sizeof(buf));
    char line[256];
    if (rc == 0) {
        snprintf(line, sizeof(line),
                 "%s kaddr=0x%llx OK %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
                 name,
                 (unsigned long long)kaddr,
                 buf[0],buf[1],buf[2],buf[3],buf[4],buf[5],buf[6],buf[7],
                 buf[8],buf[9],buf[10],buf[11],buf[12],buf[13],buf[14],buf[15]);
    } else {
        snprintf(line, sizeof(line),
                 "%s kaddr=0x%llx FAIL rc=%d errno=%d\n",
                 name,
                 (unsigned long long)kaddr,
                 rc,
                 errno);
    }
    send_str(fd, line);
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    send_str(fd, "dmaptest v1\n");

    unsigned long proc = kernel_get_proc(0);
    char line[256];
    snprintf(line, sizeof(line), "proc0=0x%lx\n", proc);
    send_str(fd, line);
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
    snprintf(line, sizeof(line), "vmspace=0x%lx\n", vmspace);
    send_str(fd, line);

    unsigned long pml4u = 0, cr3 = 0;
    if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20,
                       &pml4u, sizeof(pml4u))) {
        send_str(fd, "FATAL pml4u\n");
        close(fd);
        return 1;
    }
    if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x28,
                       &cr3, sizeof(cr3))) {
        send_str(fd, "FATAL cr3\n");
        close(fd);
        return 1;
    }
    snprintf(line, sizeof(line), "pml4u=0x%lx cr3=0x%lx\n", pml4u, cr3);
    send_str(fd, line);

    uint64_t dmap_base = (uint64_t)(pml4u - cr3);
    snprintf(line, sizeof(line), "dmap_base=0x%llx\n",
             (unsigned long long)dmap_base);
    send_str(fd, line);

    report_read(fd, "PML4", dmap_base + (uint64_t)cr3);
    report_read(fd, "LOW16M", dmap_base + 0x01000000ULL);
    report_read(fd, "HV64M", dmap_base + 0x64000000ULL);

    send_str(fd, "END\n");
    close(fd);
    return 0;
}
