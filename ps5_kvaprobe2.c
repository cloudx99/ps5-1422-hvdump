/*
 * ps5_kvaprobe2.c - PS5 14.22 canonical KVA page probe
 *
 * Earlier kvaprobe used a non-canonical KVA (missing the 0xffff prefix),
 * so every page read failed with EFAULT. This version probes the correct
 * canonical KVA:
 *   0xffffff80a03da000
 *
 * Build: prospero-clang -O2 -o kvaprobe2.elf ps5_kvaprobe2.c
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

#define CENTER_KVA 0xffffff80a03da000ULL
#define RANGE      0x00100000ULL
#define PAGE_SIZE  0x1000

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
        printf("kvaprobe2: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("kvaprobe2: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("kvaprobe2: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    send_str(fd, "kvaprobe2 v1\n");

    char line[256];
    snprintf(line, sizeof(line),
             "center=0x%llx range=0x%llx\n",
             (unsigned long long)CENTER_KVA,
             (unsigned long long)RANGE);
    send_str(fd, line);

    unsigned char buf[16];

    int ok_pages = 0;
    int fail_pages = 0;

    for (uint64_t off = 0; off <= RANGE * 2; off += PAGE_SIZE) {
        uint64_t kaddr = CENTER_KVA - RANGE + off;
        int rc = kernel_copyout((unsigned long)kaddr, buf, sizeof(buf));

        if (rc == 0) {
            ok_pages++;
            snprintf(line, sizeof(line),
                     "PAGE 0x%llx OK %02x%02x%02x%02x%02x%02x%02x%02x\n",
                     (unsigned long long)kaddr,
                     buf[0],buf[1],buf[2],buf[3],
                     buf[4],buf[5],buf[6],buf[7]);
        } else {
            fail_pages++;
            snprintf(line, sizeof(line),
                     "PAGE 0x%llx FAIL rc=%d errno=%d\n",
                     (unsigned long long)kaddr,
                     rc,
                     errno);
        }
        send_str(fd, line);
    }

    snprintf(line, sizeof(line),
             "ok=%d fail=%d\n",
             ok_pages, fail_pages);
    send_str(fd, line);
    send_str(fd, "END\n");
    close(fd);
    return 0;
}
