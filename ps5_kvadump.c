/*
 * ps5_kvadump.c - PS5 14.22 KVA dumper for the 2M HV mapping
 *
 * Dumps 2 MiB from the KVA that ptwalk found for physical 0x64800000:
 *   kva = dmap_base + 0x64800000
 *
 * Build: prospero-clang -O2 -o kvadump.elf ps5_kvadump.c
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

#define KVA_BASE  0xFFFFAA5F64800000ULL
#define DUMP_SIZE 0x00200000ULL
#define CHUNK     0x4000u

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
        printf("kvadump: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("kvadump: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("kvadump: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    printf("kvadump: starting (fw uid=%d)\n", getuid());

    unsigned char *buf = (unsigned char *)malloc(CHUNK);
    if (!buf) {
        const char *msg = "FATAL malloc\n";
        send_all(fd, msg, strlen(msg));
        close(fd);
        return 1;
    }

    uint64_t off = 0;
    int failed = 0;

    while (off < DUMP_SIZE) {
        size_t n = (DUMP_SIZE - off) > CHUNK ? CHUNK : (size_t)(DUMP_SIZE - off);
        uint64_t kaddr = KVA_BASE + off;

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
    printf("kvadump: done (off=0x%llx failed=%d)\n",
           (unsigned long long)off, failed);
    return failed ? 1 : 0;
}
