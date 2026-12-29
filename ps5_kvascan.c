/*
 * ps5_kvascan.c - PS5 14.22 kernel-VA hypervisor signature scanner
 *
 * Scans the 2 MiB kernel-VA mappings found by ptwalk_wide for the exact
 * 37-byte hypervisor signature:
 *   "HyLonome: wrong magic\n\0HV loader...\n\0"
 *
 * Build: prospero-clang -O2 -o kvascan.elf ps5_kvascan.c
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

typedef struct {
    uint64_t start;
    uint64_t size;
    const char *name;
} region_t;

static const region_t regions[] = {
    { 0xff8006800000ULL, 0x00200000ULL, "kva64a" },
    { 0xff8006a00000ULL, 0x00200000ULL, "kva6ba" },
    { 0xff8007000000ULL, 0x00200000ULL, "kva60e" },
    { 0xff8007200000ULL, 0x00200000ULL, "kva6bc" },
    { 0xff8007400000ULL, 0x00200000ULL, "kva6be" },
};
#define NREGIONS (sizeof(regions) / sizeof(regions[0]))

static const unsigned char signature[SIG_LEN] = {
    0x48,0x79,0x4c,0x6f,0x6e,0x6f,0x6d,0x65,
    0x3a,0x20,0x77,0x72,0x6f,0x6e,0x67,0x20,
    0x6d,0x61,0x67,0x69,0x63,0x0a,0x00,0x48,
    0x56,0x20,0x6c,0x6f,0x61,0x64,0x65,0x72,
    0x2e,0x2e,0x2e,0x0a,0x00
};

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
        printf("kvascan: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("kvascan: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("kvascan: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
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

    send_str(fd, "kvascan v1\n");

    unsigned char *chunk = (unsigned char *)malloc(CHUNK_SIZE);
    unsigned char *window = (unsigned char *)malloc(CHUNK_SIZE + SIG_LEN - 1);
    if (!chunk || !window) {
        send_str(fd, "FATAL malloc\n");
        close(fd);
        return 1;
    }

    int hits = 0;
    for (size_t r = 0; r < NREGIONS; r++) {
        const region_t *reg = &regions[r];
        char line[256];
        snprintf(line, sizeof(line),
                 "REGION %s kva=0x%llx size=0x%llx\n",
                 reg->name,
                 (unsigned long long)reg->start,
                 (unsigned long long)reg->size);
        send_str(fd, line);

        size_t tail_len = 0;
        uint64_t remaining = reg->size;
        uint64_t off = 0;

        while (remaining > 0) {
            size_t n = remaining > CHUNK_SIZE ? CHUNK_SIZE : (size_t)remaining;
            uint64_t kaddr = reg->start + off;

            int rc = kernel_copyout((unsigned long)kaddr, chunk, n);
            if (rc != 0) {
                off += n;
                remaining -= n;
                tail_len = 0;
                continue;
            }

            if (tail_len > 0) {
                memcpy(window, chunk - tail_len, tail_len);
            }
            memcpy(window + tail_len, chunk, n);

            int idx = find_sig(window, tail_len + n);
            if (idx >= 0) {
                uint64_t hit_kva = kaddr - tail_len + (uint64_t)idx;
                hits++;
                snprintf(line, sizeof(line),
                         "HIT %s kva=0x%llx off=0x%llx\n",
                         reg->name,
                         (unsigned long long)hit_kva,
                         (unsigned long long)(hit_kva - reg->start));
                send_str(fd, line);
            }

            if (n >= SIG_LEN - 1) {
                tail_len = SIG_LEN - 1;
                memmove(chunk, chunk + n - tail_len, tail_len);
            } else {
                tail_len = 0;
            }

            off += n;
            remaining -= n;
        }
    }

    char line[64];
    snprintf(line, sizeof(line), "hits=%d\n", hits);
    send_str(fd, line);
    send_str(fd, "END\n");
    free(chunk);
    free(window);
    close(fd);
    return 0;
}
