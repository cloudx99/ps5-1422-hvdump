/*
 * ps5_a53p1.c - PS5 14.22: dump ONE A53 KVA page referenced by this boot's T1
 * Copyright KernelKatio
 *
 * Reads exactly one 4K page. Address is hardcoded to a value that appeared
 * in a53t1.txt (Nachtrag 39, PS5-483 14.22, t1_ptr=0xffffffff9add8318):
 *   0xffffff80a28e0000 (rings/pagetable-family base, seen at T1+0x2f8/+0x418)
 * STEP line is sent before kernel_copyout so partial output names the read.
 * Build: prospero-clang -Wall -Wextra -O2 -o a53p1.elf ps5_a53p1.c
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <ps5/kernel.h>

#ifndef DUMP_PORT
#define DUMP_PORT 9997
#endif
#define PAGE_ADDR 0xffffff80a28e0000ULL
#define PG_LEN 0x1000

static int send_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) { if (n < 0 && errno == EINTR) continue; return -1; }
        p += n; len -= (size_t)n;
    }
    return 0;
}
static void send_str(int fd, const char *s) { send_all(fd, s, strlen(s)); }
static int listen_host(uint16_t port) {
    int one = 1, fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_ANY); sa.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 1) != 0) { close(fd); return -1; }
    printf("a53p1: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL); close(fd); return cfd;
}
static void dump_hex(int nfd, const char *tag, const unsigned char *buf, size_t len) {
    char line[170];
    for (size_t off = 0; off < len; off += 16) {
        int o = 0;
        o += snprintf(line + o, sizeof(line) - (size_t)o, "%s +0x%03zx:", tag, off);
        for (size_t c = 0; c < 16 && off + c < len; c++) o += snprintf(line + o, sizeof(line) - (size_t)o, " %02x", buf[off + c]);
        o += snprintf(line + o, sizeof(line) - (size_t)o, "  |");
        for (size_t c = 0; c < 16 && off + c < len; c++) { unsigned char b = buf[off + c]; line[o++] = (b >= 0x20 && b <= 0x7e) ? (char)b : '.'; }
        snprintf(line + o, sizeof(line) - (size_t)o, "|\n");
        send_str(nfd, line);
    }
}

int main(void) {
    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;
    char line[256];
    send_str(fd, "a53p1 v1\n");
    snprintf(line, sizeof(line), "STEP1 read 0x%x from 0x%llx (one page)\n", PG_LEN, (unsigned long long)PAGE_ADDR);
    send_str(fd, line);
    static unsigned char pg[PG_LEN];
    memset(pg, 0, sizeof(pg));
    errno = 0;
    int rc = kernel_copyout((intptr_t)PAGE_ADDR, pg, sizeof(pg));
    snprintf(line, sizeof(line), "STEP1 rc=%d errno=%d\n", rc, errno);
    send_str(fd, line);
    if (rc != 0) { send_str(fd, "FATAL read\nEND\n"); close(fd); return 0; }
    int nonzero = 0;
    for (size_t k = 0; k < sizeof(pg); k++) nonzero += pg[k] != 0;
    snprintf(line, sizeof(line), "OK nonzero=%d\n", nonzero);
    send_str(fd, line);
    for (size_t off = 0; off + 8 <= sizeof(pg); off += 8) {
        uint64_t v; memcpy(&v, pg + off, 8);
        if (!v) continue;
        snprintf(line, sizeof(line), "NZ +0x%03zx = 0x%016llx\n", off, (unsigned long long)v);
        send_str(fd, line);
    }
    dump_hex(fd, "P", pg, sizeof(pg));
    send_str(fd, "END\n");
    close(fd);
    return 0;
}
