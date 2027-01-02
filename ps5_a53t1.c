/*
 * ps5_a53t1.c - PS5 14.22 A53 T1 (driver state) read-only, page-bounded
 * Copyright KernelKatio
 *
 * Lehre aus a53win: harte KVA-Seitenlisten einer anderen Konsole/Boot
 * koennen ungemappt sein -> kernel_copyout-Panic. Dieser Payload liest
 * NUR die in a53kva bewiesenen Stellen und verlaesst nie die 4K-Seite
 * von t1_ptr:
 *   - file 192 B bei faddr (wie a53kva/a53win)
 *   - T1 bis 0x800 B ab t1p, aber jeder Read endet an der 4K-Seitengrenze
 *   - KEINE KVA-Probes, kein Pointer-Chasing, keine Seitenliste
 * Vor jedem Read wird eine STEP-Zeile gesendet (Runner speichert streamend).
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o a53t1.elf ps5_a53t1.c
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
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

#define FILE_DUMP_LEN 192
#define T1_OFF 0xa8          /* aus a53fd v5 (Layout, slide-unabhaengig) */
#define T1_LEN 0x800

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
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        listen(fd, 1) != 0) {
        close(fd);
        return -1;
    }
    printf("a53t1: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

static void dump_hex(int nfd, const char *tag, const unsigned char *buf,
                     size_t len) {
    char line[170];
    for (size_t off = 0; off < len; off += 16) {
        int o = 0;
        o += snprintf(line + o, sizeof(line) - (size_t)o, "%s +0x%03zx:",
                      tag, off);
        for (size_t c = 0; c < 16 && off + c < len; c++)
            o += snprintf(line + o, sizeof(line) - (size_t)o, " %02x",
                          buf[off + c]);
        o += snprintf(line + o, sizeof(line) - (size_t)o, "  |");
        for (size_t c = 0; c < 16 && off + c < len; c++) {
            unsigned char b = buf[off + c];
            line[o++] = (b >= 0x20 && b <= 0x7e) ? (char)b : '.';
        }
        snprintf(line + o, sizeof(line) - (size_t)o, "|\n");
        send_str(nfd, line);
    }
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "a53t1 v1\n");

    pid_t me = getpid();
    int devfd = open("/dev/a53mmsys", O_RDWR);
    snprintf(line, sizeof(line), "pid=%d a53mmsys=%d\n", (int)me, devfd);
    send_str(fd, line);
    if (devfd < 0) {
        send_str(fd, "FATAL nodev\nEND\n");
        close(fd);
        return 0;
    }

    intptr_t faddr = kernel_get_proc_file(me, devfd);
    if (!faddr) {
        send_str(fd, "FATAL nofile\nEND\n");
        close(devfd);
        close(fd);
        return 0;
    }

    static unsigned char fbuf[FILE_DUMP_LEN];
    if (kernel_copyout((intptr_t)faddr, fbuf, FILE_DUMP_LEN) != 0) {
        send_str(fd, "FATAL fileread\nEND\n");
        close(devfd);
        close(fd);
        return 0;
    }
    uint64_t t1p = 0;
    memcpy(&t1p, fbuf + T1_OFF, 8);
    snprintf(line, sizeof(line), "t1_ptr=0x%llx t1_off=0x%03llx\n",
             (unsigned long long)t1p, (unsigned long long)(t1p & 0xfffULL));
    send_str(fd, line);
    if (t1p < 0x1000) {
        send_str(fd, "FATAL not1\nEND\n");
        close(devfd);
        close(fd);
        return 0;
    }

    static unsigned char t1[T1_LEN];
    memset(t1, 0, sizeof(t1));
    size_t got = 0;
    uint64_t page = t1p & ~0xfffULL;
    size_t off = (size_t)(t1p & 0xfffULL);

    /* Read 1: bis 0x400 B, aber nie ueber die 4K-Seite hinaus */
    size_t space = 0x1000 - off;
    size_t n1 = space < 0x400 ? space : 0x400;
    snprintf(line, sizeof(line), "STEP1 read 0x%zx from 0x%llx\n", n1,
             (unsigned long long)t1p);
    send_str(fd, line);
    errno = 0;
    int rc = kernel_copyout((intptr_t)t1p, t1, n1);
    snprintf(line, sizeof(line), "STEP1 rc=%d errno=%d\n", rc, errno);
    send_str(fd, line);
    if (rc != 0) {
        send_str(fd, "FATAL t1a\nEND\n");
        close(devfd);
        close(fd);
        return 0;
    }
    got = n1;

    /* Read 2: 0x400..0x7FF, nur wenn innerhalb derselben 4K-Seite */
    if (got == 0x400) {
        uint64_t a2 = t1p + 0x400;
        if ((a2 & ~0xfffULL) == page) {
            size_t off2 = (size_t)(a2 & 0xfffULL);
            size_t space2 = 0x1000 - off2;
            size_t n2 = space2 < 0x400 ? space2 : 0x400;
            snprintf(line, sizeof(line), "STEP2 read 0x%zx from 0x%llx\n",
                     n2, (unsigned long long)a2);
            send_str(fd, line);
            errno = 0;
            rc = kernel_copyout((intptr_t)a2, t1 + 0x400, n2);
            snprintf(line, sizeof(line), "STEP2 rc=%d errno=%d\n", rc, errno);
            send_str(fd, line);
            if (rc == 0) got += n2;
        } else {
            send_str(fd, "STEP2 SKIP next-page\n");
        }
    }

    snprintf(line, sizeof(line), "T1_READ total=0x%zx\n", got);
    send_str(fd, line);

    /* PA/KVA-Werte aus den tatsaechlich gelesenen Bytes */
    int npa = 0, nkva = 0;
    for (size_t b = 0; b + 8 <= got; b += 8) {
        uint64_t v;
        memcpy(&v, t1 + b, 8);
        if (v >= 0x40000000ULL && v < 0x70000000ULL) {
            snprintf(line, sizeof(line), "PA +0x%03zx val=0x%llx\n",
                     b, (unsigned long long)v);
            send_str(fd, line);
            npa++;
        }
        if (v >= 0xffffff8000000000ULL && v < 0xfffffffffffff000ULL) {
            snprintf(line, sizeof(line), "KVA +0x%03zx val=0x%llx\n",
                     b, (unsigned long long)v);
            send_str(fd, line);
            nkva++;
        }
    }
    snprintf(line, sizeof(line), "collect pa=%d kva=%d\n", npa, nkva);
    send_str(fd, line);

    dump_hex(fd, "T1", t1, got);
    send_str(fd, "END\n");
    close(devfd);
    close(fd);
    return 0;
}
