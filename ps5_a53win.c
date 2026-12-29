/*
 * ps5_a53win.c - PS5 14.22 A53-Memory-View: bestaetigte Seiten voll dumpen
 * Copyright KernelKatio
 *
 * a53kva v1 (Commit 6b74e5a): T1 = A53-Treiber-State (file+0xa8) enthaelt
 * 5 Mapper (MapperAdmin/FromIo/AppHigh/Mid/Low) + pagetable/pagetable_2nd/
 * rings mit KVA-Pointern (0xffffff80a9ae8xxx) und PAs. Die 16-B-Proben
 * bewiesen: diese KVAs sind gemappt und enthalten PTE-artige Werte
 * (0xc0000000/0xc0010000). k12@+0x1ffff000 = Panic #7 -> KEINE
 * Spekulationsproben auf ungemappte KVAs mehr.
 *
 * Dieser Payload liest NUR Seiten, die a53kva einzeln als OK bestaetigt
 * hat (eine 4-KB-Lesung bleibt strikt in derselben Seite):
 *   - T1 2 KB (0x800: hinter "rings" bei +0x3e8 geht es weiter)
 *   - 10 bestaetigte 4-KB-Seiten der A53-Mapper/Page-Tables
 * Ausgabe: NAME/Feld-Zusammenfassung, NZ-Qwords, dann Hex+ASCII.
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o a53win.elf ps5_a53win.c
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

/* Jede Seite wurde in a53kva v1 mit einer erfolgreichen 16-B-Probe
 * innerhalb der Seite (am Basis-Offset oder +0x80) bestaetigt. */
static const uint64_t pages[] = {
    0xffffff80a9ae0000ULL, 0xffffff80a9ae1000ULL,
    0xffffff80a9ae8000ULL, 0xffffff80a9ae9000ULL,
    0xffffff80a9aea000ULL, 0xffffff80a9aeb000ULL,
    0xffffff80a8bf0000ULL, 0xffffff80a8bf1000ULL,
    0xffffff80a8bf8000ULL, 0xffffff80a8bf9000ULL,
};
#define NPAGES (sizeof(pages) / sizeof(pages[0]))
#define PG_LEN 0x1000
#define NZ_MAX 128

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
    printf("a53win: listening on 0.0.0.0:%u\n", port);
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

static int is_kva(uint64_t v) {
    return v >= 0xffffff8000000000ULL && v < 0xfffffffffffff000ULL;
}

static int is_pa(uint64_t v) {
    return v >= 0x40000000ULL && v < 0x70000000ULL;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "a53win v2\n");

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
    static unsigned char t1[T1_LEN];
    if (kernel_copyout(faddr, fbuf, FILE_DUMP_LEN) != 0) {
        send_str(fd, "FATAL fileread\nEND\n");
        close(devfd);
        close(fd);
        return 0;
    }
    uint64_t t1p = 0;
    memcpy(&t1p, fbuf + T1_OFF, 8);
    snprintf(line, sizeof(line), "t1_ptr=0x%llx\n", (unsigned long long)t1p);
    send_str(fd, line);
    if (t1p < 0x1000) {
        send_str(fd, "FATAL not1\nEND\n");
        close(devfd);
        close(fd);
        return 0;
    }
    if (kernel_copyout((intptr_t)t1p, t1, T1_LEN) != 0) {
        send_str(fd, "FATAL t1read\nEND\n");
        close(devfd);
        close(fd);
        return 0;
    }

    /* Deskriptor-Namen + Felder hinter dem Namen zusammenfassen */
    for (size_t b = 0x120; b < T1_LEN;) {
        if (t1[b] < 0x20 || t1[b] > 0x7e) {
            b++;
            continue;
        }
        size_t s = b;
        while (b < T1_LEN && t1[b] >= 0x20 && t1[b] <= 0x7e) b++;
        size_t len = b - s;
        if (len >= 4 && (b >= T1_LEN || t1[b] == 0)) {
            char name[48];
            size_t n = len < sizeof(name) - 1 ? len : sizeof(name) - 1;
            memcpy(name, t1 + s, n);
            name[n] = 0;
            snprintf(line, sizeof(line), "NAME +0x%03zx \"%s\"\n", s, name);
            send_str(fd, line);
            for (size_t f = s + 0x10; f + 8 <= T1_LEN && f < s + 0x68;
                 f += 8) {
                uint64_t v;
                memcpy(&v, t1 + f, 8);
                if (!v) continue;
                const char *cl = is_kva(v) ? "KVA" : is_pa(v) ? "PA" : "val";
                snprintf(line, sizeof(line),
                         "  FLD +0x%03zx = 0x%llx %s\n", f,
                         (unsigned long long)v, cl);
                send_str(fd, line);
            }
        }
    }
    dump_hex(fd, "T1", t1, T1_LEN);

    /* Nur die bereits bestaetigten Seiten lesen: je 4 KB an der Seitenbasis */
    static unsigned char pg[PG_LEN];
    for (size_t i = 0; i < NPAGES; i++) {
        uint64_t a = pages[i];
        errno = 0;
        int rc = kernel_copyout((intptr_t)a, pg, sizeof(pg));
        if (rc != 0) {
            snprintf(line, sizeof(line),
                     "PG%zu addr=0x%llx FAIL rc=%d errno=%d\n", i,
                     (unsigned long long)a, rc, errno);
            send_str(fd, line);
            continue;
        }
        int nonzero = 0;
        for (size_t k = 0; k < sizeof(pg); k++) nonzero += pg[k] != 0;
        snprintf(line, sizeof(line), "PG%zu addr=0x%llx OK nonzero=%d\n", i,
                 (unsigned long long)a, nonzero);
        send_str(fd, line);
        int nz = 0;
        for (size_t off = 0; off + 8 <= sizeof(pg); off += 8) {
            uint64_t v;
            memcpy(&v, pg + off, 8);
            if (!v) continue;
            if (nz < NZ_MAX) {
                snprintf(line, sizeof(line),
                         "NZ %zu +0x%03zx = 0x%016llx\n", i, off,
                         (unsigned long long)v);
                send_str(fd, line);
            }
            nz++;
        }
        if (nz > NZ_MAX) {
            snprintf(line, sizeof(line), "NZ %zu ... total=%d\n", i, nz);
            send_str(fd, line);
        }
        char tag[16];
        snprintf(tag, sizeof(tag), "P%zu", i);
        dump_hex(fd, tag, pg, sizeof(pg));
    }

    send_str(fd, "END\n");
    close(devfd);
    close(fd);
    return 0;
}
