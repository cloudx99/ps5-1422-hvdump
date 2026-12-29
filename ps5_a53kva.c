/*
 * ps5_a53kva.c - PS5 14.22 A53-Treiber-State + KVA-Zugriff (vorsichtig)
 * Copyright KernelKatio
 *
 * a53fd v5-Diagnose: file+0xa8 = T1 = A53-Treiber-Deskriptor mit
 * PHYSISCHEN A53-Adressen (0x50800000...0x54000000, 0x64dfc000 — letztere
 * in der zweiten kernel-unverwalteten Luecke 0x6482c000-0x6ba00000!),
 * Groessen (0x200000) und KVA-MAPPINGS (0xffffff80a8bf0000/8000 — ein
 * ANDERER KVA-Bereich als das defekte Center-KVA 0xffffff80a03da000).
 *
 * Dieser Payload:
 *   1. bewaehrte Mechanik: file (192 B) -> T1 (file+0xa8) -> 1 KB lesen
 *      und VOLLstaendig dumpen (Deskriptorliste hinter 288 B sichtbar)
 *   2. alle Qwords in T1 im PA-Range 0x40000000-0x70000000 sammeln und
 *      melden (die A53-Speicherkarte)
 *   3. alle Qwords im KVA-Range 0xffffff8000000000-0xffffffffffff0000
 *      sammeln (Mappimgs)
 *   4. VORSICHTIGE Einzelproben: je KVA-Wert 16 B via kernel_copyout
 *      (EINZELN, kein dichter Scan — KVA-Panic-Lehre vom Center-KVA!)
 *      + je einer Probe bei kva+0x1000 und kva+0x200000-0x1000
 *   5. wenn Proben OK: je ein 256-B-Fenster am KVA-Anfang (hex+ascii)
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o a53kva.elf ps5_a53kva.c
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
#define T1_LEN 0x400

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
    printf("a53kva: listening on 0.0.0.0:%u\n", port);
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

/* einzelne vorsichtige 16-B-KVA-Probe */
static int probe_kva(int nfd, uint64_t kva, const char *tag) {
    char line[256];
    unsigned char b[16];
    memset(b, 0, sizeof(b));
    int rc = kernel_copyout((intptr_t)kva, b, sizeof(b));
    if (rc == 0) {
        snprintf(line, sizeof(line),
                 "PROBE %s kva=0x%llx OK %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
                 tag, (unsigned long long)kva,
                 b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],
                 b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
    } else {
        snprintf(line, sizeof(line),
                 "PROBE %s kva=0x%llx FAIL rc=%d errno=%d\n",
                 tag, (unsigned long long)kva, rc, errno);
    }
    send_str(nfd, line);
    return rc == 0 ? 1 : 0;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "a53kva v1\n");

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

    /* T1 gross lesen und dumpen */
    if (kernel_copyout((intptr_t)t1p, t1, T1_LEN) != 0) {
        send_str(fd, "FATAL t1read\nEND\n");
        close(devfd);
        close(fd);
        return 0;
    }
    dump_hex(fd, "T1", t1, T1_LEN);

    /* PA- und KVA-Werte sammeln */
    uint64_t pas[64]; int npa = 0;
    uint64_t kvas[64]; int nkva = 0;
    for (size_t b = 0; b + 8 <= T1_LEN; b += 8) {
        uint64_t v;
        memcpy(&v, t1 + b, 8);
        if (v >= 0x40000000ULL && v < 0x70000000ULL && npa < 64) {
            pas[npa++] = v;
            snprintf(line, sizeof(line), "PA +0x%03zx val=0x%llx\n",
                     b, (unsigned long long)v);
            send_str(fd, line);
        }
        if (v >= 0xffffff8000000000ULL && v < 0xfffffffffffff000ULL &&
            nkva < 64) {
            kvas[nkva++] = v;
            snprintf(line, sizeof(line), "KVA +0x%03zx val=0x%llx\n",
                     b, (unsigned long long)v);
            send_str(fd, line);
        }
    }
    snprintf(line, sizeof(line), "collect pa=%d kva=%d\n", npa, nkva);
    send_str(fd, line);

    /* Vorsichtige Einzelproben an jeder gefundenen KVA + Offsets */
    for (int i = 0; i < nkva; i++) {
        char tag[32];
        snprintf(tag, sizeof(tag), "k%d@0", i);
        probe_kva(fd, kvas[i], tag);
        snprintf(tag, sizeof(tag), "k%d@+1000", i);
        probe_kva(fd, kvas[i] + 0x1000, tag);
        snprintf(tag, sizeof(tag), "k%d@+1ffff000", i);
        probe_kva(fd, kvas[i] + 0x1ffff000, tag);
    }

    /* 256-B-Fenster an KVA-Anfang wenn OK */
    static unsigned char win[256];
    for (int i = 0; i < nkva && i < 4; i++) {
        if (kernel_copyout((intptr_t)kvas[i], win, sizeof(win)) == 0) {
            snprintf(line, sizeof(line), "WIN k%d kva=0x%llx\n",
                     i, (unsigned long long)kvas[i]);
            send_str(fd, line);
            dump_hex(fd, "W", win, sizeof(win));
        }
    }

    send_str(fd, "END\n");
    close(devfd);
    close(fd);
    return 0;
}
