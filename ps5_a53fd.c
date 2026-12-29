/*
 * ps5_a53fd.c v5 - PS5 14.22 file-Struktur + Ziel-Strukturen SEHEN
 * Copyright KernelKatio
 *
 * v4 crashte frueh (nur Header kam an — SDK-Adress-Variablen und/oder die
 * ungefilterte Ziel2-Verfolgung). v5 nutzt NUR die Mechanik, die in v2/v3
 * zweimal panic-frei lief: file-Struktur lesen (192 B) + die drei Pointer-
 * Ziele lesen (je 288 B) — diesmal VOLLSTAENDIG gedumpt (hex+ascii) plus
 * String-Extraktion. Damit ist sichtbar: welche Struktur ist fileops /
 * cdev / ucred, wo steht si_name und wie Sony das Device wirklich nennt.
 * Kein Slide, keine SDK-Adress-Variablen, keine Pointer-Verfolgung.
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o a53fd.elf ps5_a53fd.c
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
#define TARGET_LEN 0x120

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
    printf("a53fd: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

static void dump_hex(int nfd, const char *tag, const unsigned char *buf,
                     size_t len) {
    char line[170];
    for (size_t off = 0; off < len; off += 16) {
        int o = 0;
        o += snprintf(line + o, sizeof(line) - (size_t)o, "%s +0x%02zx:",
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

/* Strings (>=4) aus einem Puffer als Zeilen */
static void list_strings(int nfd, const char *tag, const unsigned char *buf,
                         size_t len) {
    char cur[80];
    size_t slen = 0;
    char line[128];
    for (size_t i = 0; i < len; i++) {
        unsigned char b = buf[i];
        if (b >= 0x20 && b <= 0x7e) {
            if (slen < sizeof(cur) - 1) cur[slen++] = (char)b;
            else slen = 0;
        } else {
            if (slen >= 4) {
                cur[slen] = '\0';
                snprintf(line, sizeof(line), "STR %s %s\n", tag, cur);
                send_str(nfd, line);
            }
            slen = 0;
        }
    }
    if (slen >= 4) {
        cur[slen] = '\0';
        snprintf(line, sizeof(line), "STR %s %s\n", tag, cur);
        send_str(nfd, line);
    }
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "a53fd v5\n");

    pid_t me = getpid();
    snprintf(line, sizeof(line), "pid=%d\n", (int)me);
    send_str(fd, line);

    int devfd = open("/dev/a53mmsys", O_RDWR);
    snprintf(line, sizeof(line), "a53mmsys fd=%d errno=%d\n", devfd, errno);
    send_str(fd, line);
    if (devfd < 0) {
        send_str(fd, "END\n");
        close(fd);
        return 0;
    }

    intptr_t faddr = kernel_get_proc_file(me, devfd);
    snprintf(line, sizeof(line), "self file=0x%llx\n",
             (unsigned long long)faddr);
    send_str(fd, line);
    if (!faddr) {
        send_str(fd, "END\n");
        close(devfd);
        close(fd);
        return 0;
    }

    static unsigned char fbuf[FILE_DUMP_LEN];
    if (kernel_copyout(faddr, fbuf, FILE_DUMP_LEN) != 0) {
        send_str(fd, "FATAL fileread\nEND\n");
        close(devfd);
        close(fd);
        return 0;
    }
    dump_hex(fd, "FILE", fbuf, FILE_DUMP_LEN);

    /* Pointer-Ziele lesen und VOLLSTÄNDIG dumpen (bewährte Mechanik) */
    static unsigned char tgt[TARGET_LEN];
    int ntargets = 0;
    for (size_t q = 0; q + 8 <= FILE_DUMP_LEN; q += 8) {
        uint64_t ptr;
        memcpy(&ptr, fbuf + q, 8);
        /* nur offensichtliche Kernel-Pointer (bewaehrter Filter wie v3) */
        if (ptr < 0x1000 || (ptr >> 48) != 0xffffULL) continue;
        snprintf(line, sizeof(line), "TGT +0x%02zx ptr=0x%llx\n",
                 q, (unsigned long long)ptr);
        send_str(fd, line);
        if (kernel_copyout((intptr_t)ptr, tgt, TARGET_LEN) != 0) {
            snprintf(line, sizeof(line), "TGT +0x%02zx READFAIL\n", q);
            send_str(fd, line);
            continue;
        }
        snprintf(line, sizeof(line), "T%d", ntargets);
        dump_hex(fd, line, tgt, TARGET_LEN);
        list_strings(fd, line, tgt, TARGET_LEN);
        ntargets++;
    }
    snprintf(line, sizeof(line), "targets=%d\n", ntargets);
    send_str(fd, line);

    send_str(fd, "END\n");
    close(devfd);
    close(fd);
    return 0;
}
