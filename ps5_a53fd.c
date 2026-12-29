/*
 * ps5_a53fd.c - PS5 14.22 /dev/a53mm-Halter per fd-Scan finden (Kernel-R/W)
 * Copyright KernelKatio
 *
 * 0xc018b506 (a53mm_priv_area_protect_range) EINVAL/EPERM fuer alle
 * Input[1]-Varianten — der Command ist ohne aktiven A53-Kontext tot. Der
 * Kernwiderstand bleibt: /dev/a53mm EBUSY (Exklusiv-Halter unbekannt).
 *
 * FreeBSD-cdevs tragen ihren Namen als String (si_name) in der Struktur.
 * Dieser Payload:
 *   1. oeffnet selbst /dev/a53mmsys (fd) und holt via kernel_get_proc_file
 *      die eigene file-Struktur (64 B Hexdump als Referenz)
 *   2. lernt zur Laufzeit f_data-Offset + si_name-Offset: jedes Qword der
 *      file-Struktur wird verfolgt; wenn das Ziel den String "a53"
 *      enthaelt, sind beide Offsets bestimmt
 *   3. scannt ALLE Prozesse (kernel_get_proc) x fd 0..63: file-Struktur ->
 *      f_data -> si_name; jedes Geraet dessen Name mit "a53" beginnt wird
 *      mit PID+fd gemeldet — der EBUSY-Halter von /dev/a53mm taucht auf.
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

#define MAX_PIDS 256
#define PID_SCAN_MAX 2048
#define FILE_DUMP_LEN 192
#define FD_SCAN_MAX 64
#define CDEV_PROBE_LEN 0x120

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
    char line[160];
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

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "a53fd v1\n");

    pid_t me = getpid();

    int devfd = open("/dev/a53mmsys", O_RDWR);
    snprintf(line, sizeof(line), "a53mmsys fd=%d\n", devfd);
    send_str(fd, line);
    if (devfd < 0) {
        send_str(fd, "FATAL nodev\nEND\n");
        close(fd);
        return 1;
    }

    /* 1. eigene file-Struktur als Referenz */
    intptr_t faddr = kernel_get_proc_file(me, devfd);
    snprintf(line, sizeof(line), "self file=0x%llx\n",
             (unsigned long long)faddr);
    send_str(fd, line);
    if (!faddr) {
        send_str(fd, "FATAL nofile\nEND\n");
        close(devfd);
        close(fd);
        return 1;
    }

    static unsigned char fbuf[FILE_DUMP_LEN];
    if (kernel_copyout(faddr, fbuf, FILE_DUMP_LEN) != 0) {
        send_str(fd, "FATAL fileread\nEND\n");
        close(devfd);
        close(fd);
        return 1;
    }
    dump_hex(fd, "FILE", fbuf, FILE_DUMP_LEN);

    /* 2. Offsets lernen: Qwords verfolgen, Ziel auf "a53" pruefen */
    static unsigned char probe[CDEV_PROBE_LEN];
    int f_data_off = -1, si_off = -1;
    for (size_t q = 0; q + 8 <= FILE_DUMP_LEN; q += 8) {
        uint64_t ptr;
        memcpy(&ptr, fbuf + q, 8);
        if (ptr < 0x1000 || (ptr & 0xfff0000000000000ULL) == 0) continue;
        if (kernel_copyout((intptr_t)ptr, probe, CDEV_PROBE_LEN) != 0) continue;
        /* jeden Pointer-Kandidaten im Output sichtbar machen */
        snprintf(line, sizeof(line), "CAND +0x%02zx ptr=0x%llx\n",
                 q, (unsigned long long)ptr);
        send_str(fd, line);
        for (size_t b = 0; b + 3 <= CDEV_PROBE_LEN; b++) {
            if (probe[b] == 'a' && probe[b+1] == '5' && probe[b+2] == '3') {
                f_data_off = (int)q;
                si_off = (int)b;
                snprintf(line, sizeof(line),
                         "LEARN f_data_off=0x%x si_off=0x%x ptr=0x%llx\n",
                         f_data_off, si_off, (unsigned long long)ptr);
                send_str(fd, line);
                dump_hex(fd, "CDEV", probe, CDEV_PROBE_LEN);
                break;
            }
        }
        if (f_data_off >= 0) break;
    }
    if (f_data_off < 0) {
        send_str(fd, "FATAL nolearn\nEND\n");
        close(devfd);
        close(fd);
        return 1;
    }

    /* 3. fd-Scan ueber alle Prozesse */
    int32_t pids[MAX_PIDS];
    int nproc = 0;
    for (int pid = 0; pid < PID_SCAN_MAX && nproc < MAX_PIDS; pid++) {
        if (kernel_get_proc((pid_t)pid)) pids[nproc++] = pid;
    }
    snprintf(line, sizeof(line), "procs=%d\n", nproc);
    send_str(fd, line);

    int scanned = 0, a53hits = 0;
    static char name[32];
    for (int i = 0; i < nproc; i++) {
        for (int f = 0; f < FD_SCAN_MAX; f++) {
            intptr_t fa = kernel_get_proc_file((pid_t)pids[i], f);
            if (!fa) continue;
            scanned++;
            uint64_t ptr = 0;
            if (kernel_copyout(fa + f_data_off, &ptr, 8) != 0) continue;
            if (!ptr) continue;
            if (kernel_copyout((intptr_t)(ptr + (uint64_t)si_off),
                               name, sizeof(name) - 1) != 0) continue;
            name[sizeof(name) - 1] = '\0';
            if (name[0] == 'a' && name[1] == '5' && name[2] == '3') {
                name[20] = '\0';
                snprintf(line, sizeof(line),
                         "A53FD pid=%d fd=%d dev=%s cdev=0x%llx\n",
                         pids[i], f, name, (unsigned long long)ptr);
                send_str(fd, line);
                a53hits++;
            }
        }
    }
    snprintf(line, sizeof(line), "summary scanned=%d a53=%d\n",
             scanned, a53hits);
    send_str(fd, line);

    send_str(fd, "END\n");
    close(devfd);
    close(fd);
    return 0;
}
