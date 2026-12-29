/*
 * ps5_a53find.c - PS5 14.22 A53-Daemon-Jagd per p_comm (Kernel-R/W, panic-arm)
 * Copyright KernelKatio
 *
 * a53watch: Payload-Prozess stirbt beim Ruhemodus-Resume (WebProcess lebt,
 * 9021 offen) - der Suspend-Watch-Ansatz ist tot. Neuer Game-freier Weg:
 * der /dev/a53mm-Halter (EBUSY-Daemon) ist der einzige Prozess mit
 * A53-Zuordnung; 0xc018b506 (pro-PID-Read) gab EINVAL fuer alle 83 PIDs,
 * weil nur der Daemon A53-State hat.
 *
 * p_comm (Prozessname, char[16]) liegt in der proc-Struktur hinter dem
 * dokumentierten Bereich (0x20c) - a53scan-Fenster 0x50-0x20c zeigte nur
 * Zeiger. Dieser Payload:
 *   1. listet alle Prozesse (kernel_get_proc, 0..2048)
 *   2. extrahiert Strings (>=4 ASCII) aus proc+0x20c..proc+0x800 pro Prozess
 *   3. testet 0xc018b506 mit JEDER PID, deren Strings gefunden wurden
 *      (nur interessante Ergebnisse != EINVAL/EPERM werden gemeldet)
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o a53find.elf ps5_a53find.c
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <ps5/kernel.h>

#ifndef DUMP_PORT
#define DUMP_PORT 9997
#endif

#define WIN_OFF 0x20c
#define WIN_LEN 0x5f4          /* bis proc+0x800 */
#define MAX_PIDS 256
#define PID_SCAN_MAX 2048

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
    printf("a53find: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[512];
    send_str(fd, "a53find v1\n");

    pid_t me = getpid();
    uint8_t caps[16];
    memset(caps, 0, sizeof(caps));
    caps[7] = 0x40;
    kernel_set_ucred_caps(me, caps);
    kernel_set_ucred_authid(me, 0x4800000000000006ULL);

    /* 1. Prozessliste */
    unsigned long procs[MAX_PIDS];
    int32_t pids[MAX_PIDS];
    int nproc = 0;
    for (int pid = 0; pid < PID_SCAN_MAX && nproc < MAX_PIDS; pid++) {
        unsigned long p = (unsigned long)kernel_get_proc((pid_t)pid);
        if (p) {
            procs[nproc] = p;
            pids[nproc] = pid;
            nproc++;
        }
    }
    snprintf(line, sizeof(line), "procs=%d\n", nproc);
    send_str(fd, line);

    /* 2. Strings pro Prozess aus proc+0x20c..0x800 */
    static unsigned char win[WIN_LEN];
    int named = 0;
    for (int i = 0; i < nproc; i++) {
        int rc = kernel_copyout((intptr_t)(procs[i] + WIN_OFF), win, WIN_LEN);
        if (rc != 0) continue;

        /* Strings sammeln (>=4 ASCII, max 8) */
        char strs[8][40];
        int ns = 0;
        size_t slen = 0;
        char cur[40];
        for (size_t b = 0; b < WIN_LEN && ns < 8; b++) {
            unsigned char c = win[b];
            if (c >= 0x20 && c <= 0x7e) {
                if (slen < sizeof(cur) - 1) cur[slen++] = (char)c;
                else slen = 0; /* ueberlang: reset */
            } else {
                if (slen >= 4) {
                    cur[slen] = '\0';
                    snprintf(strs[ns], sizeof(strs[ns]), "%s", cur);
                    ns++;
                }
                slen = 0;
            }
        }
        if (ns > 0) {
            named++;
            int o = snprintf(line, sizeof(line), "P pid=%d kproc=0x%lx", pids[i], procs[i]);
            for (int s = 0; s < ns && o < (int)sizeof(line) - 42; s++) {
                o += snprintf(line + o, sizeof(line) - (size_t)o, " [%s]", strs[s]);
            }
            snprintf(line + o, sizeof(line) - (size_t)o, "\n");
            send_str(fd, line);
        }
    }
    snprintf(line, sizeof(line), "named=%d\n", named);
    send_str(fd, line);

    /* 3. 0xc018b506 mit ALLEN PIDs (Input[1]-Variante 0), interessante melden */
    int sysfd = open("/dev/a53mmsys", O_RDWR);
    snprintf(line, sizeof(line), "a53mmsys fd=%d\n", sysfd);
    send_str(fd, line);
    if (sysfd >= 0) {
        int ok = 0, interesting = 0;
        for (int i = 0; i < nproc; i++) {
            uint64_t req[4];
            req[0] = (uint64_t)(int64_t)pids[i];
            req[1] = 0;
            req[2] = 0;
            req[3] = 0;
            int rc = ioctl(sysfd, 0xc018b506UL, req);
            int err = errno;
            if (rc == 0) {
                ok++;
                interesting++;
                snprintf(line, sizeof(line),
                         "PIDOK pid=%d rc=%d errno=%d out=0x%llx\n",
                         pids[i], rc, err, (unsigned long long)req[2]);
                send_str(fd, line);
            } else if (err != 22 && err != 1) {
                interesting++;
                snprintf(line, sizeof(line),
                         "PIDINT pid=%d rc=%d errno=%d out=0x%llx\n",
                         pids[i], rc, err, (unsigned long long)req[2]);
                send_str(fd, line);
            }
        }
        snprintf(line, sizeof(line), "pidcmd ok=%d interesting=%d\n",
                 ok, interesting);
        send_str(fd, line);
        close(sysfd);
    }

    send_str(fd, "END\n");
    close(fd);
    return 0;
}
