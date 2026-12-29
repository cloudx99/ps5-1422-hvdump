/*
 * ps5_a53scan.c - PS5 14.22 A53-Daemon-Jagd ohne Game (Prozessliste + PID-Read)
 * Copyright KernelKatio
 *
 * a53read v1: DAT_83cb8638 = -1 -> kein A53-sc-Context, alle Reads EINVAL.
 * Der sc existiert nur bei Game/Suspend. Ohne Game bleibt:
 *   (1) Prozessliste via kernel_get_proc(pid) 0..2048 (SDK-pfind, safe)
 *   (2) proc-Struktur als ASCII-Dump (p_comm steckt in 0x50..0x20c) -> Name
 *       des Daemons, der /dev/a53mm haelt (EBUSY)
 *   (3) a53mmsys 0xc018b506 mit JEDER existierenden PID (der ioctl macht
 *       selbst pfind; Input[0]=PID, Input[1]=0) -> wenn eine PID durchgeht,
 *       existiert ein prozessbezogener A53-Zustang
 *   (4) 0xc010b50b/0xc018b507/0xc018b508 nochmal mit Input -1 (Kostenlos)
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o a53scan.elf ps5_a53scan.c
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

#define A53_STATE 0xffffffff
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

    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        printf("a53scan: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("a53scan: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("a53scan: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

/* ASCII-Sichtbarkeit */
static char printable(unsigned char b) {
    return (b >= 0x20 && b <= 0x7e) ? (char)b : '.';
}

/* proc-Fenster +0x50..+0x20c hex+ascii (enth lt p_comm) */
static void dump_proc_window(int nfd, unsigned long proc) {
    static unsigned char win[0x1c0];
    int rc = kernel_copyout((intptr_t)(proc + 0x50), win, sizeof(win));
    if (rc != 0) {
        send_str(nfd, "  (window FAIL)\n");
        return;
    }
    char line[200];
    for (size_t off = 0; off < sizeof(win); off += 16) {
        int o = 0;
        o += snprintf(line + o, sizeof(line) - (size_t)o,
                      "  +0x%03zx:", off + 0x50);
        for (size_t c = 0; c < 16; c++) {
            o += snprintf(line + o, sizeof(line) - (size_t)o, " %02x",
                          win[off + c]);
        }
        o += snprintf(line + o, sizeof(line) - (size_t)o, "  |");
        for (size_t c = 0; c < 16; c++) {
            line[o++] = printable(win[off + c]);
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
    send_str(fd, "a53scan v1\n");

    pid_t me = getpid();
    uint8_t caps[16];
    memset(caps, 0, sizeof(caps));
    caps[7] = 0x40;
    kernel_set_ucred_caps(me, caps);
    kernel_set_ucred_authid(me, 0x4800000000000006ULL);

    int sys = open("/dev/a53mmsys", O_RDWR);
    snprintf(line, sizeof(line), "a53mmsys fd=%d\n", sys);
    send_str(fd, line);

    /* Status */
    if (sys >= 0) {
        uint64_t st[2];
        memset(st, 0, sizeof(st));
        int rc = ioctl(sys, 0xc004b50cUL, st);
        snprintf(line, sizeof(line), "state rc=%d val=0x%llx\n",
                 rc, (unsigned long long)st[0]);
        send_str(fd, line);
    }

    /* Prozessliste */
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

    /* proc-Fenster der ersten 40 Prozesse (p_comm jagen) */
    int show = nproc > 40 ? 40 : nproc;
    for (int i = 0; i < show; i++) {
        snprintf(line, sizeof(line), "PROC pid=%d kproc=0x%lx\n",
                 pids[i], procs[i]);
        send_str(fd, line);
        dump_proc_window(fd, procs[i]);
    }

    /* 0xc018b506 mit allen existierenden PIDs */
    if (sys >= 0) {
        int ok = 0;
        for (int i = 0; i < nproc; i++) {
            uint64_t req[4];
            req[0] = (uint64_t)(int64_t)pids[i];
            req[1] = 0;
            req[2] = 0;
            req[3] = 0;
            int rc = ioctl(sys, 0xc018b506UL, req);
            int err = errno;
            if (rc == 0 || (rc == -1 && err != 22 && err != 1)) {
                snprintf(line, sizeof(line),
                         "PIDCMD pid=%d rc=%d errno=%d out=0x%llx %016llx\n",
                         pids[i], rc, err,
                         (unsigned long long)req[2],
                         (unsigned long long)req[1]);
                send_str(fd, line);
                if (rc == 0) ok++;
            }
        }
        snprintf(line, sizeof(line), "pidcmd_ok=%d\n", ok);
        send_str(fd, line);

        /* Read-Commands nochmal (falls sich etwas geaendert hat) */
        uint64_t req[4];
        req[0] = A53_STATE; req[1] = 0; req[2] = 0; req[3] = 0;
        int rc = ioctl(sys, 0xc018b507UL, req);
        snprintf(line, sizeof(line), "0xc018b507 rc=%d errno=%d count=0x%llx\n",
                 rc, errno, (unsigned long long)req[2]);
        send_str(fd, line);
    }

    send_str(fd, "END\n");
    if (sys >= 0) close(sys);
    close(fd);
    return 0;
}
