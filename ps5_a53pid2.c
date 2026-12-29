/*
 * ps5_a53pid2.c - PS5 14.22 a53mm_priv_area_protect_range-Testmatrix
 * Copyright KernelKatio
 *
 * a53find: 0xc018b506 gab EINVAL fuer alle PIDs mit Input[1]=0. Der Command
 * ruft KEIN Lock/sc-Check — nur pfind(PID) + a53mm_priv_area_protect_range
 * (FUN_80834790, proc, Input[1], buf). Input[1] ist damit vermutlich eine
 * virtuelle Adresse im Zielprozess (Schutzbereich-Abfrage pro VA).
 *
 * Testmatrix: Input[1] in {0, 1, 0x1000, malloc_ptr, aligned malloc_ptr,
 * stack_ptr, 0x2500000000, 0x2504000000} x eigene PID + Kandidaten-PIDs
 * (SceSysCore=54, SceShellCore=59, mini-syscore=1, elfldr=92, self).
 * Erfolg (rc==0) wird mit ALLEN PIDs nachgetestet.
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o a53pid2.elf ps5_a53pid2.c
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
    printf("a53pid2: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

/* ein Test; 1 bei Erfolg */
static int try_cmd(int fd, int dev, int pid, uint64_t in1, const char *tag) {
    char line[256];
    uint64_t req[4];
    req[0] = (uint64_t)(int64_t)pid;
    req[1] = in1;
    req[2] = 0;
    req[3] = 0;
    int rc = ioctl(dev, 0xc018b506UL, req);
    int err = errno;
    if (rc == 0 || (rc == -1 && err != 22 && err != 1)) {
        snprintf(line, sizeof(line),
                 "HIT pid=%d in1=0x%llx (%s) rc=%d errno=%d out=0x%llx\n",
                 pid, (unsigned long long)in1, tag, rc, err,
                 (unsigned long long)req[2]);
        send_str(fd, line);
    }
    return rc == 0 ? 1 : 0;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "a53pid2 v1\n");

    pid_t me = getpid();
    uint8_t caps[16];
    memset(caps, 0, sizeof(caps));
    caps[7] = 0x40;
    kernel_set_ucred_caps(me, caps);
    kernel_set_ucred_authid(me, 0x4800000000000006ULL);

    /* Zieladressen (eigene VAs) */
    void *m = malloc(0x1000);
    uint64_t stackvar = (uint64_t)(uintptr_t)&me;

    snprintf(line, sizeof(line),
             "self pid=%d malloc=0x%llx stack=0x%llx\n",
             (int)me, (unsigned long long)(uintptr_t)m,
             (unsigned long long)stackvar);
    send_str(fd, line);

    int dev = open("/dev/a53mmsys", O_RDWR);
    snprintf(line, sizeof(line), "a53mmsys fd=%d\n", dev);
    send_str(fd, line);
    if (dev < 0) {
        send_str(fd, "FATAL nodev\nEND\n");
        close(fd);
        return 1;
    }

    /* Matrix: Kandidaten-PIDs x Input[1]-Varianten */
    int cand[] = { (int)me, 1, 54, 59, 92, 96, 107 };
    uint64_t in1s[] = {
        0, 1, 0x1000,
        (uint64_t)(uintptr_t)m,
        (uint64_t)(uintptr_t)m & ~0xfffULL,
        stackvar,
        0x2500000000ULL, 0x2504000000ULL,
        (uint64_t)(uintptr_t)m + 0x100000ULL,
    };
    const char *tags[] = {
        "zero", "one", "0x1000", "malloc", "malloc_pg", "stack",
        "dmem_base", "dmem_64m", "malloc+1m",
    };
    int n_cand = (int)(sizeof(cand)/sizeof(cand[0]));
    int n_in1 = (int)(sizeof(in1s)/sizeof(in1s[0]));

    send_str(fd, "--- matrix ---\n");
    int ok = 0;
    uint64_t win_in1 = 0;
    for (int c = 0; c < n_cand; c++) {
        for (int v = 0; v < n_in1; v++) {
            if (try_cmd(fd, dev, cand[c], in1s[v], tags[v])) {
                ok++;
                win_in1 = in1s[v];
            }
        }
    }
    snprintf(line, sizeof(line), "matrix ok=%d\n", ok);
    send_str(fd, line);

    /* Bei Erfolg: alle PIDs mit der Gewinn-Input[1] */
    if (ok > 0) {
        int32_t pids[MAX_PIDS];
        int nproc = 0;
        for (int pid = 0; pid < PID_SCAN_MAX && nproc < MAX_PIDS; pid++) {
            if (kernel_get_proc((pid_t)pid)) pids[nproc++] = pid;
        }
        send_str(fd, "--- sweep ---\n");
        int sw_ok = 0;
        for (int i = 0; i < nproc; i++) {
            if (try_cmd(fd, dev, pids[i], win_in1, "sweep")) sw_ok++;
        }
        snprintf(line, sizeof(line), "sweep ok=%d of %d\n", sw_ok, nproc);
        send_str(fd, line);
    }

    send_str(fd, "END\n");
    close(dev);
    close(fd);
    return 0;
}
