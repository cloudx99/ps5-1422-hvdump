/*
 * ps5_a53probe.c - PS5 14.22 A53-Subsystem Probe (a53mm/a53io/a53mmsys ioctls)
 * Copyright KernelKatio
 *
 * Der A53 (Always-On/Southbridge) hat eigene Page-Tables und eine eigene
 * Memory-View — nicht hinter der x86-NPT (die Luecke 0x64000000-0x64800000
 * ist NPT-fatal, ptinject 29.12.). Wenn der A53 die Luecke mapped, ist sie
 * ueber ihn lesbar.
 *
 * Kernel-Seite (Dekomp-Korpus, a53mm.c @ sys/mp4/x86/kernel/modules/a53mm):
 *   /dev/a53mm  0xc038ac06: A53-Page-Tables LESEN (a53ctx+0x18/0x20/0x30)
 *               0xc038ac14: A53-Mapping setzen (16K-Alignment, a53ctx+0xa588)
 *               0xc030ac03: indirekten Buffer-Befehl an den A53 senden (Readback)
 *               0xc030ac02: 6-Arg-Befehl (80a18db0)
 *   /dev/a53io  0x40046106/0x40046107 (auth-gated) + 80be3e60-Fallback
 *   /dev/a53mmsys 0xc004b50c: A53-Systemstatus lesen (DAT_83cb8638)
 *               0xc008b509: A53-Systemzustand setzen (caps0_bit62-Gate!)
 * Gates: a53mmsys prueft ucred_caps0 bit62 (hier via kernel_set_ucred_caps
 * gesetzt); a53mm 0xc038ac06 holt den A53-Context via FUN_80a2e5a0(proc+0xbc).
 *
 * Der Payload: setzt caps0 bit62, liest proc+0xbc (A53-Context-Schluessel),
 * oeffnet alle drei Devices, probiert die dokumentierten ioctls mit
 * Null-/Standard-Argumenten und reported Rueckgabecodes + Buffer-Inhalte.
 * Alles ioctl-basiert - kein Memory-Scan, panic-arm.
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o a53probe.elf ps5_a53probe.c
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
        printf("a53probe: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("a53probe: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("a53probe: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

/* ioctl probieren und Ergebnis + Puffer als Hex melden */
static void try_ioctl(int nfd, int dev, const char *name, unsigned long cmd,
                      void *buf, size_t buflen) {
    char line[512];
    int rc = ioctl(dev, cmd, buf);
    int err = errno;
    int o = 0;
    o += snprintf(line + o, sizeof(line) - (size_t)o,
                  "IOCTL %s 0x%lx rc=%d errno=%d(", name, cmd, rc, err);
    const unsigned char *b = (const unsigned char *)buf;
    size_t n = buflen < 24 ? buflen : 24;
    for (size_t i = 0; i < n; i++) {
        o += snprintf(line + o, sizeof(line) - (size_t)o, "%s%02x",
                      i ? " " : "", b[i]);
    }
    snprintf(line + o, sizeof(line) - (size_t)o, ")\n");
    send_str(nfd, line);
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "a53probe v1\n");

    /* 1. caps0 bit62 setzen (a53mmsys-Gate) + proc-Felder lesen */
    pid_t me = getpid();
    uint8_t caps[16];
    memset(caps, 0, sizeof(caps));
    /* bit 62 von caps[0]: byte 7, bit 6 (0x40) */
    caps[7] = 0x40;
    int32_t crc = kernel_set_ucred_caps(me, caps);
    snprintf(line, sizeof(line), "set_ucred_caps(bit62) rc=%d errno=%d\n",
             (int)crc, errno);
    send_str(fd, line);

    int32_t cgr = kernel_get_ucred_caps(me, caps);
    snprintf(line, sizeof(line), "get_ucred_caps rc=%d caps[7]=%02x\n",
             (int)cgr, caps[7]);
    send_str(fd, line);

    /* proc+0xbc (A53-Context-Schluessel fuer FUN_80a2e5a0) + proc+0x5d8 */
    unsigned long proc = (unsigned long)kernel_get_proc(me);
    snprintf(line, sizeof(line), "proc=0x%lx\n", proc);
    send_str(fd, line);
    if (proc) {
        uint32_t key = 0, dbg = 0;
        kernel_copyout((intptr_t)(proc + 0xbc), &key, 4);
        kernel_copyout((intptr_t)(proc + 0x5d8), &dbg, 4);
        snprintf(line, sizeof(line), "proc+0xbc=0x%x proc+0x5d8=0x%x\n",
                 key, dbg);
        send_str(fd, line);
    }

    /* 2. Devices oeffnen */
    const char *devs[] = { "/dev/a53mm", "/dev/a53io", "/dev/a53mmsys",
                           "/dev/a53mm0", "/dev/a53io0", "/dev/a53mmsys0" };
    int dfd[6];
    for (size_t i = 0; i < sizeof(devs)/sizeof(devs[0]); i++) {
        dfd[i] = open(devs[i], O_RDWR);
        int err = errno;
        snprintf(line, sizeof(line), "OPEN %s fd=%d errno=%d\n",
                 devs[i], dfd[i], dfd[i] < 0 ? err : 0);
        send_str(fd, line);
    }

    /* 3. a53mm-Commands (Pufferformat: 6-8 qwords, Input=readback) */
    if (dfd[0] >= 0) {
        uint64_t buf[8];

        memset(buf, 0, sizeof(buf));
        buf[0] = 0x40;  /* Laenge/Modus-Rate wie in 0xc038ac06 (local_90=*param_3) */
        try_ioctl(fd, dfd[0], "a53mm", 0xc038ac06, buf, sizeof(buf));
        memset(buf, 0, sizeof(buf));
        buf[0] = 0x20;
        try_ioctl(fd, dfd[0], "a53mm", 0xc038ac06, buf, sizeof(buf));

        memset(buf, 0, sizeof(buf));
        try_ioctl(fd, dfd[0], "a53mm", 0xc030ac02, buf, sizeof(buf));

        memset(buf, 0, sizeof(buf));
        buf[0] = 1;     /* unit/chan? */
        try_ioctl(fd, dfd[0], "a53mm", 0xc030ac03, buf, sizeof(buf));

        memset(buf, 0, sizeof(buf));
        try_ioctl(fd, dfd[0], "a53mm", 0xc038ac14, buf, sizeof(buf));

        memset(buf, 0, sizeof(buf));
        try_ioctl(fd, dfd[0], "a53mm", 0xc030ac01, buf, sizeof(buf));
    }

    /* 4. a53io-Commands */
    if (dfd[1] >= 0) {
        uint64_t buf[4];
        memset(buf, 0, sizeof(buf));
        try_ioctl(fd, dfd[1], "a53io", 0x40046106, buf, sizeof(buf));
        memset(buf, 0, sizeof(buf));
        try_ioctl(fd, dfd[1], "a53io", 0x40046107, buf, sizeof(buf));
        memset(buf, 0, sizeof(buf));
        try_ioctl(fd, dfd[1], "a53io", 0x80046101, buf, sizeof(buf));
    }

    /* 5. a53mmsys-Commands (Status lesen; setzen NUR lesen-variante 0xc004b50c) */
    if (dfd[2] >= 0) {
        uint32_t buf[4];
        memset(buf, 0, sizeof(buf));
        try_ioctl(fd, dfd[2], "a53mmsys", 0xc004b50c, buf, sizeof(buf));
        memset(buf, 0, sizeof(buf));
        try_ioctl(fd, dfd[2], "a53mmsys", 0xc008b509, buf, sizeof(buf));
    }

    send_str(fd, "END\n");
    for (size_t i = 0; i < sizeof(devs)/sizeof(devs[0]); i++) {
        if (dfd[i] >= 0) close(dfd[i]);
    }
    close(fd);
    return 0;
}
