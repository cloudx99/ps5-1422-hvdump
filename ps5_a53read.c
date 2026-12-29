/*
 * ps5_a53read.c - PS5 14.22 A53-Struktur-Reader (a53mmsys/a53io)
 * Copyright KernelKatio
 *
 * a53probe v1 (29.12.): caps0-bit62 sitzt (rc=0, caps[7]=40), /dev/a53io +
 * /dev/a53mmsys oeffnen, A53-Systemstatus = 0xffffffff, proc+0xbc = 0x55,
 * a53io verlangt zusaetzlich Auth-ID (system-class), /dev/a53mm ist EBUSY.
 *
 * Dieser Payload liest die A53-Strukturen (alles ioctl-basiert, panic-arm):
 *   a53mmsys 0xc010b50b  Input[0]=0xffffffff (aktueller Zustand) -> 0x200-Byte
 *                        A53-Zustandsstruktur (FUN_809e4720) an Input[1] copyout
 *   a53mmsys 0xc018b507  Input {0,0} -> count; {userptr,size} -> Tabelle mit
 *                        0x28-Byte-Einträgen aus *(a53ctx+0x3120)+0x850000
 *                        (appParam/Memory-Map des A53) -> wir scannen sie nach
 *                        der HV-Luecke 0x64000000-0x64800000
 *   a53mmsys 0xc018b508  Input {0xffffffff, va} -> is_mapper_va-Orakel
 *                        (VA->PA im A53-Mapper, Game-Budget-Bounds)
 *   a53io 0x40046106/07  retry nach kernel_set_ucred_authid(0x4800000000000006)
 *
 * NICHT benutzt (zu riskant, später): 0xc008b509 (Zustands-Transition),
 * 0xc020b501 (lock/unlock_region_with_pid - die A53-Schutz-API).
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o a53read.elf ps5_a53read.c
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

#define A53_STATE 0xffffffff        /* aktueller A53-Systemstatus (a53probe v1) */
#define ENTRY_SIZE 0x28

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
        printf("a53read: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("a53read: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("a53read: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

/* 0x200-Byte-Struktur hex ausgeben */
static void dump_hex(int nfd, const char *tag, const unsigned char *buf,
                     size_t len) {
    char line[160];
    for (size_t off = 0; off < len; off += 16) {
        int o = 0;
        o += snprintf(line + o, sizeof(line) - (size_t)o,
                      "%s +0x%03zx:", tag, off);
        for (size_t c = 0; c < 16 && off + c < len; c++) {
            o += snprintf(line + o, sizeof(line) - (size_t)o, " %02x",
                          buf[off + c]);
        }
        snprintf(line + o, sizeof(line) - (size_t)o, "\n");
        send_str(nfd, line);
    }
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "a53read v1\n");

    pid_t me = getpid();

    /* 1. caps0 bit62 (a53mmsys-Gate) + authid system-class (a53io-Gate) */
    uint8_t caps[16];
    memset(caps, 0, sizeof(caps));
    caps[7] = 0x40;  /* bit 62 von caps[0] */
    int32_t rc1 = kernel_set_ucred_caps(me, caps);
    uint64_t old_auth = kernel_get_ucred_authid(me);
    int32_t rc2 = kernel_set_ucred_authid(me, 0x4800000000000006ULL);
    snprintf(line, sizeof(line),
             "caps rc=%d authid_old=0x%llx set_authid rc=%d errno=%d\n",
             (int)rc1, (unsigned long long)old_auth, (int)rc2, errno);
    send_str(fd, line);

    /* 2. Devices oeffnen */
    int io = open("/dev/a53io", O_RDWR);
    int sys = open("/dev/a53mmsys", O_RDWR);
    snprintf(line, sizeof(line), "OPEN a53io=%d a53mmsys=%d\n", io, sys);
    send_str(fd, line);
    if (io < 0 && sys < 0) {
        send_str(fd, "FATAL nodevs\nEND\n");
        close(fd);
        return 1;
    }

    /* 3. a53io retry mit authid */
    if (io >= 0) {
        uint64_t b[4];
        for (int i = 0; i < 3; i++) {
            unsigned long cmd = (i == 0) ? 0x40046106UL
                            : (i == 1) ? 0x40046107UL
                                       : 0x80046101UL;
            memset(b, 0, sizeof(b));
            int rc = ioctl(io, cmd, b);
            int err = errno;
            snprintf(line, sizeof(line),
                     "IOCTL a53io 0x%lx rc=%d errno=%d buf=%016llx %016llx\n",
                     cmd, rc, err,
                     (unsigned long long)b[0], (unsigned long long)b[1]);
            send_str(fd, line);
        }
    }

    if (sys >= 0) {
        /* 4. Status (bekannt gut) */
        uint64_t st[2];
        memset(st, 0, sizeof(st));
        int rc = ioctl(sys, 0xc004b50cUL, st);
        snprintf(line, sizeof(line),
                 "IOCTL a53mmsys 0xc004b50c rc=%d state=0x%llx\n",
                 rc, (unsigned long long)st[0]);
        send_str(fd, line);

        /* 5. 0xc010b50b: 0x200-Byte-Zustandsstruktur lesen */
        {
            unsigned char ctx[0x200];
            uint64_t req[4];
            memset(ctx, 0, sizeof(ctx));
            req[0] = A53_STATE;          /* muss == aktueller Zustand sein */
            req[1] = (uint64_t)(uintptr_t)ctx;  /* copyout-Ziel */
            req[2] = 0;
            req[3] = 0;
            int rc = ioctl(sys, 0xc010b50bUL, req);
            int err = errno;
            snprintf(line, sizeof(line),
                     "IOCTL 0xc010b50b rc=%d errno=%d\n", rc, err);
            send_str(fd, line);
            if (rc == 0) {
                dump_hex(fd, "CTX", ctx, sizeof(ctx));
            }
        }

        /* 6. 0xc018b507: Tabellen-Count lesen */
        uint32_t count = 0;
        {
            uint64_t req[4];
            req[0] = 0;   /* 0 -> nur count */
            req[1] = 0;
            req[2] = 0;
            req[3] = 0;
            int rc = ioctl(sys, 0xc018b507UL, req);
            int err = errno;
            count = (uint32_t)req[2];
            snprintf(line, sizeof(line),
                     "IOCTL 0xc018b507(count) rc=%d errno=%d count=%u\n",
                     rc, err, count);
            send_str(fd, line);
        }

        /* 7. 0xc018b507: Tabelle in unseren Puffer lesen und scannen */
        if (count > 0 && count < 0x10000) {
            /* Kernel-seitig malloc(0x3ffe8), also max 6553 Eintraege */
            uint32_t want = count > 6553 ? 6553 : count;
            size_t bufsz = (size_t)want * ENTRY_SIZE;
            unsigned char *tbl = (unsigned char *)malloc(bufsz);
            if (!tbl) {
                send_str(fd, "FATAL malloc\n");
            } else {
                uint64_t req[4];
                req[0] = (uint64_t)(uintptr_t)tbl;  /* copyout-Ziel */
                req[1] = (uint64_t)bufsz;           /* Puffergroesse */
                req[2] = 0;
                req[3] = 0;
                int rc = ioctl(sys, 0xc018b507UL, req);
                int err = errno;
                uint32_t got = (uint32_t)req[2];
                snprintf(line, sizeof(line),
                         "IOCTL 0xc018b507(read) rc=%d errno=%d got=%u bufsz=0x%zx\n",
                         rc, err, got, bufsz);
                send_str(fd, line);
                if (rc == 0 && got > 0) {
                    /* erste 16 Eintraege als Hex (Format verstehen) */
                    uint32_t show = got > 16 ? 16 : got;
                    for (uint32_t e = 0; e < show; e++) {
                        unsigned char *en = tbl + (size_t)e * ENTRY_SIZE;
                        dump_hex(fd, "E", en, ENTRY_SIZE);
                    }
                    /* alle Eintraege nach Luecken-/Range-Werten scannen */
                    int hits = 0;
                    for (uint32_t e = 0; e < got; e++) {
                        uint64_t *qw = (uint64_t *)(tbl + (size_t)e * ENTRY_SIZE);
                        for (int f = 0; f < 5; f++) {
                            uint64_t v = qw[f];
                            if ((v >= 0x60000000ULL && v < 0x70000000ULL) ||
                                (v >= 0x6000000000ULL && v < 0x7000000000ULL)) {
                                snprintf(line, sizeof(line),
                                         "HIT e=%u f=%d val=0x%llx entry=%016llx %016llx %016llx %016llx %016llx\n",
                                         e, f, (unsigned long long)v,
                                         (unsigned long long)qw[0],
                                         (unsigned long long)qw[1],
                                         (unsigned long long)qw[2],
                                         (unsigned long long)qw[3],
                                         (unsigned long long)qw[4]);
                                send_str(fd, line);
                                hits++;
                                if (hits > 64) goto scan_done;
                            }
                        }
                    }
scan_done:
                    /* Statistik */
                    uint32_t nonzero_e = 0;
                    for (uint32_t e = 0; e < got; e++) {
                        uint64_t *qw = (uint64_t *)(tbl + (size_t)e * ENTRY_SIZE);
                        int nz = 0;
                        for (int f = 0; f < 5; f++) if (qw[f]) { nz = 1; break; }
                        if (nz) nonzero_e++;
                    }
                    snprintf(line, sizeof(line),
                             "scan entries=%u nonzero=%u hits=%d\n",
                             got, nonzero_e, hits);
                    send_str(fd, line);
                }
                free(tbl);
            }
        }

        /* 8. 0xc018b508: mapper-VA-Orakel mit 3 Test-VAs */
        {
            const uint64_t testvas[3] = { 0x2500000000ULL, 0x2504000000ULL, 0 };
            for (int i = 0; i < 3; i++) {
                uint64_t req[4];
                req[0] = A53_STATE;
                req[1] = testvas[i];
                req[2] = 0;
                req[3] = 0;
                int rc = ioctl(sys, 0xc018b508UL, req);
                int err = errno;
                snprintf(line, sizeof(line),
                         "IOCTL 0xc018b508 va=0x%llx rc=%d errno=%d off=0x%llx\n",
                         (unsigned long long)testvas[i], rc, err,
                         (unsigned long long)req[2]);
                send_str(fd, line);
            }
        }
    }

    send_str(fd, "END\n");
    if (io >= 0) close(io);
    if (sys >= 0) close(sys);
    close(fd);
    return 0;
}
