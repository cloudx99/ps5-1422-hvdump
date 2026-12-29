/*
 * ps5_a53watch.c - PS5 14.22 A53 sc-Waechter (Ruhemodus-Falle)
 * Copyright KernelKatio
 *
 * a53read (Dashboard + nach Resume): state=0xffffffff, alle Reads EINVAL -
 * der sc-Context lebt nur WAHREND des Suspend/Resume-Uebergangs. Dieser
 * Payload wird VOR dem Ruhemodus geladen, pollt den Status und schlaegt
 * beim ersten state != 0xffffffff sofort zu (0xc010b50b CTX,
 * 0xc018b507 Tabelle + Luecken-Scan, 0xc018b508 Orakel).
 *
 * Ablauf:
 *   Phase 1: Client (nc 9997) verbindet sich; Herzschlag + Poll alle 200ms
 *   Suspend: Payload friert ein (Socket stirbt)
 *   Resume:  Payload laeuft weiter; send scheitert -> Bericht-Puffer-Modus;
 *            beim state-Wechsel sofort alle Reads, Ergebnisse puffern
 *   Phase 3: nach Wechsel/Timeout: neu auf 9997 listen, Bericht an den
 *            naechsten Client streamen (User: nc 9997 > a53watch_out.txt)
 *
 * Build: prospero-clang -Wall -Wextra -O2 -o a53watch.elf ps5_a53watch.c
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
#include <stdarg.h>
#include <time.h>
#include <unistd.h>

#include <ps5/kernel.h>

#ifndef DUMP_PORT
#define DUMP_PORT 9997
#endif

#define A53_STATE 0xffffffff
#define ENTRY_SIZE 0x28
#define POLL_MS 200
#define PHASE1_SECS 120      /* User-Zeit fuer Suspend+Wake */
#define AFTER_SECS 30        /* Beobachtung nach state-Wechsel */
#define RELISTEN_SECS 120    /* Wartezeit auf den Berichts-Client */
#define ENTRY_MAX 6553

/* Bericht-Puffer */
static char report[0x10000];
static size_t rlen;
static int heartbeats, polls, changes;
static int saw_state;
static int reads_done;

static void rbeg(const char *s) {
    size_t n = strlen(s);
    if (rlen + n < sizeof(report) - 1) {
        memcpy(report + rlen, s, n);
        rlen += n;
    }
}

static void rlog(const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    rbeg(buf);
}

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
    return fd;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void ms_sleep(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

/* === die Reads beim state-Wechsel === */
static unsigned char ctxbuf[0x200];
static unsigned char *tbl;

static void do_reads(int sysfd, uint32_t state) {
    reads_done = 1;
    rlog("== STATE CHANGE DETECTED - READING (state=0x%x) ==\n", state);

    /* 0xc010b50b: 0x200-Byte-Zustandsstruktur (Input[0] == aktueller state) */
    {
        uint64_t req[4];
        memset(ctxbuf, 0, sizeof(ctxbuf));
        req[0] = (uint64_t)(int64_t)(int32_t)state;
        req[1] = (uint64_t)(uintptr_t)ctxbuf;
        req[2] = 0; req[3] = 0;
        int rc = ioctl(sysfd, 0xc010b50bUL, req);
        rlog("0xc010b50b rc=%d errno=%d\n", rc, errno);
        if (rc == 0) {
            for (size_t off = 0; off < sizeof(ctxbuf); off += 16) {
                char l[96];
                int o = 0;
                o += snprintf(l + o, sizeof(l) - (size_t)o, "CTX +0x%03zx:", off);
                for (size_t c = 0; c < 16; c++)
                    o += snprintf(l + o, sizeof(l) - (size_t)o, " %02x", ctxbuf[off + c]);
                snprintf(l + o, sizeof(l) - (size_t)o, "\n");
                rbeg(l);
            }
        }
    }

    /* 0xc018b507: count, dann Tabelle */
    {
        uint32_t count = 0;
        uint64_t req[4];
        req[0] = 0; req[1] = 0; req[2] = 0; req[3] = 0;
        int rc = ioctl(sysfd, 0xc018b507UL, req);
        count = (uint32_t)req[2];
        rlog("0xc018b507(count) rc=%d errno=%d count=%u\n", rc, errno, count);
        if (rc == 0 && count > 0 && count <= ENTRY_MAX) {
            uint32_t want = count > 64 ? 64 : count;  /* bericht: 64 eintraege */
            size_t bufsz = (size_t)want * ENTRY_SIZE;
            req[0] = (uint64_t)(uintptr_t)tbl;
            req[1] = (uint64_t)bufsz;
            req[2] = 0; req[3] = 0;
            rc = ioctl(sysfd, 0xc018b507UL, req);
            uint32_t got = (uint32_t)req[2];
            rlog("0xc018b507(read) rc=%d errno=%d got=%u\n", rc, errno, got);
            if (rc == 0 && got > 0) {
                int hits = 0;
                for (uint32_t e = 0; e < got; e++) {
                    uint64_t *qw = (uint64_t *)(tbl + (size_t)e * ENTRY_SIZE);
                    if (e < 16) {
                        rlog("E%u %016llx %016llx %016llx %016llx %016llx\n", e,
                             (unsigned long long)qw[0], (unsigned long long)qw[1],
                             (unsigned long long)qw[2], (unsigned long long)qw[3],
                             (unsigned long long)qw[4]);
                    }
                    for (int f = 0; f < 5; f++) {
                        uint64_t v = qw[f];
                        if ((v >= 0x60000000ULL && v < 0x70000000ULL) ||
                            (v >= 0x6000000000ULL && v < 0x7000000000ULL)) {
                            rlog("HIT e=%u f=%d val=0x%llx\n", e, f,
                                 (unsigned long long)v);
                            hits++;
                        }
                    }
                }
                rlog("scan got=%u hits=%d\n", got, hits);
            }
        }
    }

    /* 0xc018b508: Orakel (Input[0] == state) */
    {
        const uint64_t vas[3] = { 0x2500000000ULL, 0x2504000000ULL, 0 };
        for (int i = 0; i < 3; i++) {
            uint64_t req[4];
            req[0] = (uint64_t)(int64_t)(int32_t)state;
            req[1] = vas[i]; req[2] = 0; req[3] = 0;
            int rc = ioctl(sysfd, 0xc018b508UL, req);
            rlog("0xc018b508 va=0x%llx rc=%d errno=%d off=0x%llx\n",
                 (unsigned long long)vas[i], rc, errno,
                 (unsigned long long)req[2]);
        }
    }
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    tbl = (unsigned char *)malloc((size_t)ENTRY_MAX * ENTRY_SIZE);
    if (!tbl) return 1;

    /* Bericht-Header */
    rlen = 0;
    rbeg("a53watch v1\n");

    pid_t me = getpid();
    uint8_t caps[16];
    memset(caps, 0, sizeof(caps));
    caps[7] = 0x40;
    kernel_set_ucred_caps(me, caps);
    kernel_set_ucred_authid(me, 0x4800000000000006ULL);

    int sysfd = open("/dev/a53mmsys", O_RDWR);
    rlog("a53mmsys fd=%d\n", sysfd);
    if (sysfd < 0) {
        rbeg("FATAL nodev\nEND\n");
    }

    /* Phase 1: Client + Poll mit Herzschlag */
    int lfd = listen_host(DUMP_PORT);
    int cfd = lfd >= 0 ? accept(lfd, NULL, NULL) : -1;
    if (lfd >= 0) close(lfd);

    int socket_alive = (cfd >= 0);
    if (socket_alive) {
        send_all(cfd, "a53watch v1 - connected; send console to REST mode now\n", 53);
    }

    uint64_t t0 = now_ms();
    uint64_t phase1_end = t0 + (uint64_t)PHASE1_SECS * 1000;
    uint64_t after_end = 0;
    int last_state_sent_beat = -2;
    uint32_t last_state = 0xDEADBEEF;

    while (1) {
        uint64_t now = now_ms();

        /* Endbedingungen */
        if (after_end == 0 && now >= phase1_end && last_state == 0xDEADBEEF) {
            rbeg("phase1 timeout - no state change\n");
            break;
        }
        if (after_end != 0 && now >= after_end) break;

        /* Poll */
        if (sysfd >= 0) {
            uint64_t st[2];
            memset(st, 0, sizeof(st));
            int rc = ioctl(sysfd, 0xc004b50cUL, st);
            polls++;
            uint32_t s = (uint32_t)st[0];
            if (rc == 0 && s != last_state) {
                rlog("t=%llums state 0x%x -> 0x%x\n",
                     (unsigned long long)(now - t0), last_state == 0xDEADBEEF ? 0 : last_state, s);
                changes++;
                if (s != A53_STATE && !reads_done) {
                    do_reads(sysfd, s);
                    after_end = now + (uint64_t)AFTER_SECS * 1000;
                }
                last_state = s;
            }
        }

        /* Herzschlag alle 2s an den Client */
        if (socket_alive && (now - t0) / 2000 != (uint64_t)last_state_sent_beat) {
            char hb[128];
            int rc2 = snprintf(hb, sizeof(hb),
                     "beat t=%llus polls=%d state=0x%x\n",
                     (unsigned long long)((now - t0) / 1000), polls, last_state);
            if (send_all(cfd, hb, (size_t)rc2) != 0) {
                socket_alive = 0;
                close(cfd);
                cfd = -1;
                rbeg("socket died (suspend?) - buffering report\n");
            }
            last_state_sent_beat = (int)((now - t0) / 2000);
            heartbeats++;
        }

        ms_sleep(POLL_MS);
    }

    /* Phase 3: Bericht senden - alter Socket oder re-listen */
    rbeg("== REPORT ==\n");
    {
        char tail[160];
        snprintf(tail, sizeof(tail),
                 "heartbeats=%d polls=%d changes=%d reads_done=%d final_state=0x%x\n",
                 heartbeats, polls, changes, reads_done, last_state);
        rbeg(tail);
    }
    rbeg("END\n");

    if (socket_alive && cfd >= 0) {
        send_all(cfd, report, rlen);
        close(cfd);
    } else {
        int nlfd = listen_host(DUMP_PORT);
        if (nlfd >= 0) {
            int ncfd = accept(nlfd, NULL, NULL);
            close(nlfd);
            if (ncfd >= 0) {
                send_all(ncfd, report, rlen);
                close(ncfd);
            }
        }
    }

    if (sysfd >= 0) close(sysfd);
    free(tbl);
    return 0;
}
