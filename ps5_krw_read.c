/*
 * ps5_krw_read.c - PS5 14.22 sysentvec raw dump + sysent table at sv_table
 * Copyright KernelKatio
 * v29: dumps raw sysentvec (64 bytes) to get sv_table, then full sysent table at sv_table with stride 0x30
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <ps5/kernel.h>
#include <ps5/payload.h>

#ifndef DUMP_PORT
#define DUMP_PORT 9997
#endif

#define SYSENTVEC_ADDR 0xffffffffcd3d0a50ULL  // From proc+0xA08

static int g_fd = -1;

static void msleep(long ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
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

static void S(const char *s) { if (g_fd >= 0) send_all(g_fd, s, strlen(s)); }

static void Sf(const char *fmt, ...) {
    char b[640];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    S(b);
}

static void Step(const char *fmt, ...) {
    char b[640];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    S(b);
    msleep(150);
}

static int listen_host(uint16_t port) {
    int one = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(DUMP_PORT);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 1) != 0) {
        close(fd); return -1;
    }
    printf("krw_read v29: listening on 0.0.0.0:%u\n", DUMP_PORT);
    g_fd = accept(fd, NULL, NULL);
    close(fd);
    if (g_fd < 0) return 1;
    setsockopt(g_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd;
}

static int kread(uint64_t kaddr, void *buf, size_t len) {
    return kernel_copyout((intptr_t)kaddr, buf, (unsigned long)len);
}

int main(void) {
    int one = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(DUMP_PORT);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 1) != 0) {
        close(fd); return -1;
    }
    printf("krw_read v29: listening on 0.0.0.0:%u\n", DUMP_PORT);
    g_fd = accept(fd, NULL, NULL);
    close(fd);
    if (g_fd < 0) return 1;
    setsockopt(g_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    S("krw_read v29 (sysentvec raw + sysent table at sv_table)\n");
    msleep(150);

    payload_args_t *pa = payload_get_args();
    if (pa) {
        Sf("ARGS kdata=0x%llx kpipe=0x%llx rwpair=%d/%d rwpipe=%d/%d\n",
           (unsigned long long)pa->kdata_base_addr,
           (unsigned long long)pa->kpipe_addr,
           pa->rwpair ? pa->rwpair[0] : -1, pa->rwpair ? pa->rwpair[1] : -1,
           pa->rwpipe ? pa->rwpipe[0] : -1, pa->rwpipe ? pa->rwpipe[1] : -1);
    } else {
        S("ARGS null\n");
    }

    Sf("TARGET sysentvec=0x%llx\n", (unsigned long long)SYSENTVEC_ADDR);
    msleep(150);

    /* Phase 1: Dump raw sysentvec (64 bytes) */
    Step("STEP 1: Read raw sysentvec (64 bytes) at 0x%llx\n", (unsigned long long)SYSENTVEC_ADDR);
    static unsigned char vec_dump[0x40];
    memset(vec_dump, 0, sizeof(vec_dump));
    errno = 0;
    int rc = kread(SYSENTVEC_ADDR, vec_dump, sizeof(vec_dump));
    Sf("STEP 1 rc=%d errno=%d\n", rc, errno);
    msleep(100);
    if (rc != 0) {
        S("FATAL sysentvec read\nEND\n");
        msleep(150);
        close(g_fd);
        return 0;
    }

    Sf("SYSENTVEC raw dump (64 bytes):\n");
    for (size_t off = 0; off < 0x40; off += 8) {
        uint64_t val;
        memcpy(&val, vec_dump + off, 8);
        Sf("  +0x%02zx: 0x%016llx\n", off, (unsigned long long)val);
    }
    msleep(50);

    /* Extract sv_table from offset +0x08 (standard FreeBSD sysentvec layout) */
    uint64_t sv_table = 0;
    memcpy(&sv_table, vec_dump + 0x08, 8);
    Sf("\n>>> sv_table at +0x08 = 0x%llx <<<\n", (unsigned long long)sv_table);
    msleep(50);

    if (sv_table == 0) {
        S("FATAL sv_table is NULL\nEND\n");
        msleep(150);
        close(g_fd);
        return 0;
    }

    /* Phase 2: Dump sysent table at sv_table (stride 0x30, 1024 entries = 0xC000 bytes) */
    Step("STEP 2: Read full sysent table (1024 entries * 0x30 = 0xC000) at sv_table 0x%llx\n", (unsigned long long)sv_table);
    static unsigned char sysent_dump[0xC000];  // 1024 * 0x30 = 48KB
    memset(sysent_dump, 0, sizeof(sysent_dump));
    rc = kread(sv_table, sysent_dump, sizeof(sysent_dump));
    Sf("STEP 2 rc=%d errno=%d\n", rc, errno);
    msleep(100);
    if (rc != 0) {
        S("FATAL sysent read\nEND\n");
        msleep(150);
        close(g_fd);
        return 0;
    }

    Sf("SYSENT table at sv_table 0x%llx (1024 entries * 0x30 = 0xC000 bytes):\n", (unsigned long long)sv_table);
    
    /* Parse with stride 0x30 (48 bytes) */
    Sf("\n=== FULL SYSENT TABLE (stride 0x30) ===\n");
    int nosys_found = 0;
    for (int i = 0; i < 1024; i++) {
        uint16_t narg, flags;
        uint64_t call, munge;
        uint32_t ret, pad;
        uint64_t extra1, extra2;
        size_t off = i * 0x30;
        
        memcpy(&narg, sysent_dump + off + 0x00, 2);
        memcpy(&flags, sysent_dump + off + 0x02, 2);
        memcpy(&call, sysent_dump + off + 0x08, 8);
        memcpy(&munge, sysent_dump + off + 0x10, 8);
        memcpy(&ret, sysent_dump + off + 0x18, 4);
        memcpy(&pad, sysent_dump + off + 0x1C, 4);
        memcpy(&extra1, sysent_dump + off + 0x20, 8);
        memcpy(&extra2, sysent_dump + off + 0x28, 8);
        
        /* Check for nosys: small call address or specific patterns */
        int is_nosys = 0;
        if (call != 0 && call < 0xffffffff90000000ULL) {
            is_nosys = 1;
        }
        if (call == 0x1b58 || call == 0x1 || call == 0x3 || call == 0x4) {
            is_nosys = 1;
        }
        
        if (is_nosys || (i % 100 == 0) || (call != 0 && narg != 0)) {
            Sf("sysent[%4d] narg=%5d flags=0x%04x call=0x%016llx munge=0x%016llx ret=0x%08x pad=0x%08x extra1=0x%016llx extra2=0x%016llx %s\n",
               i, narg, flags, (unsigned long long)call, (unsigned long long)munge, ret, pad,
               (unsigned long long)extra1, (unsigned long long)extra2,
               is_nosys ? " <<< NOSYS CANDIDATE" : "");
            if (is_nosys) {
                Sf("  >>> NOSYS at index %d: call=0x%llx (offset 0x%llx from kernel base) <<<\n",
                   i, (unsigned long long)call, call - 0xffffffffcb8d0000ULL);
                nosys_found = 1;
            }
        }
        
        if (i % 256 == 0 && i > 0) {
            Sf("  ... progress: %d/1024\n", i);
            msleep(10);
        }
    }
    
    if (!nosys_found) {
        Sf("\n*** NOSYS NOT FOUND - scanning for UNUSED slots ***\n");
        for (int i = 0; i < 1024; i++) {
            uint16_t narg, flags;
            uint64_t call;
            size_t off = i * 0x30;
            memcpy(&narg, sysent_dump + off + 0x00, 2);
            memcpy(&flags, sysent_dump + off + 0x02, 2);
            memcpy(&call, sysent_dump + off + 0x08, 8);
            if (call == 0 && narg == 0 && flags == 0) {
                Sf("sysent[%4d] = UNUSED (call=0, narg=0, flags=0)\n", i);
            }
        }
    }
    
    Sf("\n=== SYSENT TABLE DUMP COMPLETE ===\n");
    S("END\n");
    msleep(200);
    close(g_fd);
    return 0;
}