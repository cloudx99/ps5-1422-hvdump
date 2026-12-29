/*
 * ps5_kvadump2.c - PS5 14.22 KVA Hypervisor Dumper
 * Build: prospero-clang -O2 -o kvadump2.elf ps5_kvadump2.c
 * Usage in iSH: nc -w 5 192.168.2.66 9021 < kvadump2.elf &
 *               sleep 2; nc 192.168.2.66 9997 > kvadump2.txt
 *
 * Probes the canonical KVA around 0xffffff80a03da000 (confirmed readable
 * by kvaprobe2). Dumps page data and searches for HV signatures.
 */

#include <arpa/inet.h>
#include <errno.h>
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

#define CENTER_KVA 0xffffff80a03da000ULL
#define RANGE      0x100000ULL    // 1 MiB probe range
#define PAGE_SIZE  0x1000ULL

static const unsigned char hv_signature[37] = {
    0x48,0x79,0x4c,0x6f,0x6e,0x6f,0x6d,0x65,  // "HyLonome"
    0x3a,0x20,0x77,0x72,0x6f,0x6e,0x67,0x20,  // ": wrong magic"
    0x6d,0x61,0x67,0x69,0x63,0x0a,0x00,       // "magic\n\0"
    0x48,0x56,0x20,0x6c,0x6f,0x61,0x64,0x65,  // "HV loader"
    0x72,0x2e,0x2e,0x2e,0x0a,0x00              // "...\n\0"
};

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
        printf("kvadump2: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("kvadump2: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("kvadump2: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

static int kread(uint64_t kaddr, void *buf, size_t len) {
    return kernel_copyout((unsigned long)kaddr, buf, (unsigned long)len);
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    send_str(fd, "kvadump2 v1\n");
    // Manual send since send_str doesn't support printf
    char center_line[256];
    snprintf(center_line, sizeof(center_line), "center=0x%llx range=0x%llx\n",
             (unsigned long long)CENTER_KVA,
             (unsigned long long)RANGE);
    send_str(fd, center_line);

    unsigned char buf[16];
    int ok_pages = 0;
    int fail_pages = 0;
    int sig_hits = 0;

    // Probe from center - range to center + range
    for (uint64_t off = 0; off <= RANGE * 2; off += PAGE_SIZE) {
        uint64_t kaddr = CENTER_KVA - RANGE + off;
        int rc = kread(kaddr, buf, sizeof(buf));

        if (rc == 0) {
            ok_pages++;
            // Check for HV signature in the 16 bytes
            int sig_off = -1;
            for (size_t i = 0; i + 37 <= sizeof(buf) && sig_off < 0; i++) {
                if (memcmp(buf + i, hv_signature, 37) == 0) {
                    sig_off = (int)i;
                    sig_hits++;
                }
            }
            char hex[65];
            hex[64] = '\0';
            for (int j = 0; j < (int)sizeof(buf); j++) {
                hex[j*2] = "0123456789abcdef"[buf[j] >> 4];
                hex[j*2+1] = "0123456789abcdef"[buf[j] & 0xf];
            }
            char page_line[512];
            snprintf(page_line, sizeof(page_line),
                     "PAGE 0x%llx OK hex=%s sig_off=%d\n",
                     (unsigned long long)kaddr, hex, sig_off);
            send_str(fd, page_line);
        } else {
            fail_pages++;
            char page_line[512];
            snprintf(page_line, sizeof(page_line),
                     "PAGE 0x%llx FAIL rc=%d errno=%d\n",
                     (unsigned long long)kaddr, rc, errno);
            send_str(fd, page_line);
        }
    }

    // Also search larger region for signature - scan 4 MiB total
    send_str(fd, "\n--- Scanning extended region for HV signature ---\n");
    for (uint64_t off = 0; off < 0x400000; off += PAGE_SIZE) {  // 4 MiB scan
        // Only scan every 8th page to avoid flood
        if (off % (PAGE_SIZE * 8) != 0) continue;
        
        uint64_t kaddr = CENTER_KVA - RANGE + off;
        int rc = kread(kaddr, buf, sizeof(buf));
        if (rc == 0) {
            for (size_t i = 0; i + 37 <= sizeof(buf); i++) {
                if (memcmp(buf + i, hv_signature, 37) == 0) {
                    sig_hits++;
                    char sig_line[512];
                    snprintf(sig_line, sizeof(sig_line),
                             "SIG_HIT 0x%llx offset_in_page=0x%x\n",
                             (unsigned long long)kaddr, (unsigned int)i);
                    send_str(fd, sig_line);
                }
            }
        }
    }

    char summary[256];
    snprintf(summary, sizeof(summary),
             "ok=%d fail=%d sig_hits=%d\n",
             ok_pages, fail_pages, sig_hits);
    send_str(fd, summary);
    send_str(fd, "END\n");
    close(fd);
    return 0;
}