/*
 * ps5_a53fd.c v4 - PS5 14.22 /dev/a53mm-Halter via ioctl-Adress-Match
 * Copyright KernelKatio
 *
 * v3: die file-Pointer-Ziele enthalten kein "a53" — Sony benennt intern
 * anders. Neuer Ansatz: die cdevsw hinter dem cdev enthaelt d_ioctl ==
 * ioctl__a53{mm,mmsys,io} (statisch aus dem Dekomp-Korpus bekannt) —
 * exakter Qword-Match, namenlos und slide-korrigiert.
 *
 * Lern-Phase (am eigenen a53mmsys-fd), 2 Ebenen:
 *   file --Qword--> Ziel1 (288 B). Enthaelt Ziel1 direkt eine ioctl-Adresse?
 *   Sonst: verfolge jede Qword von Ziel1 --> Ziel2 (128 B). Enthaelt Ziel2
 *   eine ioctl-Adresse? Dann: Ziel2=cdevsw, Ziel1=cdev, der file-Pointer
 *   auf Ziel1 = f_data; devsw_off=Position in Ziel1, dioctl_off in Ziel2.
 * Sweep: alle (pid,fd): file -> f_data -> cdev -> devsw_off -> cdevsw,
 *   alle cdevsw-Qwords gegen die drei ioctl-Adressen pruefen.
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

#define ALLPROC_STATIC    0xffffffff837c9ea0ULL
#define SECFLAGS_STATIC   0xffffffff81c94064ULL
#define IOCTL_A53MM       0xffffffff80a339c0ULL
#define IOCTL_A53MMSYS    0xffffffff80a34c70ULL
#define IOCTL_A53IO       0xffffffff807c4d10ULL

#define MAX_PIDS 256
#define PID_SCAN_MAX 2048
#define FD_SCAN_MAX 64
#define FILE_DUMP_LEN 192
#define L1_LEN 0x120
#define L2_LEN 0x80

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

/* ioctl-Adresse im Puffer suchen; Index oder -1 */
static int find_ioctl(const unsigned char *buf, size_t len,
                      const uint64_t *adr, int nadr, int *off_out) {
    for (size_t b = 0; b + 8 <= len; b += 8) {
        uint64_t v;
        memcpy(&v, buf + b, 8);
        for (int w = 0; w < nadr; w++) {
            if (v == adr[w]) {
                if (off_out) *off_out = (int)b;
                return w;
            }
        }
    }
    return -1;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "a53fd v4\n");

    pid_t me = getpid();

    /* Slide + ioctl-Adressen */
    uint64_t allproc_rt = (uint64_t)KERNEL_ADDRESS_ALLPROC;
    uint64_t secf_rt = (uint64_t)KERNEL_ADDRESS_SECURITY_FLAGS;
    int64_t slide = (int64_t)(allproc_rt - ALLPROC_STATIC);
    int64_t slide2 = (int64_t)(secf_rt - SECFLAGS_STATIC);
    snprintf(line, sizeof(line),
             "allproc_rt=0x%llx secflags_rt=0x%llx slide=0x%llx slide2=0x%llx %s\n",
             (unsigned long long)allproc_rt, (unsigned long long)secf_rt,
             (unsigned long long)slide, (unsigned long long)slide2,
             slide == slide2 ? "OK" : "MISMATCH");
    send_str(fd, line);

    uint64_t ioctl_adr[3];
    ioctl_adr[0] = IOCTL_A53MM + (uint64_t)slide;
    ioctl_adr[1] = IOCTL_A53MMSYS + (uint64_t)slide;
    ioctl_adr[2] = IOCTL_A53IO + (uint64_t)slide;
    const char *ioctl_nm[3] = { "a53mm", "a53mmsys", "a53io" };
    for (int i = 0; i < 3; i++) {
        snprintf(line, sizeof(line), "ioctl_%s_rt=0x%llx\n", ioctl_nm[i],
                 (unsigned long long)ioctl_adr[i]);
        send_str(fd, line);
    }

    int devfd = open("/dev/a53mmsys", O_RDWR);
    snprintf(line, sizeof(line), "a53mmsys fd=%d\n", devfd);
    send_str(fd, line);
    if (devfd < 0) {
        send_str(fd, "FATAL nodev\nEND\n");
        close(fd);
        return 1;
    }

    /* Phase 1: lernen */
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

    static unsigned char l1[L1_LEN], l2[L2_LEN];
    int f_data_off = -1, devsw_off = -1, learned = -1;

    for (size_t q = 0; q + 8 <= FILE_DUMP_LEN && f_data_off < 0; q += 8) {
        uint64_t p1;
        memcpy(&p1, fbuf + q, 8);
        if (p1 < 0x1000) continue;
        if (kernel_copyout((intptr_t)p1, l1, L1_LEN) != 0) continue;
        snprintf(line, sizeof(line), "CAND1 +0x%02zx ptr=0x%llx\n",
                 q, (unsigned long long)p1);
        send_str(fd, line);

        int off1 = -1;
        int w = find_ioctl(l1, L1_LEN, ioctl_adr, 3, &off1);
        if (w >= 0) {
            /* Ebene 1 direkt: file->Qword zeigt auf die cdevsw */
            f_data_off = (int)q;
            devsw_off = 0;   /* Sonderfall: f_data == cdevsw */
            learned = w;
            snprintf(line, sizeof(line),
                     "LEARN1 f_data_off=0x%x (direkt cdevsw) which=%s\n",
                     f_data_off, ioctl_nm[w]);
            send_str(fd, line);
            dump_hex(fd, "CDEVS", l1, 0x80);
            break;
        }

        /* Ebene 2: Qwords von Ziel1 verfolgen */
        for (size_t b = 0; b + 8 <= L1_LEN && f_data_off < 0; b += 8) {
            uint64_t p2;
            memcpy(&p2, l1 + b, 8);
            if (p2 < 0x1000) continue;
            if (kernel_copyout((intptr_t)p2, l2, L2_LEN) != 0) continue;
            int off2 = -1;
            w = find_ioctl(l2, L2_LEN, ioctl_adr, 3, &off2);
            if (w >= 0) {
                f_data_off = (int)q;
                devsw_off = (int)b;
                learned = w;
                snprintf(line, sizeof(line),
                         "LEARN2 f_data_off=0x%x devsw_off=0x%x dioctl_off=0x%x which=%s\n",
                         f_data_off, devsw_off, off2, ioctl_nm[w]);
                send_str(fd, line);
                dump_hex(fd, "CDEV", l1, 0x100);
                dump_hex(fd, "CDEVS", l2, 0x80);
                break;
            }
        }
    }

    if (f_data_off < 0) {
        send_str(fd, "FATAL nolearn\nEND\n");
        close(devfd);
        close(fd);
        return 1;
    }
    (void)learned;

    /* Phase 2: Sweep ueber alle (pid, fd) */
    int32_t pids[MAX_PIDS];
    int nproc = 0;
    for (int pid = 0; pid < PID_SCAN_MAX && nproc < MAX_PIDS; pid++) {
        if (kernel_get_proc((pid_t)pid)) pids[nproc++] = pid;
    }
    snprintf(line, sizeof(line), "procs=%d\n", nproc);
    send_str(fd, line);

    static unsigned char sw_l2[L2_LEN];
    int scanned = 0, hits = 0;
    for (int i = 0; i < nproc; i++) {
        for (int f = 0; f < FD_SCAN_MAX; f++) {
            intptr_t fa = kernel_get_proc_file((pid_t)pids[i], f);
            if (!fa) continue;
            scanned++;
            unsigned char fb[FILE_DUMP_LEN];
            if (kernel_copyout(fa, fb, f_data_off + 8) != 0) continue;
            uint64_t cdevp;
            memcpy(&cdevp, fb + f_data_off, 8);
            if (cdevp < 0x1000) continue;

            uint64_t cdevswp;
            if (devsw_off == 0) {
                cdevswp = cdevp;   /* Sonderfall gelernt */
            } else {
                if (kernel_copyout((intptr_t)(cdevp + (uint64_t)devsw_off),
                                   &cdevswp, 8) != 0) continue;
                if (cdevswp < 0x1000) continue;
            }
            if (kernel_copyout((intptr_t)cdevswp, sw_l2, L2_LEN) != 0) continue;

            int w = find_ioctl(sw_l2, L2_LEN, ioctl_adr, 3, NULL);
            if (w >= 0) {
                snprintf(line, sizeof(line),
                         "A53FD pid=%d fd=%d dev=%s cdev=0x%llx\n",
                         pids[i], f, ioctl_nm[w],
                         (unsigned long long)cdevp);
                send_str(fd, line);
                hits++;
            }
        }
    }
    snprintf(line, sizeof(line), "summary scanned=%d a53=%d\n",
             scanned, hits);
    send_str(fd, line);

    send_str(fd, "END\n");
    close(devfd);
    close(fd);
    return 0;
}
