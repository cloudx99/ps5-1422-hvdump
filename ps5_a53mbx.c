/*
 * ps5_a53mbx.c - A53 mailbox read-only probe (14.10/14.22). Copyright KernelKatio
 *
 * Minimal DECI5S/SDBGP client over /dev/mp4/dump. The wire protocol (MP4
 * mailbox handshake, BAR2 trigger, 0x20303000 coredump command, SDBGP
 * GET_CONF/READ_MEMORY, MEM_TYPE_PA_TO_EL3) follows the publicly documented
 * implementation in Fenix46/kstuff-ng-14.xx (GPLv3); this file is a separate,
 * minimal read-only implementation.
 *
 * Steps:
 *   1. find mp4 device via KERNEL_ADDRESS_BUS_DATA_DEVICES
 *   2. initialize the coredump mailbox (START / ALTER_STATE / FINISH)
 *   3. GET_CONF (0x01010010) -> A53 release string
 *   4. READ_MEMORY PA_TO_EL3 positive controls: A53 io SRAM PA 0x00028000,
 *      layout table PA 0x887F0000, dev g6 PA 0x06419000 (kstuff-ng fpkg
 *      address spaces). Note: 0x04e28000/0x06419000 as mapped_base VAs are
 *      NOT PA_TO_EL3 addresses (v1 run got status 0x20 for 0x04e28000).
 *   5. READ_MEMORY of the HV gap 0x64000000 first 16 B; on success dump
 *      0x64000000-0x64800000 in 4 KB pages (hex "PAGE" lines)
 * No WRITE_MEMORY, no A53 alias/worker, no A53 page-table mutation.
 *
 * Output: TCP 9997 (text log lines + PAGE hex lines).
 * Build: prospero-clang -Wall -Wextra -O2 -o a53mbx.elf ps5_a53mbx.c
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <ps5/kernel.h>

#ifndef DUMP_PORT
#define DUMP_PORT 9997
#endif

extern uint64_t sceKernelReadTsc(void);

#define DECI5S_MAGIC        0x73354450U
#define DECI5S_SRC_KERNEL   0x80FF0180U
#define DECI5S_DST_MP4      0x80FF0201U
#define DECI5S_PROTO_SDBGP  0x20000201U
#define DECI5S_DCMP         0x18U

#define SDBGP_READ_MEMORY   0x01040021U
#define SDBGP_RES_READ      0x02040021U
#define SDBGP_GET_CONF      0x01010010U
#define SDBGP_RES_GET_CONF  0x02010010U

#define MEM_TYPE_PA_TO_EL3  0x020000U
#define MP4_COREDUMP_CMD    0x20303000U
#define SYSCORE_AUTH_ID     0x4800000000000007ULL
#define IOCTL_START         0x800c410bU
#define IOCTL_FINISH        0x8008410fU
#define IOCTL_ALTER_STATE   0x40184115U
#define SCAN_CAP            0x4000U

/* PA_TO_EL3 positive controls from kstuff-ng's fpkg profile/layout spaces:
 * 0x00028000 = io_sram_base (profile), 0x887F0000 = FPKG_PATCH_LAYOUT_PA,
 * 0x06419000 = dev g6_base (profile default). The mapped_base values
 * (0x04e28000/0x06419000 as VAs) are not PA_TO_EL3 addresses. */
#define CTL_IO_SRAM         0x00028000ULL
#define CTL_LAYOUT          0x887F0000ULL
#define CTL_DEV_G6          0x06419000ULL
#define LAYOUT_SNAPSHOT     0xB48U
#define GAP_START           0x64000000ULL
#define GAP_END             0x64800000ULL
#define GAP_PAGE            0x1000U

struct deci5s_hdr {
    uint32_t magic, self_size, packet_size;
    uint32_t src, dst, protocol_id, attr, user_data;
    uint64_t timestamp;
};

struct deci5s_cmd_hdr {
    struct deci5s_hdr header;
    uint32_t dcmp, code;
    uint32_t sequence_no, packet_no;
    uint32_t attr;
    uint32_t num_commands;
};

struct deci5s_mem_arg {
    uint32_t self_size;
    uint32_t access_size : 8, mem_type : 24;
    uint64_t addr, size;
};

struct sdbgp_command {
    uint32_t self_size, total_size, type, flags, command_no, packet_no;
};

struct sdbgp_read_result {
    uint32_t self_size, access_and_type;
    uint64_t addr, requested, transferred;
    uint32_t status, padding;
};

struct sdbgp_packet_result {
    uint64_t buffer;
    uint32_t buffer_size, sequence_no, response_offset;
};

_Static_assert(sizeof(struct deci5s_hdr) == 0x28, "deci5s_hdr");
_Static_assert(sizeof(struct deci5s_cmd_hdr) == 0x40, "deci5s_cmd_hdr");
_Static_assert(sizeof(struct deci5s_mem_arg) == 0x18, "deci5s_mem_arg");
_Static_assert(sizeof(struct sdbgp_command) == 0x18, "sdbgp_command");
_Static_assert(sizeof(struct sdbgp_read_result) == 0x28, "sdbgp_read_result");

static uint64_t g_mp4sc, g_zcn_bar2;
static uint64_t g_state_addr, g_flags_addr, g_buffer_slot, g_iommu_slot, g_size_slot;
static int g_initialized;
static uint32_t g_tx;
static int g_fd = -1;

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

static void say(const char *fmt, ...) {
    char b[600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    if (g_fd >= 0) send_all(g_fd, b, strlen(b));
}

static void say_hex(const char *tag, const uint8_t *b, size_t len) {
    size_t max = len > 0x200 ? 0x200 : len;
    char line[192];
    for (size_t off = 0; off < max; off += 16) {
        int o = snprintf(line, sizeof(line), "%s +0x%03zx:", tag, off);
        for (size_t i = 0; i < 16 && off + i < max; i++)
            o += snprintf(line + o, sizeof(line) - (size_t)o, " %02x", b[off + i]);
        o += snprintf(line + o, sizeof(line) - (size_t)o, "  |");
        for (size_t i = 0; i < 16 && off + i < max; i++) {
            unsigned char c = b[off + i];
            line[o++] = (c >= 0x20 && c <= 0x7e) ? (char)c : '.';
        }
        snprintf(line + o, sizeof(line) - (size_t)o, "|\n");
        if (g_fd >= 0) send_all(g_fd, line, strlen(line));
    }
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
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 1) != 0) {
        close(fd);
        return -1;
    }
    printf("a53mbx: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

static int kread32(uint64_t a, uint32_t *v) {
    return kernel_copyout((intptr_t)a, v, sizeof(*v));
}

static int kread64(uint64_t a, uint64_t *v) {
    return kernel_copyout((intptr_t)a, v, sizeof(*v));
}

static int kwrite32(uint64_t a, uint32_t v) {
    return kernel_copyin(&v, (intptr_t)a, sizeof(v));
}

static uint64_t swap_auth(uint64_t auth) {
    pid_t pid = getpid();
    uint64_t old = kernel_get_ucred_authid(pid);
    kernel_set_ucred_authid(pid, auth);
    return old;
}

static int is_kptr(uint64_t v) {
    return v >= 0xffff800000000000ULL;
}

static int wait_event(int kq, struct kevent *ev, int ms) {
    struct timespec deadline;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) return -1;
    deadline.tv_sec += ms / 1000;
    deadline.tv_nsec += (long)(ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }
    for (;;) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
        long left = (long)(deadline.tv_sec - now.tv_sec) * 1000L +
                    (long)(deadline.tv_nsec - now.tv_nsec) / 1000000L;
        if (left <= 0) return 0;
        struct timespec ts = { left / 1000, (left % 1000) * 1000000L };
        int rc = kevent(kq, NULL, 0, ev, 1, &ts);
        if (rc >= 0) return rc;
        if (errno != EINTR) return -1;
    }
}

static int find_mp4_device(void) {
    uint64_t bus = (uint64_t)KERNEL_ADDRESS_BUS_DATA_DEVICES;
    uint64_t device = 0;
    if (!is_kptr(bus) || kread64(bus, &device) != 0 || !is_kptr(device)) {
        say("MP4 bus_data_devices unreadable bus=0x%llx device=0x%llx\n",
            (unsigned long long)bus, (unsigned long long)device);
        return -1;
    }
    for (unsigned steps = 0; is_kptr(device) && steps < 4096U; steps++) {
        uint64_t nameunit = 0;
        uint32_t name4 = 0;
        if (kread64(device + 0x58, &nameunit) == 0 && is_kptr(nameunit) &&
            kread32(nameunit, &name4) == 0 && name4 == 0x3034706dU) {
            uint64_t mp4sc = 0, bar2_res = 0, zcn_bar2 = 0;
            if (kread64(device + 0x88, &mp4sc) != 0 || !is_kptr(mp4sc) ||
                kread64(mp4sc + 0x18, &bar2_res) != 0 || !is_kptr(bar2_res) ||
                kread64(bar2_res + 0x10, &zcn_bar2) != 0 || !is_kptr(zcn_bar2)) {
                say("MP4 dev=0x%llx pointers unreadable\n", (unsigned long long)device);
                return -1;
            }
            g_mp4sc = mp4sc;
            g_zcn_bar2 = zcn_bar2;
            say("MP4 found step=%u dev=0x%llx mp4sc=0x%llx zcn_bar2=0x%llx\n",
                steps, (unsigned long long)device, (unsigned long long)mp4sc,
                (unsigned long long)zcn_bar2);
            return 0;
        }
        if (steps < 16)
            say("dev[%u]=0x%llx nameunit=0x%llx name4=0x%08x\n", steps,
                (unsigned long long)device, (unsigned long long)nameunit, name4);
        uint64_t next = 0;
        if (kread64(device + 0x18, &next) != 0) break;
        device = next;
    }
    say("MP4 device not found\n");
    return -1;
}

static int open_pair(int *fd_out, int *kq_out) {
    const char *path = "/dev/mp4/dump";
    *fd_out = -1;
    *kq_out = -1;
    if (revoke(path) < 0)
        say("revoke %s errno=%d\n", path, errno);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        say("open %s errno=%d\n", path, errno);
        return -1;
    }
    int kq = kqueue();
    if (kq < 0) {
        say("kqueue errno=%d\n", errno);
        close(fd);
        return -1;
    }
    struct kevent ev;
    EV_SET(&ev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, &ev, 1, NULL, 0, NULL) < 0) {
        say("kevent register errno=%d\n", errno);
        close(kq);
        close(fd);
        return -1;
    }
    *fd_out = fd;
    *kq_out = kq;
    return 0;
}

struct mbx_layout {
    uint32_t state, flags, size, iommu, buffer;
};

static const struct mbx_layout g_layouts[] = {
    {0x4c4, 0x4c8, 0x4d0, 0x4d8, 0x4e0},
    {0x4d4, 0x4d8, 0x4e0, 0x4e8, 0x4f0},
    {0x4dc, 0x4e4, 0x518, 0x520, 0x528},
    {0x4e4, 0x4ec, 0x520, 0x528, 0x530},
    {0x4e4, 0x4ec, 0x5e0, 0x5e8, 0x5f0},
    {0x4ec, 0x4f4, 0x6a8, 0x6b0, 0x6b8},
};

static int initialize_mailbox(void) {
    uint64_t auth0 = swap_auth(SYSCORE_AUTH_ID);
    int result = -1, fd = -1, kq = -1, started = 0;
    uint8_t *snap = malloc(0x1000);
    if (!snap) goto out;

    if (open_pair(&fd, &kq) != 0) goto out;
    uint32_t context[6] = {12, 0, 0, 0, 0, 0};
    errno = 0;
    int rc = ioctl(fd, IOCTL_START, context);
    say("MBX START rc=%d errno=%d ctx=%u,%u,%u,%u,%u,%u\n", rc, errno,
        context[0], context[1], context[2], context[3], context[4], context[5]);
    if (rc < 0) goto out;
    started = 1;

    struct kevent ev;
    memset(&ev, 0, sizeof(ev));
    errno = 0;
    rc = wait_event(kq, &ev, 10000);
    say("MBX initial event rc=%d errno=%d flags=0x%x data=%lld\n", rc, errno,
        (unsigned)ev.flags, (long long)ev.data);
    if (rc <= 0 || (ev.flags & EV_ERROR)) goto out;

    errno = 0;
    rc = ioctl(fd, IOCTL_ALTER_STATE, context);
    say("MBX ALTER_STATE rc=%d errno=%d ctx=%u,%u,%u,%u,%u,%u\n", rc, errno,
        context[0], context[1], context[2], context[3], context[4], context[5]);
    if (rc < 0) goto out;
    uint32_t rep_state = context[4] & 0xffffU;
    uint32_t rep_phases = rep_state & ~0x10U;
    int rep_valid = rep_phases == 3U || rep_phases == 7U || rep_phases == 0xfU;

    memset(snap, 0, 0x1000);
    errno = 0;
    rc = kernel_copyout((intptr_t)g_mp4sc, snap, 0x1000);
    if (rc != 0) {
        say("MBX snapshot1 rc=%d errno=%d\n", rc, errno);
        goto out;
    }
    uint64_t state_slot = 0, flags_slot = 0;
    for (uint32_t off = 4; off < 0x1000; off += 4) {
        uint32_t flags = 0;
        memcpy(&flags, snap + off, 4);
        if ((flags & 0xffffU) != 0x212U) continue;
        const uint32_t dist[2] = {4, 8};
        for (int i = 0; i < 2; i++) {
            if (off < dist[i]) continue;
            uint32_t st = 0;
            memcpy(&st, snap + off - dist[i], 4);
            uint32_t ph = (st & 0xffffU) & ~0x10U;
            if (rep_valid && ((st & 0xffffU) != rep_state)) continue;
            if (!rep_valid && ph != 3U && ph != 7U && ph != 0xfU) continue;
            state_slot = g_mp4sc + off - dist[i];
            flags_slot = g_mp4sc + off;
            say("MBX snapshot1 state_off=0x%x state=0x%08x flags_off=0x%x flags=0x%08x dist=%u\n",
                off - dist[i], st, off, flags, dist[i]);
            break;
        }
        if (state_slot) break;
    }

    uint32_t finish[2] = {8, 0};
    errno = 0;
    rc = ioctl(fd, IOCTL_FINISH, finish);
    say("MBX FINISH rc=%d errno=%d\n", rc, errno);
    started = 0;
    if (rc < 0 || !state_slot || !flags_slot) {
        say("MBX state/flags not found\n");
        goto out;
    }

    memset(snap, 0, 0x1000);
    errno = 0;
    rc = kernel_copyout((intptr_t)g_mp4sc, snap, 0x1000);
    if (rc != 0) {
        say("MBX snapshot2 rc=%d errno=%d\n", rc, errno);
        goto out;
    }
    uint64_t state_off = state_slot - g_mp4sc;
    uint64_t buffer_slot = 0;
    for (size_t i = 0; i < sizeof(g_layouts) / sizeof(g_layouts[0]); i++) {
        if (state_off != g_layouts[i].state) continue;
        uint64_t value = 0;
        memcpy(&value, snap + g_layouts[i].buffer, 8);
        if ((value >> 40) == 0xffffffULL && (value & 0xfffffULL) == 0) {
            buffer_slot = g_mp4sc + g_layouts[i].buffer;
            say("MBX buffer layout=%zu off=0x%x\n", i, g_layouts[i].buffer);
            break;
        }
    }
    if (!buffer_slot) {
        uint64_t first = (flags_slot - g_mp4sc) / 8;
        for (uint64_t i = first; i < 0x1000 / 8; i++) {
            uint64_t value = 0;
            memcpy(&value, snap + i * 8, 8);
            if ((value >> 40) == 0xffffffULL && (value & 0xfffffULL) == 0) {
                buffer_slot = g_mp4sc + i * 8;
                say("MBX buffer scan off=0x%llx\n", (unsigned long long)(i * 8));
                break;
            }
        }
    }
    if (!buffer_slot || buffer_slot < g_mp4sc + 16) {
        say("MBX buffer slot not found\n");
        goto out;
    }
    uint64_t buffer = 0, iommu = 0, raw_size = 0;
    if (kread64(buffer_slot, &buffer) != 0 ||
        (buffer >> 40) != 0xffffffULL || (buffer & 0xfffffULL) != 0 ||
        kread64(buffer_slot - 8, &iommu) != 0 ||
        kread64(buffer_slot - 16, &raw_size) != 0) {
        say("MBX slot values invalid\n");
        goto out;
    }
    g_state_addr = state_slot;
    g_flags_addr = flags_slot;
    g_buffer_slot = buffer_slot;
    g_iommu_slot = buffer_slot - 8;
    g_size_slot = buffer_slot - 16;
    g_initialized = 1;
    say("MBX ready buffer_slot=0x%llx buffer=0x%llx iommu=0x%llx size=0x%llx\n",
        (unsigned long long)buffer_slot, (unsigned long long)buffer,
        (unsigned long long)iommu, (unsigned long long)raw_size);
    result = 0;
out:
    if (started && fd >= 0) {
        uint32_t fin[2] = {8, 0};
        (void)ioctl(fd, IOCTL_FINISH, fin);
    }
    if (kq >= 0) close(kq);
    if (fd >= 0) close(fd);
    free(snap);
    swap_auth(auth0);
    return result;
}

static void init_outer(struct deci5s_cmd_hdr *h, uint32_t total, uint32_t count) {
    memset(h, 0, sizeof(*h));
    h->header.magic = DECI5S_MAGIC;
    h->header.self_size = sizeof(struct deci5s_hdr);
    h->header.packet_size = total;
    h->header.src = DECI5S_SRC_KERNEL;
    h->header.dst = DECI5S_DST_MP4;
    h->header.protocol_id = DECI5S_PROTO_SDBGP;
    h->dcmp = DECI5S_DCMP;
    h->code = total - sizeof(struct deci5s_hdr);
    h->num_commands = count;
}

static int send_packet(struct deci5s_cmd_hdr *hdr, uint32_t packet_len,
                       struct sdbgp_packet_result *resp) {
    uint64_t auth0 = swap_auth(SYSCORE_AUTH_ID);
    int result = -1, fd = -1, kq = -1;
    const char *stage = "open";
    if (resp) memset(resp, 0, sizeof(*resp));
    if (open_pair(&fd, &kq) != 0) goto out;
    stage = "kwrite state/flags";
    if (kwrite32(g_state_addr, ~0x10U) != 0 ||
        kwrite32(g_flags_addr, 0x210U) != 0) goto out;
    stage = "read slots";
    uint64_t buffer = 0, iommu = 0, raw_size = 0;
    if (kread64(g_buffer_slot, &buffer) != 0 || !buffer ||
        (buffer >> 40) != 0xffffffULL || (buffer & 0xfffffULL) != 0 ||
        kread64(g_iommu_slot, &iommu) != 0 ||
        kread64(g_size_slot, &raw_size) != 0 ||
        raw_size > 0xffffffffULL || raw_size < packet_len) goto out;
    uint32_t request = 0;
    if (kread32(g_mp4sc + 0x160, &request) != 0) goto out;
    request++;
    uint32_t command = (MP4_COREDUMP_CMD & 0xfffff000U) | (request & 0xffU);
    hdr->header.timestamp = sceKernelReadTsc();
    hdr->sequence_no = request;
    stage = "copyin packet";
    if (kernel_copyin(hdr, (intptr_t)buffer, packet_len) != 0) goto out;
    uint32_t buf_size = (uint32_t)raw_size;
    stage = "program aperture";
    if (kwrite32(g_zcn_bar2 + 0xf7000, (uint32_t)(iommu >> 32)) != 0 ||
        kwrite32(g_zcn_bar2 + 0xf8000, (uint32_t)iommu) != 0 ||
        kwrite32(g_zcn_bar2 + 0xf9000, buf_size) != 0) goto out;
    stage = "publish";
    if (kwrite32(g_mp4sc + 0x160, request) != 0 ||
        kwrite32(g_mp4sc + 0x164, command) != 0) goto out;
    stage = "trigger";
    if (kwrite32(g_zcn_bar2 + 0xf6000, command) != 0) goto out;
    stage = "wait";
    struct kevent ev;
    memset(&ev, 0, sizeof(ev));
    errno = 0;
    int n = wait_event(kq, &ev, 15000);
    if (n <= 0 || (ev.flags & EV_ERROR)) {
        say("TX #%u request=%u cmd=0x%08x stage=%s n=%d errno=%d evflags=0x%x\n",
            g_tx + 1U, request, command, stage, n, errno, (unsigned)ev.flags);
        goto out;
    }
    result = 0;
out:
    if (fd >= 0) {
        uint32_t finish[2] = {8, 0};
        int frc = ioctl(fd, IOCTL_FINISH, finish);
        if (frc < 0 && result == 0) {
            say("TX FINISH failed errno=%d\n", errno);
            result = -3;
        }
    }
    if (kq >= 0) close(kq);
    if (fd >= 0) close(fd);
    swap_auth(auth0);
    g_tx++;
    if (result == 0 && resp) {
        resp->buffer = buffer;
        resp->buffer_size = buf_size;
        resp->sequence_no = request;
        resp->response_offset = packet_len;
    }
    if (result != 0 && stage) {
        /* open_pair failures are logged inside; stage names the rest */
        if (fd >= 0 || kq >= 0) say("TX #%u failed at %s result=%d\n", g_tx, stage, result);
    }
    return result;
}

static int locate_response(const uint8_t *raw, size_t raw_size, size_t off,
                           uint32_t seq, uint32_t count,
                           size_t *cmd_off_out, size_t *end_out) {
    if (off > raw_size || raw_size - off < sizeof(struct deci5s_cmd_hdr))
        return -1;
    struct deci5s_cmd_hdr outer;
    memcpy(&outer, raw + off, sizeof(outer));
    if (outer.header.magic != DECI5S_MAGIC ||
        outer.header.self_size != sizeof(struct deci5s_hdr) ||
        outer.header.src != DECI5S_DST_MP4 ||
        outer.header.dst != DECI5S_SRC_KERNEL ||
        outer.header.protocol_id != DECI5S_PROTO_SDBGP ||
        outer.header.packet_size < sizeof(struct deci5s_cmd_hdr) ||
        outer.header.packet_size > raw_size - off ||
        outer.dcmp != DECI5S_DCMP ||
        outer.code != outer.header.packet_size - sizeof(struct deci5s_hdr) ||
        outer.sequence_no != seq || outer.packet_no != 0 ||
        outer.attr != 1 || outer.num_commands != count)
        return -1;
    size_t end = off + outer.header.packet_size;
    size_t co = off + sizeof(outer);
    uint32_t seen = 0;
    for (uint32_t i = 0; i < count; i++) {
        struct sdbgp_command c;
        if (co + sizeof(c) > end) return -1;
        memcpy(&c, raw + co, sizeof(c));
        if (c.self_size < sizeof(c) || c.total_size < c.self_size ||
            c.total_size > end - co || c.command_no >= count ||
            (seen & (1U << c.command_no)))
            return -1;
        seen |= 1U << c.command_no;
        co += c.total_size;
    }
    if (co != end || seen != ((1U << count) - 1U)) return -1;
    *cmd_off_out = off + sizeof(outer);
    *end_out = end;
    return 0;
}

static int find_cmd(const uint8_t *raw, size_t co, size_t end, uint32_t count,
                    uint32_t want_no, uint32_t want_type,
                    size_t *off_out, struct sdbgp_command *out) {
    for (uint32_t i = 0; i < count && co + sizeof(*out) <= end; i++) {
        struct sdbgp_command c;
        memcpy(&c, raw + co, sizeof(c));
        if (c.total_size < sizeof(c) || c.total_size > end - co) return -1;
        if (c.command_no == want_no) {
            if (c.type != want_type) return -1;
            *off_out = co;
            *out = c;
            return 0;
        }
        co += c.total_size;
    }
    return -1;
}

static void dump_resp_diag(const char *tag, const uint8_t *raw, size_t scan,
                           const struct sdbgp_packet_result *r) {
    size_t off = r->response_offset;
    say("%s DIAG off=0x%zx scan=0x%zx seq=0x%x bufsize=0x%x\n", tag, off, scan,
        r->sequence_no, r->buffer_size);
    if (off + sizeof(struct deci5s_cmd_hdr) <= scan) {
        struct deci5s_cmd_hdr o;
        memcpy(&o, raw + off, sizeof(o));
        say("%s OUTER magic=0x%x self=0x%x packet=0x%x src=0x%x dst=0x%x proto=0x%x dcmp=0x%x code=0x%x seq=0x%x pktno=0x%x attr=0x%x ncmd=%u\n",
            tag, o.header.magic, o.header.self_size, o.header.packet_size,
            o.header.src, o.header.dst, o.header.protocol_id, o.dcmp, o.code,
            o.sequence_no, o.packet_no, o.attr, o.num_commands);
        size_t co = off + sizeof(o);
        if (co + sizeof(struct sdbgp_command) <= scan) {
            struct sdbgp_command c;
            memcpy(&c, raw + co, sizeof(c));
            say("%s CMD self=0x%x total=0x%x type=0x%08x flags=0x%x cmdno=%u pktno=%u\n",
                tag, c.self_size, c.total_size, c.type, c.flags, c.command_no,
                c.packet_no);
            size_t ro = co + c.self_size;
            if (c.self_size >= sizeof(c) && ro + sizeof(struct sdbgp_read_result) <= scan) {
                struct sdbgp_read_result r2;
                memcpy(&r2, raw + ro, sizeof(r2));
                say("%s RES self=0x%x access=0x%08x addr=0x%llx req=0x%llx xfer=0x%llx status=0x%x\n",
                    tag, r2.self_size, r2.access_and_type,
                    (unsigned long long)r2.addr, (unsigned long long)r2.requested,
                    (unsigned long long)r2.transferred, r2.status);
            }
        }
    }
    if (off < scan) {
        size_t n = scan - off;
        if (n > 0x180) n = 0x180;
        say_hex(tag, raw + off, n);
    }
}

static uint32_t access_size(uint64_t addr, uint32_t len) {
    uint32_t c = (uint32_t)addr | len;
    if (c & 1U) return 1;
    if (c & 2U) return 3;
    if (c & 4U) return 4;
    if (c & 8U) return 5;
    return 6;
}

static int get_conf(char *rel, size_t rel_size) {
    struct {
        struct deci5s_cmd_hdr h;
        struct { uint32_t self, total, type, pad[4], args; } cmd;
    } pkt;
    memset(&pkt, 0, sizeof(pkt));
    init_outer(&pkt.h, sizeof(pkt), 1);
    pkt.cmd.self = sizeof(pkt.cmd);
    pkt.cmd.total = sizeof(pkt.cmd);
    pkt.cmd.type = SDBGP_GET_CONF;
    struct sdbgp_packet_result resp;
    if (send_packet(&pkt.h, sizeof(pkt), &resp) != 0) {
        say("GETCONF send failed\n");
        return -1;
    }
    size_t scan = resp.buffer_size > SCAN_CAP ? SCAN_CAP : resp.buffer_size;
    uint8_t *raw = calloc(1, scan);
    if (!raw) return -1;
    if (kernel_copyout((intptr_t)resp.buffer, raw, scan) != 0) {
        say("GETCONF copyout failed\n");
        free(raw);
        return -1;
    }
    size_t co = 0, end = 0;
    struct sdbgp_command c;
    if (locate_response(raw, scan, resp.response_offset, resp.sequence_no, 1,
                        &co, &end) != 0 ||
        find_cmd(raw, co, end, 1, 0, SDBGP_RES_GET_CONF, &co, &c) != 0) {
        say("GETCONF envelope invalid (see diag)\n");
        dump_resp_diag("GETCONF", raw, scan, &resp);
        free(raw);
        return -1;
    }
    size_t tb = co + c.self_size, te = co + c.total_size;
    if (te > scan || tb > te) {
        say("GETCONF bad text bounds\n");
        free(raw);
        return -1;
    }
    say("GETCONF ok scan=0x%zx text_off=0x%zx text_len=0x%zx\n", scan, tb, te - tb);
    say_hex("GETCONF", raw + tb, te - tb);
    const char marker[] = "releases/";
    size_t m = tb;
    while (m + sizeof(marker) - 1U <= te &&
           memcmp(raw + m, marker, sizeof(marker) - 1U) != 0)
        m++;
    if (m + sizeof(marker) - 1U > te) {
        say("GETCONF no releases/ marker\n");
        free(raw);
        return -1;
    }
    size_t sb = m, se = m + sizeof(marker) - 1U;
    while (sb > tb && raw[sb - 1] >= 0x20 && raw[sb - 1] <= 0x7e) sb--;
    while (se < te && raw[se] >= 0x20 && raw[se] <= 0x7e) se++;
    size_t n = se - sb;
    if (n >= rel_size) n = rel_size - 1;
    memcpy(rel, raw + sb, n);
    rel[n] = 0;
    free(raw);
    return 0;
}

static uint32_t parse_release(const char *s) {
    const char *r = strstr(s, "releases/");
    unsigned maj = 0, min = 0;
    if (!r || sscanf(r + 9, "%u.%u", &maj, &min) != 2 || maj > 99 || min > 99)
        return 0;
    return ((maj / 10) << 28) | ((maj % 10) << 24) |
           ((min / 10) << 20) | ((min % 10) << 16);
}

/* Returns 0 on valid response, -1 on send/copy error, -2 on invalid response. */
static int read_mem(uint64_t addr, void *dst, uint32_t size, int quiet_ok) {
    struct {
        struct deci5s_cmd_hdr h;
        struct { uint32_t self, total, type, pad[4], args; } cmd;
        struct deci5s_mem_arg arg;
    } pkt;
    if (!g_initialized || !dst || size == 0) return -1;
    memset(&pkt, 0, sizeof(pkt));
    init_outer(&pkt.h, sizeof(pkt), 1);
    pkt.cmd.self = sizeof(pkt.cmd);
    pkt.cmd.total = sizeof(pkt.cmd) + sizeof(pkt.arg);
    pkt.cmd.type = SDBGP_READ_MEMORY;
    pkt.cmd.args = 1;
    pkt.arg.self_size = sizeof(pkt.arg);
    pkt.arg.access_size = access_size(addr, size);
    pkt.arg.mem_type = MEM_TYPE_PA_TO_EL3;
    pkt.arg.addr = addr;
    pkt.arg.size = size;

    struct sdbgp_packet_result resp;
    if (send_packet(&pkt.h, sizeof(pkt), &resp) != 0) {
        say("READ 0x%llx len=0x%x send failed\n", (unsigned long long)addr, size);
        return -1;
    }
    size_t scan = resp.buffer_size > SCAN_CAP ? SCAN_CAP : resp.buffer_size;
    uint8_t *raw = calloc(1, scan);
    if (!raw) return -1;
    if (kernel_copyout((intptr_t)resp.buffer, raw, scan) != 0) {
        say("READ 0x%llx len=0x%x copyout failed\n", (unsigned long long)addr, size);
        free(raw);
        return -1;
    }
    size_t co = 0, end = 0;
    struct sdbgp_command c;
    int ok = locate_response(raw, scan, resp.response_offset, resp.sequence_no, 1,
                             &co, &end) == 0 &&
             find_cmd(raw, co, end, 1, 0, SDBGP_RES_READ, &co, &c) == 0;
    struct sdbgp_read_result r;
    memset(&r, 0, sizeof(r));
    if (ok) {
        size_t ro = co + c.self_size;
        if (ro + sizeof(r) > co + c.total_size) ok = 0;
        else memcpy(&r, raw + ro, sizeof(r));
    }
    uint32_t want_acc = access_size(addr, size) | (MEM_TYPE_PA_TO_EL3 << 8);
    if (ok && (r.self_size != sizeof(r) || r.status != 0 ||
               r.access_and_type != want_acc || r.addr != addr ||
               r.requested != size || r.transferred != size)) ok = 0;
    if (ok) {
        size_t ro = co + c.self_size + sizeof(r);
        if (size > co + c.total_size - ro) ok = 0;
        else memcpy(dst, raw + ro, size);
    }
    if (!ok) {
        say("READ 0x%llx len=0x%x INVALID want_acc=0x%x res_access=0x%08x res_self=0x%x res_addr=0x%llx req=0x%llx xfer=0x%llx status=0x%08x\n",
            (unsigned long long)addr, size, want_acc, r.access_and_type,
            r.self_size, (unsigned long long)r.addr,
            (unsigned long long)r.requested,
            (unsigned long long)r.transferred, r.status);
        if (quiet_ok < 2) dump_resp_diag("READ", raw, scan, &resp);
        free(raw);
        return -2;
    }
    free(raw);
    if (!quiet_ok)
        say("READ 0x%llx len=0x%x OK access=0x%x status=0\n",
            (unsigned long long)addr, size, want_acc);
    return 0;
}

static char g_page_line[8300];

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    g_fd = listen_host(DUMP_PORT);
    if (g_fd < 0) return 1;

    say("a53mbx v1 read-only probe\n");
    say("pid=%d fw=0x%08x authid=0x%llx bus_data_devices=0x%llx\n",
        (int)getpid(), kernel_get_fw_version(),
        (unsigned long long)kernel_get_ucred_authid(getpid()),
        (unsigned long long)KERNEL_ADDRESS_BUS_DATA_DEVICES);

    int rc = 0;
    if (find_mp4_device() != 0 || initialize_mailbox() != 0) {
        say("MBX INIT FAILED\n");
        rc = 2;
        goto done;
    }

    char rel[160];
    memset(rel, 0, sizeof(rel));
    if (get_conf(rel, sizeof(rel)) == 0) {
        say("A53_RELEASE \"%s\" code=0x%08x\n", rel, parse_release(rel));
    } else {
        say("GET_CONF FAILED\n");
    }

    uint8_t buf[GAP_PAGE];
    int ctl_ok = 0;
    memset(buf, 0, sizeof(buf));
    if (read_mem(CTL_IO_SRAM, buf, 64, 0) == 0) {
        ctl_ok++;
        say_hex("CTL_IO", buf, 64);
    } else {
        say("CTL_IO 0x%llx FAILED\n", (unsigned long long)CTL_IO_SRAM);
    }
    memset(buf, 0, sizeof(buf));
    if (read_mem(CTL_LAYOUT, buf, LAYOUT_SNAPSHOT, 1) == 0) {
        uint32_t segs = 0, io_idx = 0, dev_idx = 0;
        memcpy(&segs, buf + 0x0c, 4);
        memcpy(&io_idx, buf + 0x54, 4);
        memcpy(&dev_idx, buf + 0x74, 4);
        ctl_ok++;
        say("LAYOUT ok segments=%u io_index=%u dev_index=%u\n", segs, io_idx,
            dev_idx);
        for (uint32_t i = 0; i < 32U && i < segs; i++) {
            const uint8_t *r = buf + 0x148 + (size_t)i * 0x50;
            uint32_t id = 0, fl = 0;
            uint64_t g6 = 0, g6sz = 0, sram = 0, sramsz = 0, mapped = 0,
                     mapped_sz = 0;
            memcpy(&id, r + 0x00, 4);
            memcpy(&fl, r + 0x04, 4);
            memcpy(&g6, r + 0x08, 8);
            memcpy(&g6sz, r + 0x10, 8);
            memcpy(&sram, r + 0x18, 8);
            memcpy(&sramsz, r + 0x20, 8);
            memcpy(&mapped, r + 0x30, 8);
            memcpy(&mapped_sz, r + 0x40, 8);
            say("LAYOUT rec[%u] id=%u flags=0x%x g6=0x%llx g6sz=0x%llx sram=0x%llx sramsz=0x%llx mapped=0x%llx mapedsz=0x%llx\n",
                i, id, fl, (unsigned long long)g6, (unsigned long long)g6sz,
                (unsigned long long)sram, (unsigned long long)sramsz,
                (unsigned long long)mapped, (unsigned long long)mapped_sz);
        }
        say_hex("LAYOUT_HDR", buf, 0x148);
    } else {
        say("CTL_LAYOUT 0x%llx FAILED\n", (unsigned long long)CTL_LAYOUT);
    }
    memset(buf, 0, sizeof(buf));
    if (read_mem(CTL_DEV_G6, buf, 64, 0) == 0) {
        ctl_ok++;
        say_hex("CTL_DEV", buf, 64);
    } else {
        say("CTL_DEV 0x%llx FAILED\n", (unsigned long long)CTL_DEV_G6);
    }
    say("POS CTRL done ok=%d of 3\n", ctl_ok);
    if (ctl_ok == 0) {
        say("ALL POS CTRLS FAILED - stop before gap\n");
        rc = 3;
        goto done;
    }

    /* v3: map which PA ranges the A53 EL3 view accepts (single 8-B probes). */
    static const uint64_t scan[] = {
        0x00000000ULL, 0x00020000ULL, 0x00027ff8ULL, 0x00028000ULL,
        0x0005dff8ULL, 0x0005e000ULL, 0x00060000ULL, 0x00080000ULL,
        0x00100000ULL, 0x00400000ULL, 0x01000000ULL, 0x04000000ULL,
        0x04e28000ULL, 0x50000000ULL, 0x50800000ULL, 0x50c00000ULL,
        0x50e00000ULL, 0x51000000ULL, 0x51400000ULL,
        0x51800000ULL, 0x51a00000ULL, 0x51c00000ULL, 0x54000000ULL,
        0x58000000ULL, 0x60000000ULL, 0x63fff000ULL, 0x64000000ULL,
        0x64001000ULL, 0x64400000ULL, 0x647ff000ULL, 0x64800000ULL,
        0x6482c000ULL, 0x06400000ULL, 0x06418000ULL, 0x06419000ULL,
        0x06420000ULL, 0x06460000ULL, 0x06800000ULL, 0x07000000ULL,
        0x08000000ULL, 0x80000000ULL, 0x88000000ULL, 0x887f0000ULL,
        0x90000000ULL, 0xa0000000ULL, 0xc0000000ULL, 0x100000000ULL,
    };
    uint64_t scan_ok = 0;
    for (size_t i = 0; i < sizeof(scan) / sizeof(scan[0]); i++) {
        uint64_t val = 0;
        int sr = read_mem(scan[i], &val, 8, 2);
        if (sr == 0) {
            scan_ok++;
            say("SCAN 0x%llx OK data=0x%016llx\n", (unsigned long long)scan[i],
                (unsigned long long)val);
        } else {
            say("SCAN 0x%llx FAIL rc=%d\n", (unsigned long long)scan[i], sr);
        }
    }
    say("SCAN DONE ok=%llu of %zu\n", (unsigned long long)scan_ok,
        sizeof(scan) / sizeof(scan[0]));

    memset(buf, 0, sizeof(buf));
    int pr = read_mem(GAP_START, buf, 16, 0);
    if (pr != 0) {
        say("GAP PROBE 0x%llx FAILED rc=%d - stop\n", (unsigned long long)GAP_START, pr);
        rc = 4;
        goto done;
    }
    say_hex("GAPPROBE", buf, 16);

    uint64_t ok_pages = 0, fail_pages = 0;
    for (uint64_t pa = GAP_START; pa < GAP_END; pa += GAP_PAGE) {
        if (((pa - GAP_START) / GAP_PAGE) % 64U == 0)
            say("PROGRESS pa=0x%llx ok=%llu fail=%llu\n",
                (unsigned long long)pa, (unsigned long long)ok_pages,
                (unsigned long long)fail_pages);
        memset(buf, 0, sizeof(buf));
        int r = read_mem(pa, buf, GAP_PAGE, 1);
        if (r != 0) {
            fail_pages++;
            say("GAPFAIL pa=0x%llx rc=%d ok=%llu fail=%llu\n",
                (unsigned long long)pa, r, (unsigned long long)ok_pages,
                (unsigned long long)fail_pages);
            break;
        }
        int n = snprintf(g_page_line, sizeof(g_page_line), "PAGE 0x%016llx ",
                         (unsigned long long)pa);
        static const char hexd[] = "0123456789abcdef";
        for (size_t i = 0; i < GAP_PAGE; i++) {
            g_page_line[n++] = hexd[buf[i] >> 4];
            g_page_line[n++] = hexd[buf[i] & 15];
        }
        g_page_line[n++] = '\n';
        if (send_all(g_fd, g_page_line, (size_t)n) != 0) {
            say("SEND FAILED at pa=0x%llx\n", (unsigned long long)pa);
            rc = 5;
            goto done;
        }
        ok_pages++;
    }
    say("GAP DONE ok=%llu fail=%llu\n", (unsigned long long)ok_pages,
        (unsigned long long)fail_pages);
    rc = fail_pages ? 6 : 0;
done:
    say("END rc=%d\n", rc);
    close(g_fd);
    return 0;
}
