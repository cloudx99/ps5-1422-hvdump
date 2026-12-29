# PS5 14.22 Hypervisor Dump & A53-Payload Project

## Overview
Payloads and tools for dumping the PS5 hypervisor on firmware 14.22 and executing the A53 payload (`titancore-a53.elf`). All payloads use kernel R/W (`kernel_copyout`/`kernel_copyin`) via the elfldr/krw chain on TCP 9021/9997.

## Current Status (2026-12-29)

### ✅ Confirmed
- **Kernel-R/W** via patched `krw-1422.elf` (file-offset `0x63BA`: `0x23→0x22`) — STATUS + SELFTEST PASS on console
- **DMAP works**: `dmap_base = pml4u − cr3` derived at runtime from `proc0 → vmspace + 0x2e8 + 0x20/0x28` (last boot: `0xffffc10f00000000`, cr3 `0x21027000`)
- **Page-table write works**: `kernel_copyin` on PD pages (ptinject: `write_rc=0`, verify identical, 4/4 entries)

### ❌ CPU read paths to the HV region are exhausted (by design)
The live hypervisor hides in **PA `0x64000000–0x64800000`** (8 MB = 4×2M pages — the gap that `vm_phys_segs` deliberately does not manage, between seg4 end and seg5 start). Every kernel/CPU read attempt on this range:

| Path | Attempt | Result |
|------|---------|--------|
| `/dev/dmem0` mmap | `hvtest3.elf` | EACCES (`security_flags=0x03`), pread EOPNOTSUPP |
| KVA `0xffffff80a03da000` | `kvaprobe2` (32/32 OK before), then `kvadump2`, `kvadump2_v2` | Mapping damaged since first dense KVA scan — returns only zeros (`hvpage`: `kva4k nonzero=0` while `dmap4k nonzero=2418`); dense KVA loops caused 4 kernel panics |
| DMAP, no PTEs | `gapscan.elf` | 512× EFAULT — the 4×2M range has **zero** page-table entries (128 blocks all `fail=4`); only SLB2 at `0x64800000–0x6482C000` readable |
| DMAP, injected PTEs | `ptinject.elf` | Injection 4/4 OK (`old=0x0` proves entries never existed; template `PD[0x124]=0x80000000648001e3`), but **first read access = kernel panic** → the HV guards the range at the **Nested Page Table level** and reacts fatally. No graceful EFAULT. |

**Conclusion:** The 8 MB HV region is NPT-protected. Any CPU read from kernel context is fatal, regardless of the virtual address used. (Injected entries die with the boot — no persistent damage; console reboots clean.)

### 🔬 Open paths
1. **GPU-DMA read** via the ElNino/p12fd chain — GPU bypasses CPU translation; whether the HV permits the GPU on this GPA range is unverified. High effort, uncertain outcome.
2. **dmem-ioctl deep-dive** on the decrypted 14.22 kernel (available locally): statically decompile `ioctl__dmem` (`0xffffffff805dac60`) + helpers (`0x805cc730`, `0x805cdd10`, `0x805dba30`, `0x805dc4a0`, `0x805dc550`, `0x805d0130`, `0x805d2e50`, `0x805d39a0`) looking for an HV-permitted physical-read primitive. Pure PC analysis, zero console risk.
3. **Static file as reference**: `hypervisor_14.22.elf` (475,136 B, SHA `78f7223d…`, 1×PT_LOAD RWE base 0, `HyLonome`/`HV loader` strings, full SVM opcode set, `J:/boot/*` debug strings) is already a complete 14.22 HV/HV-loader image — pending the question of what the live dump was needed for versus the `titancore-a53.elf` loading mechanism.

## Test-Run Log (chronological)

| Date | Payload | Run | Result |
|------|---------|-----|--------|
| 2026-12-28 | `krw-1422.elf` | console | STATUS + SELFTEST PASS — kernel R/W confirmed |
| 2026-12-28 | `hvtest3.elf` | console | dmem0/dmem1 open+lseek OK, mmap always EACCES, pread EOPNOTSUPP — dmem path dead |
| 2026-12-28/29 | `hvscan`/`hvsig` | console | 5 signature hits (PA `0x5e7da1bc`, `0x67b4c564`, `0x790b1e00`, `0x434d46380`, `0x436211e20`) — all copies/fragments in kernel-managed segments (12–42% match vs static file), addresses shift between boots |
| 2026-12-28/29 | `sigdump` | console | 7 extracted windows (`dump_00..06_*.bin`) — partial copies, no `J:/boot` strings, no live HV |
| 2026-12-28/29 | `kvaprobe` | console | non-canonical `0xff80a03da000`: all 513 pages FAIL (EFAULT) |
| 2026-12-28/29 | `kvaprobe2` | console | canonical `0xffffff80a03da000`: **32/32 pages OK** — KVA readable (before damage) |
| 2026-12-28/29 | `kvadump2` | console | 513/513 pages OK, 0 sig_hits in 1 MiB+4 MiB — stable before the panics |
| 2026-12-29 | `kvadump2_v2` (dense 16 MiB KVA) | console | **Kernel panic #1** — output truncated to header |
| 2026-12-29 | `kvadump2` (retry) | console | **Kernel panic #2** — header only |
| 2026-12-29 | `kvadump2` (retry 2) | console | **Kernel panic #3** — header only |
| 2026-12-29 | `kvadump2_v2` (sparse fix) | console | **Kernel panic #4** — header only; KVA mapping damaged (all zeros), dense KVA loops identified as panic cause |
| 2026-12-29 | `ps5_singlepage.elf` | console | rejected by elfldr: `Unknown payload format` (no panic) |
| 2026-12-29 | `hvpage` (owner's tool) | console | **panic-free**; proof: `dmap4k nonzero=2418` vs `kva4k nonzero=0`, `diff=2418 first_diff=0x0` — KVA dead, DMAP alive; dmap_base `0xffffc10f00000000`, proc0 `0xffffc11333d419e0`, cr3 `0x20fd2000`, 4K_PA `0x4499da000` |
| 2026-12-29 | `gapscan.elf` (Commit `0dcfaaf`) | console | **panic-free**; `sig=0 svm=0 elf=0 jboot=0 nonzero=158057/8568832 ok_chunks=11 fail_chunks=512`; `0x64000000–0x64800000`: 128 blocks ALL `fail=4` (zero PTEs); `0x64800000–0x6482C000` (SLB2): fully readable — **first scan of the unmanaged gap; live HV located behind missing PTEs** |
| 2026-12-29 | `ptinject.elf` (Commit `4c8be24`) | console | Walk `cr3=0x21027000 → idx4=0x182 idx3=0x3d idx2=0x124`, template `PD[0x124]=0x80000000648001e3`; **injection 4/4 OK** (`old=0x0`, `write_rc=0`, verify identical); **kernel panic #5 on first read** → **NPT-wall proven**: the HV fatally enforces the hidden range at the nested-page-table level |

## Payload Reference

| File | Purpose | Outcome |
|------|---------|---------|
| `gapscan.elf` | DMAP scan of the unmanaged gap `0x64000000–0x6482C000` (sig/SVM/ELF-magic/`J:/`/block stats) | Range `0x64000000–0x64800000` has zero PTEs; SLB2 only readable part |
| `ptinject.elf` | Walk to `PD[0x124]`, inject 4×2M PDEs for the hidden range, probe + scan | Injection works; access = NPT panic — CPU path closed |
| `hvsig.elf` | Exact 37-byte signature scan over all managed segments | 5 hits, all copies/fragments |
| `sigdump.elf` | Signature scan + image dump (`base = hit − 0xC25D`) | 7 partial windows, no live HV |
| `hvscan.elf`, `ptfind.elf`, `ptwalk.elf`, `ptwalk_wide.elf`, `kvascan.elf`, `curfind.elf`, `dmaptest.elf`, `segdump.elf`, `kvaprobe*.elf`, `kvadump*.elf`, `hvdump2.elf` | Earlier probes (KVA/PT/dmem paths) | See run log |
| `titancore-a53.elf` | Target A53 payload (SHA `3b7b0989…`, source `Downloads/Telegram Desktop/`) | Awaiting HV-path resolution |

## Build

WSL + PS5 Payload SDK v0.50 (`prospero-clang -Wall -Wextra -O2` + `prospero-strip -s`), SDK at `AppData/Local/Temp/opencode/ps5sdk-v050/ps5-payload-sdk`.

## Deployment / Test loop

```bash
# iSH (raw URL of the respective commit)
curl -sS -o <payload>.elf "https://raw.githubusercontent.com/cloudx99/ps5-1422-hvdump/<commit>/<payload>.elf"
sha256sum <payload>.elf

nc -w 5 192.168.2.66 9021 < <payload>.elf &
sleep 2
nc -w 5 192.168.2.66 9997 > <payload>.txt

# files land in iOS Files app → On My iPhone → iSH (attachable for analysis)
```

Every run (success or failure) is documented in this README and in the research vault (`NM-Findings.md`, dated sections per run).

## Long-term findings (14.22)

- `vm_phys_segs` (static `0xffffffff8392d9a0` + slide `0x13830000`): SEG0–SEG8 as listed in `ps5_hvsig.c`; the gap `0x64000000–0x6482C000` is deliberately unmanaged — it hosts the live HV (`0x64000000–0x64800000`) and SLB2 (`0x64800000–0x6482C000`, header `SLB2` v3, 2 entries, no SVM/`HyLonome`).
- Static `hypervisor_14.22.elf`: PT_LOAD `p_offset 0x1000`, vaddr 0, `filesz=memsz=0x73000`, RWE, entry 0; `HyLonome: wrong magic\n` at file-offset `0xd25d` (vaddr `0xc25d`) — hence `base = hit − 0xC25D`; SVM VMRUN/VMLOAD/VMSAVE/STGI/CLGI/SKINIT/INVLPGA at multiple offsets; strings `J:/boot/loader.c`, `J:/boot/paging.c`, `J:/boot/boot.c`.
- KVA slide/dmap values change per boot (cr3 `0x20fd2000` → `0x21027000` between boots); nothing may rely on fixed runtime addresses — every payload derives `dmap_base` at runtime.
- Console `192.168.2.66`: `elfldr` on TCP 9021 persistent; payload output TCP 9997; console fully shuts down on kernel panic (reboot required between panics).
