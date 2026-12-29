# PS5 14.22 Hypervisor Dump & A53-Payload Project

Research repo for locating and dumping the live PS5 hypervisor on firmware 14.22, and eventually executing the A53 payload (`titancore-a53.elf`). All payloads use kernel R/W (`kernel_copyout`/`kernel_copyin`) via the elfldr/krw chain on TCP 9021/9997.

> **Research status — not a jailbreak.** Kernel panics occurred repeatedly during testing. Every result below is from a single console; nothing is independently reproduced. Do not run the prebuilt ELFs on your main console.

> **⚠️ Console damage after kernel panic #7 (2026-12-29):** after the `a53kva` run the console **no longer boots normally** — it only comes up in **Safe Mode**, and the PS5 software has to be **reinstalled / reset**. All further payload runs were blocked until the console was restored. **Update (2026-12-29): console restored** — Safe Mode → Reset PS5 (Reinstall System Software) from USB (`PS5/UPDATE/PS5UPDATE.PUP`, 14.10 recovery PUP) succeeded; the console boots normally again. Treat every prebuilt ELF in this repo as capable of damaging the console.

## Current Status (2026-12-29, evening)

### ✅ Confirmed
- **Kernel-R/W** via patched `krw-1422.elf` (file-offset `0x63BA`: `0x23→0x22`) — STATUS + SELFTEST PASS on console
- **DMAP works**: `dmap_base = pml4u − cr3`, derived at runtime from `proc0 → vmspace + 0x2e8 + 0x20/0x28` (per-boot value; last boots: `0xffffc10f…`, `0xffffc160…`)
- **Page-table write works**: `kernel_copyin` on PD pages (ptinject: `write_rc=0`, verify identical, 4/4 entries)
- **ucred manipulation works**: `kernel_set_ucred_caps` (bit62), `kernel_set_ucred_authid` (system-class)
- **HV located**: the live hypervisor sits in **PA `0x64000000–0x64800000`** (8 MB = 4×2M pages, the unmanaged gap between seg4/seg5 in `vm_phys_segs`)
- **A53 subsystem reachable**: `/dev/a53io` + `/dev/a53mmsys` open from a payload; `a53mmsys` status reads `0xffffffff`; the full a53mm/a53io/a53mmsys ioctl surface is decoded
- **Aeolia-region result (corrected)**: the aeoliascan "pattern table" hit at `0x7ed09e30` was a **self-match** — the scan found its own signature/svm arrays in the loaded payload ELFs. `aedump` strings prove the region `0x7a200000–0x7f800000` is ordinary **process RAM** (`manuals.playstation.net` web process + probe markers, `SceLibSsl/SceLibHttp`, `StickerServer`, `ConsoleFeatureFlagChecker`). The A53 firmware does **not** live in main RAM — it is only reachable through the a53 devices (which need an active sc context)

### ❌ CPU read paths to the HV gap are exhausted (by design)
| Path | Attempt | Result |
|------|---------|--------|
| `/dev/dmem0` mmap | `hvtest3.elf` | EACCES (`security_flags=0x03`), pread EOPNOTSUPP |
| KVA `0xffffff80a03da000` | `kvaprobe2` (32/32 OK before), then `kvadump2`, `kvadump2_v2` | Mapping damaged since the first dense KVA scan — returns only zeros (`hvpage`: `kva4k nonzero=0` while `dmap4k nonzero=2418`); dense KVA loops caused 4 kernel panics |
| DMAP, no PTEs | `gapscan.elf` | 512× EFAULT — the 4×2M gap has **zero** page-table entries; only SLB2 at `0x64800000–0x6482C000` readable |
| DMAP, injected PTEs | `ptinject.elf` | Injection 4/4 OK (`old=0x0`, template `PD[0x124]=0x80000000648001e3`), but **first read = kernel panic** → NPT-protected; the HV reacts fatally. No persistent damage (entries die with the boot) |
| Hypercalls | static analysis of `hypervisor_14.22.elf` | No runtime NPT-map interface exists (see below); the 5 hypercalls the kernel never calls (14, 22, 23, 25, 26) are nop/flush/debug, no read primitive |
| dmem ioctls | full decomp of `ioctl__dmem` + 89 dmem functions | dmem is an allocator for kernel-managed memory only — the gap lies in no segment; no arbitrary-PA read |

**Conclusion:** the 8 MB HV region is unreachable from the running kernel/CPU by design. The live dump requires a non-CPU path.

## The A53 route (primary open path)

The south-bridge A53 (Always-On) has **its own page tables and memory view, not behind the x86 NPT**. The kernel drives it through three devices (source: `sys/mp4/x86/kernel/modules/a53mm/a53mm.c`, decoded from the 14.22 decomp corpus):

| Device / ioctl | Capability |
|---|---|
| `/dev/a53mm 0xc038ac06` | **read A53 page tables** (decoded from `a53ctx+0x18/0x20/0x30`) |
| `/dev/a53mm 0xc038ac14` | set A53 mappings (16K-aligned) |
| `/dev/a53mm 0xc030ac03` | direct buffer commands to the A53 with readback |
| `/dev/a53mmsys 0xc010b50b` | read 0x200-byte A53 state struct (`a53mm_debug_get_user_va_mini_wavefront_state`) |
| `/dev/a53mmsys 0xc018b507` | read the A53 memory table (0x28-byte entries from `a53_base+0x850000`) |
| `/dev/a53mmsys 0xc018b508` | mapper VA→PA oracle (game-budget bounds) |
| `/dev/a53mmsys 0xc020b501` | `a53mm_lock/unlock_region_with_pid` — the A53 region protection API |
| Gate | `a53mmsys`: ucred caps0 bit62 (settable via kernel R/W); `a53io`: system-class auth-ID |

**Live findings so far:**
- `a53probe`: caps bit62 set OK (`rc=0`); `/dev/a53io`, `/dev/a53mmsys` open; `/dev/a53mm` EBUSY (held by a system daemon); A53 system state `0xffffffff`; `proc+0xbc = 0x55` (the A53 context key)
- `a53read`: with the state key `-1` all reads return EINVAL — **no active `sc` (system context) exists on the dashboard**; the sc only exists during game-memory/suspend events (`appParam.addressInfo.m_gameBudgetPA_2M`/`m_num2MiBPaPages`)
- `a53scan`: 83 live processes; `0xc018b506` (per-PID read) fails for all — no game running, no sc
- `aeoliascan`: first real scan of the region `0x7A200000–0x7F800000` (86 MB, 5504/5504 chunks OK) → the `0x7ed09e30` hit was a **self-match** (own pattern arrays in loaded payload ELFs); the region is ordinary process RAM, **not** A53 firmware
- `aedump`: strings prove the region: web process (`manuals.playstation.net`, probe markers), `SceLibSsl/SceLibHttp2`, `StickerServer/1.00`, `ConsoleFeatureFlagChecker/1.00` — the A53 firmware lives in southbridge-local memory, reachable only through the a53 devices
- `a53watch`: heartbeat survived the suspend trigger, but after resume port 9021 was alive while the report was 0 KB — the payload process is killed on resume; no userspace payload observes the sc transition
- `a53find` / `a53pid2`: 87 live processes named via `p_comm` (no SceA53 daemon found); `0xc018b506` (`a53mm_priv_area_protect_range`) returns EINVAL/EPERM for every PID × input[1] variant — dead without an active sc
- `a53fd` v5 (panic-free): the `/dev/a53mmsys` file handle exposes the A53 driver state at **`file+0xa8` (`T1`)**: five mapper descriptors (`MapperAdmin`, `MapperFromIo`, `MapperAppHigh`, `MapperAppMid`, `MapperAppLow`) plus `pagetable`, `pagetable_2nd`, `rings` with A53 PAs (`0x50800000…`, `0x68000000`, `0x64dfc000` in the second unmanaged gap) and KVA pointers (`0xffffff80a9ae80xx`, `0xffffff80a9ae9080…b080`, `0xffffff80a8bf0000/8000`)
- `a53kva`: T1 (1 KB) dumped; 10 of those KVA pages confirmed mapped via 16-byte probes and contain PTE-like values (`0xc0000000` / `0xc0010000`); speculative `kva+0x1ffff000` probes returned EFAULT 11× and then **kernel panic #7** — no probing outside confirmed pages. **Aftermath: the console no longer boots normally — Safe Mode only, PS5 software reinstall/reset required (owner report, 2026-12-29).**

**Console restored (2026-12-29):** Safe Mode → Reset PS5 (Reinstall System Software) from USB worked; the console boots normally again. Next: read the A53 page tables through the confirmed mapper KVAs (`a53win.elf`: T1 2 KB + 10 confirmed 4-KB pages, no speculative probes), decode the A53 memory view and check whether it maps the HV gap `0x64000000–0x64800000`; then use that path for the live HV dump and drive `titancore-a53.elf`.

### titancore-a53.elf (identified)
Not ARM code — an **x86-64 userspace PIE** (2,062,896 B, SHA `3b7b0989…`) with libkernel hook sections (`ioctl`, `__sys_netgetiflist`, `sceKernelGetHwSerialNumber`). The ioctl hook patches results of cmd `0x40144401`; obfuscated markers (`PPROPEN/PPRREAD`, `GMEMUNT/GAMEUMT`, `PSYSUSP/PSUSRET/PSPENTR`, `SblPfs`, `nanobug`) indicate a standby/mount-manipulation payload that works through the A53 devices.

## Offline PUP 14.22 analysis (2026-12-29)

Offline analysis of the already console-decrypted 14.22 PUP tree (`pup_extracted.zip`, 44 files; no payload run, no console interaction). Full report: [`pup-analysis/PUP_ANALYSIS.md`](pup-analysis/PUP_ANALYSIS.md); scanner: [`pup-analysis/pup_scan.py`](pup-analysis/pup_scan.py) (stdlib-only, ~14 s, 7308 interesting strings); raw outputs in [`pup-analysis/results/`](pup-analysis/results/).

- **PUP block tables (verified against `pup_tool.c` and all 16 tables):** `32*N` B SHA-256-sized block hashes + optional `8*N` B `{u32 offset; u32 size}` (only when the owner is compressed). `offset[i] == offset[i-1] + (size[i-1] & ~mask)` holds for every table (mask `0xf` = 16-B padding or `0x1ff` = 512-B padding). `size` = padded span | padding; compressed length = span − padding; `size == block_size` ⇒ raw block. Hash-only: `8_for_2` (23 blocks, `2_updatemode.self`) and `16_for_5` (63 blocks, `5_kernel.bin`). **Table hashes are not plain SHA-256** of the decrypted blocks, and identical files (`4_for_12`, `8_for_2`, `2_for_1`, `6_for_22`) have 0/N identical hash entries between Update1 and Update2 → keyed MAC or over ciphertext (**which one is unproven**).
- **`dev/513/515/516/519` are 0 B in the zip** (“Inflate failed for block 0” in `pup1422.log`); only their tables exist (`30_for_515`: 916 blocks / 356.97 MB span; `32_for_516`: 2312 blocks / 827.09 MB; `10_for_519`: 560 blocks of 256 K / 134.43 MB; `28_for_513`: 3 blocks / 1.19 MB).
- **`2_updatemode.self`** (11,776,836 B, identical in both update trees, ELF x86-64 OSABI 9, entry `0x400080`, 6 PHDRs; ph2 = 10.5 MB RW data segment H≈7.9): strings name `PupReader`, `BlsHeader`, `FirstImgReader`, `EncryptService`, `UpcoreHander`, `SceUpdaterCore`, etc. **New A53 lead (proven from code + xrefs):** `FirstImgReader::Open` (0x418f10) reads the "First Image" through **`/dev/a53io`**: `sceKernelGetFirstImageAddr` → `open("/dev/a53io")` → `initBls`/`readImg` → `readDevice` (0x419780) → `ioctl(fd, 0x80186111, {u64 addr; u64 size; u64 buf})`. Kernel side (`ioctl__a53io.c`): `0x80186111` = DRAM read (`vsc_read_dram` equivalent via `FUN_ffffffff805ad310`, then `copyout`), `0x80186112` = DRAM write (`copyin` → `vsc_write_dram`), both gated by 5 predicates on `file+0x140` (return 1 = EPERM without auth). The updater runs with system auth; the payload's `a53read` got EPERM even with authid set (**what else the 5 predicates check: unproven**). Whether the window covers A53 firmware / page tables / the HV gap is **unproven**.
- **EAP blobs (`0x7747331d`)**: kind `0xff0100` = 11_titania.bls (15 entries `C3000005`–`C3000014`, t2/t3.0.100.*, payload 1.29–1.50 MB, H≈8, two signature-prefix groups `582e2420…`/`ad4fc4c2…` tied to flags `0x2000068/0x2000100/0x2000104` and counters 1/2/4); kind `0xff0200` = `14_eap_kbl.bin` / `21_eap_kbl_2.bin` (358,400 B, headers differ in 1166 B, bodies differ → two distinct blobs, **nature unproven**).
- **sec_ldr blobs (`0x027cdbe4`)**: 1024-B header + ~442 KB body H=8.0; fields: magic, hdr size `0x400`, `0xb0`, body size, 32-B digest ≠ SHA-256(body), ASCII `"0123456789abcdef"`, `0x80` @0xf0, 736 B high-entropy block @0x120 (**signature/cert presumed, unproven**). `259/260/262` + `unknown/263.img`; 260 vs 262 differ in header 0x20..0x40 and body.
- **Salina BLS**: `16_emc_salina_c.bls` vs `20_emc_salina_d.bls` identical from payload+0x200 on; only 461 B at file 0x230..0x3ff differ (metadata/signature field, **unproven**). `17_floyd_salina_c.bls`: C0040001/C0040002. `18_usb_pdc_salina_c.bls`: nested SLB2 containers, no code at offset 0.
- **No plaintext secrets** in the PUP: every payload is H≈8.0; EULA text contains only legal URLs (`www.playstation.com`, `doc.dl.playstation.net`, `www.adr.org`, `us.playstation.com`); `12_version_name.xml` = prefix_version 26.07. `5_kernel.bin` remains opaque (second layer, magic `0x98BD6337`).

## Offline chain research (2026-12-29, PC-only)

No payload run, no console interaction. Goal: find a public 14.22 chain that disables the HV or yields a live HV dump. Full notes in the research vault (`NM-Findings.md`, "2026-12-29 (Nachtrag 2)").

- **No public 14.22 HV defeat (web, 29.12.2026):** Byepervisor-Reborn 6.xx–13.60, Byepervisor-Awake 5.00–6.02, byepervisor-reborn-extended 11.40, ps5-hv-bypass-porting ≤12.20; psdevwiki: the STARTUP_MP/NPT bug is patched since 14.00/14.10 (NPT no longer maps HV memory, VMCBs not editable). No repo with a 14.22 HV bypass found.
- **Public 14.22 chains do not touch the HV:** `BreadJS/elnino` (WebKit → userland R/W → kernel R/W → elfldr 9021 → pldmgr; `src/firmware/offsets/14.22.js` and `calibration/14.22.js` are `calibrated:false`, 14.20/14.23-derived — one 14.23 full-chain run is not a 14.22 verification) and `Fenix46/kstuff-ng-14.xx` (FPKG/FSELF via A53 alias-L2/DMA bootstrap; 14.10 verified with stock elfldr, 14.23 retail verified, 14.22 profile only).
- **New: annotated 14.00–14.22 HV + kernel disassembly** — [`pulpito-bc/disasm`](https://github.com/pulpito-bc/disasm): hypervisor 1,159 functions / 21 source modules (`src/svm/{vm,vmcb,hypercall,npt_xo,mapping,iommu}.cpp`, `sys/{paging,page_pool,lock,debug_fs}.cpp`, `src/emul/msr.cpp`, `src/gameos/msr.cpp`, `src/drivers/psp.cpp`, `boot/*`; 1,721 strings) + kernel 110,144 functions / 218 modules, one `.asm` per function with strings/callers/callees. Its `hypervisor.elf` is byte-identical to our static `hypervisor_14.22.elf` (SHA-256 `78f7223d…411bb7`); local `KD_14.22.elf` matches the kernel image geometry (entry `0xffffffff8045a6c0`, 47,651,880 B, 3 PT_LOAD). Function addresses line up with our decoded landmarks (hypercall dispatcher `0x45dd0`).
- **kstuff-ng A53 mailbox path (code-level):** `src/fpkg/a53_transport.c` opens `/dev/mp4/dump` (authid `0x4800000000000007`), drives the MP4 DECI5S coredump mailbox (`g_mp4sc`, trigger `g_zcn_bar2+0xf6000`, found via `KERNEL_ADDRESS_BUS_DATA_DEVICES`), and exposes `read_memory()` = SDBGP `READ_MEMORY` (`0x01040021`) with `MEM_TYPE_PA_TO_EL3 (0x020000)`. `initialize_mailbox()` needs only kernel R/W + device ioctls (`START 0x800c410b`, `ALTER_STATE 0x40184115`, `FINISH 0x8008410f`) — **no A53 alias/PT race** (that is only for writes). `GET_CONF` (`0x01010010`) returns the A53 firmware release string (`releases/x.y`). 14.22 profile addresses (`0x04e28000`, `0x06419000`, `0x04e5…`) are low kernel RAM, not the HV gap.
- **Chain hypothesis (unproven, read-only first):** kernel R/W → `/dev/mp4/dump` mailbox → `GET_CONF` (confirms A53/FW state) → `READ_MEMORY` positive control on a known kernel-RAM PA → `READ_MEMORY` of the HV gap `0x64000000–0x64800000` (8 MB) in 4 KB pages. Open: whether A53 EL3 firmware allows reading the HV gap PA or filters it (and whether a rejected PA is harmless); whether the 14.22 mailbox path works on retail (14.22 is profile-only in kstuff-ng). No payload was built or run.
- **Offline test bed:** `Redomic/PS5-1422-REHOST` boots a genuine 14.22 kernel under QEMU without the Sony HV (62 synthetic patches, hvmodel) — only for payload-logic tests, not an HV substitute.

## Static HV reverse engineering (from `hypervisor_14.22.elf`, 475 KB)

- **Hypercall interface fully decoded** (objdump, no kernel binary needed): main VMEXIT dispatcher (exit code from `[VMCB+0x70]`, jump table `0x4f2b8`); VMMCALL(0x81) → hypercall dispatcher at `0x45dd0`: ID from guest RAX (`[VMCB+0x5f8]`), range 4–46, jump table `0x4f20c` (43 entries), args via `0x44c70(ctx, regno)`
- **`hv_map_memory` = one 3.5 KB function at `0x8060–0x8e40`** (all NPT-entry loops inlined) — called **only by the boot loader cluster** (`J:/boot/loader.c`, 19 callers); **no hypercall reaches it**
- **The gap boundaries (`0x64000000`/`0x64800000`/`0x6482c000`) are not hardcoded** in the HV image — the NPT reservation comes from boot configuration (config page / secondary metadata / S3 persistent data)
- The 5 hypercalls the kernel never calls: 14 (nop), 22 (per-core state clear with a guest-controlled mask), 23 (nop), 25 (calc + flush), 26 (16× per-core loop) — no read primitive; hc12 is fatal-gated (VM kill without a trace-config flag)
- Kernel-side hypercall wrappers: 41 stubs `0xffffffff80e42a30–0xffffffff80e43cb9` (IDs 4–13, 15, 16, 18–21, 27–32, 38–40 trace, 43–46); IOMMU handlers validate all GPU buffer addresses with hard range checks

## Test-Run Log (chronological)

| Date | Payload | Run | Result |
|------|---------|-----|--------|
| 2026-12-28 | `krw-1422.elf` | console | STATUS + SELFTEST PASS — kernel R/W confirmed |
| 2026-12-28 | `hvtest3.elf` | console | dmem0/dmem1 open+lseek OK, mmap always EACCES, pread EOPNOTSUPP — dmem path dead |
| 2026-12-28/29 | `hvscan`/`hvsig` | console | 5 signature hits (PA `0x5e7da1bc`, `0x67b4c564`, `0x790b1e00`, `0x434d46380`, `0x436211e20`) — all copies/fragments in kernel-managed segments (12–42 % match vs static file), addresses shift between boots |
| 2026-12-28/29 | `sigdump` | console | 7 extracted windows (`dump_00..06_*.bin`) — partial copies, no `J:/boot` strings, no live HV |
| 2026-12-28/29 | `kvaprobe` | console | non-canonical `0xff80a03da000`: all 513 pages FAIL (EFAULT) |
| 2026-12-28/29 | `kvaprobe2` | console | canonical `0xffffff80a03da000`: **32/32 pages OK** — KVA readable (before damage) |
| 2026-12-28/29 | `kvadump2` | console | 513/513 pages OK, 0 sig_hits in 1 MiB+4 MiB — stable before the panics |
| 2026-12-29 | `kvadump2_v2` (dense 16 MiB KVA) | console | **Kernel panic #1** — output truncated to header |
| 2026-12-29 | `kvadump2` (retry ×2) | console | **Kernel panics #2/#3** — header only |
| 2026-12-29 | `kvadump2_v2` (sparse fix) | console | **Kernel panic #4** — KVA mapping damaged (all zeros), dense KVA loops identified as panic cause |
| 2026-12-29 | `ps5_singlepage.elf` | console | rejected by elfldr: `Unknown payload format` (no panic) |
| 2026-12-29 | `hvpage` (owner's tool) | console | **panic-free**; proof: `dmap4k nonzero=2418` vs `kva4k nonzero=0` — KVA dead, DMAP alive |
| 2026-12-29 | `gapscan.elf` (`0dcfaaf`) | console | **panic-free**; `0x64000000–0x64800000`: 128 blocks ALL `fail=4` (zero PTEs); SLB2 `0x64800000–0x6482C000` readable — live HV located behind missing PTEs |
| 2026-12-29 | `ptinject.elf` (`4c8be24`) | console | Walk `cr3→PML4→PDPT→PD`, template `PD[0x124]`; **injection 4/4 OK** (`old=0x0`); **kernel panic #5 on first read** → NPT-wall proven |
| 2026-12-29 | `a53probe.elf` (`a0ef552`) | console | **panic-free**; caps bit62 OK, a53io/a53mmsys open, a53mm EBUSY, state `-1`, `proc+0xbc=0x55`; a53io EPERM (auth-gated); `0xc008b509` errno 35 (input must equal state) |
| 2026-12-29 | `a53read.elf` (`1208f40`) | console | **panic-free**; authid set OK; `0xc010b50b`/`0xc018b507`/`0xc018b508` all EINVAL — no active sc-Context (no game/suspend) |
| 2026-12-29 | `a53scan.elf` (`5978536`) | console | **panic-free**; 83 processes; `0xc018b506` fails for all PIDs; state still `-1` |
| 2026-12-29 | `aeoliascan.elf` (`6fa30f1`) | console | **panic-free, 5504/5504 chunks**; "HIT" at `0x7ed09e30` — later identified as a **self-match** (own pattern arrays in loaded payload ELFs); dense banks = process data |
| 2026-12-29 | `aedump.elf` (`e212e43`) | console | **panic-free**; hexdump + strings prove the region is process RAM (`manuals.playstation.net`, `SceLibSsl/SceLibHttp`, `StickerServer`, `ConsoleFeatureFlagChecker`, probe markers) — no A53 firmware in main RAM |
| 2026-12-29 | `a53watch.elf` (`58a9cb1`) | console | **panic-free**; heartbeat through rest mode, after resume port 9021 alive but 0 KB report — payload process killed on resume; suspend watch dead |
| 2026-12-29 | `a53find.elf` (`85b8953`) | console | **panic-free**; 87 procs named (no SceA53 daemon); `0xc018b506` EINVAL/EPERM for all PIDs |
| 2026-12-29 | `a53pid2.elf` (`c359e08`) | console | **panic-free**; `0xc018b506` matrix (input[1] × PIDs) all EINVAL/EPERM — dead without sc |
| 2026-12-29 | `a53fd.elf` v1–v3 (`8c0b172`, `842b98c`, `0ad041e`) | console | **panic-free**; file → 3 target pointers dumped; no `a53` name string in targets |
| 2026-12-29 | `a53fd.elf` v4 (`265c07f`) | console | **kernel panic #6** (header only) — untested SDK address vars / unfiltered pointer chasing |
| 2026-12-29 | `a53fd.elf` v5 (`73a9649`) | console | **panic-free**; `file+0xa8` = A53 driver state `T1` (mapper descriptors, PAs, KVA pointers); T0 cdev cluster, T2 list |
| 2026-12-29 | `a53kva.elf` (`6b74e5a`) | console | **kernel panic #7** during `k12@+1ffff000` probe; T1 1 KB complete, 10 KVA pages probed OK (PTE-like values), `+0x1ffff000` probes EFAULT; **aftermath: console no longer boots normally — Safe Mode, PS5 software reinstall/reset required** |
| 2026-12-29 | console state after panic #7 | — | **no normal boot — Safe Mode only; PS5 software reinstall/reset required (owner report)** |
| 2026-12-29 | console recovery | — | **restored** — Safe Mode → Reset PS5 (Reinstall System Software) from USB (`PS5/UPDATE/PS5UPDATE.PUP`, 14.10 recovery PUP) succeeded; console boots normally again (owner report) |
| 2026-12-29 | `pup_scan.py` + detail scripts | **offline (PC)** | decrypted 14.22 PUP tree (44 files) scanned: 7308 interesting strings; PUP table format verified; updatemode A53 lead (`/dev/a53io` 0x80186111 read / 0x80186112 write, `FirstImgReader`); EAP/sec_ldr/Salina/KBL inventories; see `pup-analysis/PUP_ANALYSIS.md` |
| 2026-12-29 | `a53win.elf` (`b61e616`) | pending | built; dumps T1 2 KB + 10 confirmed 4-KB A53 mapper pages (no speculative probes); run pending (console restored) |
| 2026-12-29 | offline chain research | **offline (PC)** | no public 14.22 HV defeat; ElNino 14.22 `calibrated:false`; `pulpito-bc/disasm` HV+kernel disassembly (`hypervisor.elf` SHA-256 matches ours); kstuff-ng A53 mailbox `READ_MEMORY` (`MEM_TYPE_PA_TO_EL3`) path needs no alias race for reads → chain hypothesis kernel R/W → mailbox → HV gap `0x64000000–0x64800000` (unproven) |
| 2026-12-29 | `ps5_a53mbx.elf` v1 (`209f2440…`) | console 10.99.99.64 | **panic-free**, read-only; console is **14.10.03** (`0x14100003`); MP4 found, mailbox layout 5 OK (buffer `0xffffff809c400000`, iommu `0x70000000`, 2 MB), GET_CONF OK (`cex(1.1.2.01):Oberon-KDE 2026/09/28 02:23 releases/14.10 230171`); READ `0x04e28000` → status `0x20`, xfer 0, stop before gap |
| 2026-12-29 | `ps5_a53mbx.elf` v2 (`990e8212…`) | console 10.99.99.64 | **panic-free**, read-only; CTL `0x00028000` OK (64 B, access `0x2000006`); `0x887F0000` (layout PA), `0x06419000` (dev g6), gap `0x64000000` → status `0x20`; POS CTRL ok 1 of 3 |
| 2026-12-29 | `ps5_a53mbx.elf` v3 (`9a881cb4…`) | console 10.99.99.64 | **panic-free**, read-only; 47-PA scan 8/47 OK (only `0x0`, `0x20000`, `0x27ff8`, `0x28000`, `0x5dff8`, `0x5e000`, `0x60000`, `0x80000`); every PA ≥ `0x100000` (all A53 mapper PAs, gap `0x64000000–0x6482c000`, `0x887F0000`, …) → status `0x20`, xfer 0; GAP PROBE fails rc=-2, END rc=4; 0 PAGE lines |

## A53-EL3 mailbox READ_MEMORY probe (2026-12-29, read-only)

Payload `ps5_a53mbx.c` / `ps5_a53mbx.elf` (132,424 B, SHA-256 `9a881cb4fe7d5564b324789c1b9b88f74f7231224a9c87e92eceb6b7f92a0694`; debug 153,592 B `5bd9da0bb0b86cdffc6c6c73a412b2ce0e2f2b98d1522ea45b6d10aad1d68d37`), runner `run_mbx.py` (elfldr `10.99.99.64:9021`, output `9997`). Chain: `/dev/mp4/dump` → MP4 DECI5S mailbox → `GET_CONF` → SDBGP `READ_MEMORY` with `MEM_TYPE_PA_TO_EL3` (`0x020000`), everything read-only (no write/alias/PT race).

- **Works:** MP4 device lookup, mailbox init (layout 5: state `0x4ec`, flags `0x4f4`, buffer `0x6b8`), GET_CONF release string, and `READ_MEMORY` for low PAs inside the A53 SRAM window (`0x00028000` = `io_sram_base` → real data, e.g. `1b 00 01 00 10 00 01 00 …`). The envelope/result ABI from kstuff-ng's `a53_transport.c` parses correctly (`access_and_type` echoes the request).
- **Rejected:** every PA ≥ `0x100000` returns `status=0x20`, `transferred=0` (envelope valid, `res_self=0x28`), including the HV gap `0x64000000–0x6482c000`, the A53 mapper PAs (`0x50800000…`), `0x887F0000` and `0x06419000`. Run 3 narrowed the accepted window to `[0, <0x100000)`: 8 OK at `0x0/0x20000/0x27ff8/0x28000/0x5dff8/0x5e000/0x60000/0x80000`, 39 fails.
- **Conclusion:** on stock 14.10 the SDBGP `READ_MEMORY(PA_TO_EL3)` handler only serves the A53's own low SRAM/mapped window; it is **not** a generic physical-memory read and cannot reach the HV gap. (kstuff-ng reads `0x887F0000` through the A53 worker code executed inside EL3, not via a userspace `READ_MEMORY`.) Exact upper bound (between `0x80000` and `0x100000`), other `mem_type` values and the exact meaning of status `0x20` are **unproven** (no docs/symbols found).

## Payload Reference

| File | Purpose | Outcome |
|------|---------|---------|
| `aeoliascan.elf` | DMAP scan of the region `0x7a200000–0x7f800000` (86 MB, block stats, sig/svm/elf/jboot) | Hit was a self-match; region = process RAM |
| `aedump.elf` | Hexdump + strings of the hit region | Proves process RAM (web process, StickerServer, FeatureFlagChecker) — no A53 firmware in main RAM |
| `a53probe.elf` | A53 device/ioctl probe with caps bit62 | devices open, state `-1`, no sc |
| `a53read.elf` | A53 state struct / memory table / mapper oracle reads | EINVAL without sc (needs game/suspend) |
| `a53scan.elf` | process list + per-PID A53 read (game-free path) | 83 procs, no per-PID A53 state |
| `a53watch.elf` | suspend/resume trap for the sc context | payload dies on resume; dead end |
| `a53find.elf` | daemon hunt: `p_comm` strings + per-PID `0xc018b506` | 87 procs, no SceA53 daemon |
| `a53pid2.elf` | input matrix for `0xc018b506` | all EINVAL/EPERM without sc |
| `a53fd.elf` | `/dev/a53mmsys` file-handle chain (v1–v5) | v5: T1 driver state found at `file+0xa8` |
| `a53kva.elf` | T1 1 KB + KVA probes | T1 dump OK, 10 KVA pages confirmed mapped; panic #7 on `+0x1ffff000` |
| `a53win.elf` | T1 2 KB + full 4-KB dumps of the 10 confirmed A53 mapper pages | ready — console restored, run pending |
| `ps5_a53mbx.elf` | read-only A53-EL3 mailbox probe (`/dev/mp4/dump` → DECI5S → GET_CONF → `READ_MEMORY` PA_TO_EL3): positive controls + 47-PA scan + gap `0x64000000` probe/dump | run 1–3: mailbox OK, reads only PA `< 0x100000`; gap status `0x20` |
| `gapscan.elf` | DMAP scan of the unmanaged gap `0x64000000–0x6482C000` | gap has zero PTEs; SLB2 only readable part |
| `ptinject.elf` | walk to `PD[0x124]`, inject 4×2M PDEs, probe + scan | injection works; access = NPT panic |
| `hvsig.elf` / `sigdump.elf` | signature scan / image dump over managed segments | copies/fragments only |
| `hvscan`, `ptfind`, `ptwalk`, `ptwalk_wide`, `kvascan`, `curfind`, `dmaptest`, `segdump`, `kvaprobe*`, `kvadump*`, `hvdump2` | earlier probes (KVA/PT/dmem paths) | see run log |
| `titancore-a53.elf` | target A53 userspace payload (x86-64, libkernel hooks) | awaits the A53 route |

## Build

WSL + PS5 Payload SDK v0.50 (`prospero-clang -Wall -Wextra -O2` + `prospero-strip -s`), SDK at `AppData/Local/Temp/opencode/ps5sdk-v050/ps5-payload-sdk`.

## Deployment / Test loop

```bash
# iSH (raw URL of the respective commit)
curl -sS -o <payload>.elf "https://raw.githubusercontent.com/cloudx99/ps5-1422-hvdump/<commit>/<payload>.elf"
sha256sum <payload>.elf

nc -w 5 10.99.99.64 9021 < <payload>.elf &
sleep 2
nc -w 5 10.99.99.64 9997 > <payload>.txt

# files land in iOS Files app -> On My iPhone -> iSH (attachable for analysis)
```

Every run (success or failure) is documented in this README and in the research vault (dated sections per run).

## Long-term findings (14.22)

- `vm_phys_segs` (static `0xffffffff8392d9a0` + slide `0x13830000`): SEG0–SEG8 as listed in `ps5_hvsig.c`; the gap `0x64000000–0x6482C000` is deliberately unmanaged — it hosts the live HV (`0x64000000–0x64800000`) and SLB2 (`0x64800000–0x6482C000`, header `SLB2` v3, 2 entries, no SVM/`HyLonome`)
- Static `hypervisor_14.22.elf`: PT_LOAD `p_offset 0x1000`, vaddr 0, `filesz=memsz=0x73000`, RWE, entry 0; `HyLonome: wrong magic\n` at file-offset `0xd25d` (vaddr `0xc25d`) — hence `base = hit − 0xC25D`; the static file is the loader image only — the live HV's runtime structures (NPT tables, page pool, per-core contexts) live in the gap and are still undumped
- KVA slide/dmap values change per boot (cr3 `0x20fd2000` → `0x21027000` observed); nothing may rely on fixed runtime addresses — every payload derives `dmap_base` at runtime
- Console `10.99.99.64` (as of 2026-12-29; old `192.168.2.66` dead): `elfldr` on TCP 9021 persistent; payload output TCP 9997; console fully shuts down on kernel panic (reboot required between panics); runs on 14.10.03
- 14.22 decomp corpus (Ghidra, 417 files) + 25,150-row function map: available in the research workspace (`details/kernel-decomp`, `findings/kernel-14.22-function-names.tsv`); the decrypted kernel binary itself is not on disk (PUP copy encrypted, entropy 7.997)
