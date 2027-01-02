# PS5 14.22 HV Dump Research Repository

**Status:** Active Research - HV-GAGGED Port in Progress  
**Target:** PS5 Firmware 14.22 (Baikal SB 0x8202)  
**Console:** PS5-483 @ 192.168.2.71 (iSH/iPhone only)  
**Last Updated:** 2027-01-02

---

## 🎯 Project Goal

Port **HV-GAGGED** (Hypervisor Reborn) from 14.10 to **14.22** by discovering all required kernel offsets and structures, then building a working exploit chain:

```
sysent[699] Overflow → ROP Chain → VMMCALL Leaf 0x0A → Leaf 0x2B (UNMAP) → HV Disable/Reborn
```

---

## 📊 Current Status Dashboard

| Component | Status | Details |
|-----------|--------|---------|
| **Kernel R/W** | ✅ **Working** | krw_read v29, 16K vmspace dump, 25 unique kernel pointers tested |
| **sysent/nosys** | ✅ **Complete** | Base: `0xffffffffcd3d0a50`, Stride: `0x20`, nosys: **Index 699** |
| **sysentvec** | ✅ **Decoded** | `p_sysent` → sysentvec → sv_table at +0x08, stride 0x30 |
| **Kernel-pmap** | ✅ **Usable** | PID 0 vmspace+0x2E8 works for all processes (hvpre v2) |
| **HV Gap Scan** | ✅ **Done** | Only 2M page at PA 0x64800000 (RW, NX, SLB2 magic) |
| **VFS Walk** | ✅ **Complete** | 22 mounts, 44 vnodes, vnode stride 0x340 |
| **proc offsets** | ✅ **Universal** | PID 0 = PID 95 layout (p_ucred +0x020, p_fd +0x058, p_vmspace +0x0C8) |
| **Stack Canary** | ❌ **Missing** | Need offset in thread/proc struct |
| **VMMCALL Entry** | ❌ **Missing** | sysent index or MSR C0000080h |
| **ROP Gadgets** | ❌ **Missing** | pop rdi/rsi/rdx/rax, syscall, vmcall in .text |

---

## 🏗️ Repository Structure

```
hvdump2-repo/
├── Payloads (Source)
│   ├── ps5_krw_read.c          # v29: sysentvec raw + sysent table at sv_table (stride 0x30)
│   ├── ps5_hvpre.c             # HV preflight v2: DMAP/PML4/CR3 walk, HV gap scan
│   ├── ps5_a53t1.c             # A53 T1 capture: this boot's KVA list
│   ├── ps5_a53p1-a53p9.c       # A53 page dumps (T1-referenced, 1 page/run)
│   ├── ps5_krw_read.c          # v29: sysentvec raw dump + sysent table at sv_table
│   └── ps5_kvadump2_v2.c       # KVA dumper v2
│
├── Payloads (Built ELFs)
│   ├── krw_read.elf            # Latest: v29 (sysentvec + sysent at sv_table)
│   ├── hvpre.elf               # HV preflight
│   ├── a53t1.elf               # A53 T1 capture
│   ├── a53p1-a53p9.elf         # A53 page dumps
│   ├── hvpre.elf               # HV preflight
│   └── *.elf                   # Various test payloads
│
├── Runner & Bridge
│   ├── pup_scan_out/ps5_1422_ish.py    # iSH runner (whitelist, hash-verified)
│   ├── kk-download-server.js           # Download bridge (files.scopeps.online)
│   └── build_krw_read.sh               # Build script
│
├── Documentation
│   ├── README.md                 # This file
│   ├── TEST_REPORTS/             # All test results
│   ├── PAYLOAD_SPECS/            # Payload specifications
│   └── OFFSETS_14.22.md          # All confirmed offsets
│
└── Vault (NEURAL_MAP)
    └── NM-Findings.md            # Append-only research log (596KB+)
```

---

## 🔬 Test Reports Summary

All test reports in `TEST_REPORTS/` (auto-generated from payload outputs):

| Report | Payload | Key Finding |
|--------|---------|-------------|
| `sysentvec_dump.txt` | v29 | sv_table at +0x08, stride 0x30, nosys at 699 |
| `sysent_full.txt` | v27 | 1024 entries, stride 0x20, nosys at 699 |
| `sysent_walk.txt` | v26 | allproc walk → PID 0 → sysent dump |
| `hvpre_v2.txt` | hvpre v2 | DMAP/PML4/CR3 walk, HV gap scan |
| `vfs_walk.txt` | v20 | 22 mounts, 44 vnodes, vnode stride 0x340 |
| `pid0_proc.txt` | v12 | Kernel proc offsets, shared ucred/vmspace |
| `pid95_vmspace.txt` | v7 | User vmspace dump (pml4u=0 at +0x2E8) |
| `pid0_find_ucred.txt` | v14 | 84 candidates, no ucred in proc |
| `pid0_ucred.txt` | v13 | ucred at +0x020 = string table |
| `pmap_comprehensive.txt` | v23 | 7 candidates, all pml4u=0 |
| `pmap_16k.txt` | v24 | 16K dump, 25 candidates, all invalid |
| `pid95_usermap.txt` | v7 | User page table walk (pml4u=0) |
| `krw_read.txt` | v1 | secflags dump (168 non-zero) |
| `krw_read2.txt` | v1 | Duplicate run |
| `krw_read3.txt` | v2 | HV gap page (2994 non-zero, SLB2 magic) |
| `krw_read4.txt` | v3 | 13 samples across 2M page (only first/last non-zero) |
| `allproc.txt` | v4 | 85 processes, kernel vs user vmspace |
| `pid0_proc.txt` | v12 | PID 0 proc offsets, shared kernel vmspace |
| `pid0_ucred.txt` | v13 | ucred = string table (not real ucred) |
| `rootvnode_walk.txt` | v11 | vnode offsets wrong |
| `rootvnode_dump.txt` | v15 | vnode stride 0x340, string anchors |
| `mount_walk.txt` | v17 | 22 mounts, mnt_stat/mnt_opt offsets wrong |
| `mount_dump.txt` | v16 | Mount embeds vnode header, mnt_next/mnt_root OK |
| `mount_dump2.txt` | v18 | Mount structure analysis |
| `mount_multi.txt` | v19 | 3 mounts compared, mnt_stat=+0x1F0, mnt_opt=+0x2A0/2A8 |
| `hvpre.txt` | v1 | hvpre v1 panic after "hvpre v1" |
| `hvpre2.txt` | v2 | hvpre v2 success (DMAP/CR3/PML4 walk) |
| `a53t1.txt` | a53t1 | T1 KVA list (10 pointers) |
| `a53p1-p4.txt` | a53p1-4 | T1-referenced pages (mostly zero) |
| `a53p5.txt` | a53p5 | PANIC at 0xffffff80a28ea000 |

---

## 📐 Confirmed Offsets (14.22)

### Kernel Base Addresses (This Boot)
```
KERNEL_TEXT_BASE = 0xffffffffcb8d0000
KERNEL_DATA_BASE = 0xffffffffcc5b0000  (TEXT + 0xCE0000)
KERNEL_ADDRESS_ALLPROC = DATA + 0x28D9EA0
KERNEL_ADDRESS_ROOTVNODE = DATA + 0x315B510
KERNEL_ADDRESS_SECURITY_FLAGS = DATA + 0xDA4064
KERNEL_ADDRESS_DMAP_BASE = 0xffffc7b700000000 (runtime derived)
```

### Proc Structure (Universal - PID 0 = PID 95)
| Field | Offset | Notes |
|-------|--------|-------|
| p_list.le_next | +0x008 | |
| p_list.le_prev | +0x010 | |
| **p_ucred** | **+0x020** | **SHARED kernel ucred** |
| p_fd | +0x058 | |
| p_vmspace | +0x0C8 | User vmspace |
| p_pptr | +0x0D0 | Parent proc |
| p_thread | +0x0E0 | First thread |
| p_comm | +0x5E4 | "kernel" / "payload.elf" |
| **p_sysent** | **+0xA08** | **Points to sysentvec** |
| p_vmspace (kernel) | +0x200 | **Shared kernel vmspace** |

### sysentvec Structure (at `proc+0xA08`)
| Offset | Field | Value |
|--------|-------|-------|
| +0x000 | sv_maxsys | |
| +0x008 | **sv_table** | **Pointer to sysent array** |
| +0x010 | sv_size | 1024 |
| +0x018 | sv_mask | 0x3FF |
| ... | ... | ... |

### sysent Table (at sv_table)
| Field | Offset | Size |
|-------|--------|------|
| sy_narg | +0x00 | 2 |
| sy_flags | +0x02 | 2 |
| sy_call | +0x08 | 8 |
| sy_munge | +0x10 | 8 |
| sy_return | +0x18 | 4 |
| sy_pad | +0x1C | 4 |
| extra1 | +0x20 | 8 |
| extra2 | +0x28 | 8 |
| **Stride** | | **0x30 (48 bytes)** |

### Mount Structure (embedded vnode header + mount fields)
| Field | Offset | Notes |
|-------|--------|-------|
| mnt_next | +0x020 | Next mount |
| mnt_root | +0x038 | Root vnode |
| mnt_vnodelist | +0x1F8 | Vnode list head |
| mnt_stat | +0x1F0 | statfs pointer |
| mnt_opt | +0x2A0 / +0x2A8 | Options string pointer |

### Vnode Structure (stride 0x340)
| Field | Offset | Notes |
|-------|--------|-------|
| v_op | +0x000 | vnops pointer |
| v_freelist | +0x008 | |
| v_data | +0x010 | fs-specific |
| v_vfsp | +0x020 | Mount pointer |
| v_type | +0x080 | 1=VREG, 2=VDIR, etc. |
| v_flag | +0x070/0x088/0x090 | Lock flags |
| v_next | +0x0B8 | mntvnodes list |

---

## 🔐 HV-GAGGED Port Status (14.10 → 14.22)

### 14.10 Known Values (from HV-GAGGED)
| Component | 14.10 Value | 14.22 Status |
|-----------|-------------|--------------|
| sysent Base | ? | `0xffffffffcd3d0a50` ✅ |
| Stride | 0x20 | 0x20 ✅ |
| nosys Index | 699 | 699 ✅ |
| nosys Handler | ? | `0xfffffff01800000` ✅ |
| Canary Offset | ? | **MISSING** |
| VMMCALL sysent | ? | **MISSING** |
| pop rdi gadget | ? | **MISSING** |
| pop rsi gadget | ? | **MISSING** |
| pop rdx gadget | ? | **MISSING** |
| pop rax gadget | ? | **MISSING** |
| syscall gadget | ? | **MISSING** |
| vmcall gadget | ? | **MISSING** |
| VMMCALL Leaf 0x0A | Works | **TEST NEEDED** |
| Leaf 0x2B (UNMAP) | Target | **TARGET** |

---

## 🚀 Next Actions (Priority Order)

### 1. **Complete Missing Offsets** (v28/v30)
- [ ] **Stack Canary Offset** - Scan thread/stack for canary pattern
- [ ] **VMMCALL Entry** - Scan sysent or MSR C0000080h
- [ ] **ROP Gadgets** - Scan kernel text for pop rdi/rsi/rdx/rax, syscall, vmcall

### 2. **Build Exploit Chain** (v29)
- sysent[699] overflow → ROP chain → VMMCALL 0x0A → Leaf 0x2B (UNMAP)

### 3. **Test on 14.22 Retail**
- Verify Leaf 0x0A accepted (like 14.10)
- Test Leaf 0x2B (UNMAP) with NPT parameters

---

## 🏃 Quick Start

### Prerequisites
- PS5 14.22 on 192.168.2.71
- ElNino + elfldr running (port 9021)
- iSH on same WiFi

### Run Latest Payload
```bash
cd ~
curl -sS -o ps5_1422_ish.py https://files.scopeps.online/dl-8f2c1a97e4/ps5_1422_ish.py
curl -sS -o krw_read.elf https://files.scopeps.online/dl-8f2c1a97e4/krw_read.elf
sha256sum ps5_1422_ish.py krw_read.elf
# Verify: 6481 B + 99656 B
python3 ps5_1422_ish.py krw_read.elf output.txt
```

### Build from Source
```bash
cd hvdump2-repo
./build_krw_read.sh  # Builds latest krw_read.elf
```

---

## 📝 Vault / Neural Map

All findings appended to `NEURAL_MAP/NM-Findings.md` (append-only, 596KB+):
- Dated entries (Nachtrag 1-71)
- Every run documented (success/failure)
- Offset discoveries with boot-specific values
- Kernel panic analyses
- Cross-boot confirmations

---

## 🔗 Links

- **Download Bridge:** `https://files.scopeps.online/dl-8f2c1a97e4/`
- **Bridge Status:** `https://files.scopeps.online/status`
- **iSH Runner:** `pup_scan_out/ps5_1422_ish.py`
- **Build Script:** `build_krw_read.sh`

---

## ⚠️ Safety Rules

1. **One page read per payload** - STEP line before each read
2. **Stop on panic/abnormal result** - Analyze last STEP line
3. **Never run payloads** until console confirmed in normal Home + elfldr
4. **Never hardcode addresses** - Use allproc walk, runtime derivation
5. **Kernel-pmap for User-Prozesse** - PID 0 pmap works for all

---

*Last Updated: 2027-01-02 | Next: v28 Canary/VMMCALL/Gadget Finder*