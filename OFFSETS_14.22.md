# PS5 14.22 Confirmed Offsets

**Last Updated:** 2027-01-02  
**Boot:** Latest (TEXT=0xffffffffcb8d0000, DATA=0xffffffffcc5b0000)  
**Source:** All confirmed via live console testing (PS5-483 @ 192.168.2.71)

---

## 📐 Kernel Base Addresses (This Boot)

| Symbol | Address | Formula |
|--------|---------|---------|
| `KERNEL_TEXT_BASE` | `0xffffffffcb8d0000` | `DATA - 0xCE0000` |
| `KERNEL_DATA_BASE` | `0xffffffffcc5b0000` | `TEXT + 0xCE0000` |
| `KERNEL_ADDRESS_ALLPROC` | `0xffffffffcee89ea0` | `DATA + 0x28D9EA0` |
| `KERNEL_ADDRESS_ROOTVNODE` | `0xffffffffcfd0b510` | `DATA + 0x315B510` |
| `KERNEL_ADDRESS_SECURITY_FLAGS` | `0xffffffffcd354064` | `DATA + 0xDA4064` |
| `KERNEL_ADDRESS_DMAP_BASE` | `0xffffc7b700000000` | Runtime derived (PML4U - CR3) |

---

## 🏗️ Proc Structure (Universal - PID 0 = PID 95)

| Field | Offset | Notes |
|-------|--------|-------|
| `p_list.le_next` | `+0x008` | List next |
| `p_list.le_prev` | `+0x010` | List prev |
| **`p_ucred`** | **`+0x020`** | **SHARED kernel ucred** (`0xffffffff856bb54d`) |
| `p_fd` | `+0x058` | File descriptor table |
| `p_vmspace` | `+0x0C8` | Process vmspace |
| `p_pptr` | `+0x0D0` | Parent process |
| `p_thread` | `+0x0E0` | Thread list |
| `p_comm` | `+0x5E4` | Process name ("kernel" / "payload.elf") |
| **`p_sysent`** | **`+0xA08`** | **Points to `sysentvec`** |
| `p_vmspace` (kernel) | `+0x200` | **Shared kernel vmspace** |

**Verified:** PID 0 and PID 95 have identical proc structure offsets.

---

## 🔗 sysentvec Structure (at `proc+0xA08`)

| Offset | Field | Value / Notes |
|--------|-------|---------------|
| `+0x000` | `sv_maxsys` | Max syscall number |
| `+0x008` | **`sv_table`** | **Pointer to sysent array** ⭐ |
| `+0x010` | `sv_size` | 1024 |
| `+0x018` | `sv_mask` | 0x3FF |
| `+0x020` | `sv_errsize` | |
| `+0x028` | `sv_errtbl` | Error table |

**Verified:** `p_sysent` points to `sysentvec`, `sv_table` at offset `+0x08`.

---

## 📋 sysent Table (at `sv_table`)

| Field | Offset | Size | Notes |
|-------|--------|------|-------|
| `sy_narg` | `+0x00` | 2 | Number of args |
| `sy_flags` | `+0x02` | 2 | Flags |
| `sy_call` | `+0x08` | 8 | Function pointer |
| `sy_munge` | `+0x10` | 8 | Argument munging |
| `sy_return` | `+0x18` | 4 | Return type |
| `sy_pad` | `+0x1C` | 4 | Padding |
| `extra1` | `+0x20` | 8 | Extra field 1 |
| `extra2` | `+0x28` | 8 | Extra field 2 |
| **Stride** | | **0x30 (48 bytes)** | |

**Verified:** `sv_table` at `sysentvec+0x08`, stride **0x30** (48 bytes).

---

## 🔢 sysent Table - Key Entries

| Index | `sy_call` | `narg` | Name / Notes |
|-------|-----------|--------|--------------|
| 0 | 0 | 0 | UNUSED |
| 1 | `0xffffffffcbb2a468` | 1 | exit |
| 2 | `0xffffffffccbb21d9` | 0 | fork |
| 3 | 0 | 0 | read |
| 4 | 0 | 0 | write |
| 5 | `0xffffffffcbb34150` | 0 | open |
| ... | ... | ... | ... |
| 11 | `0xffffffffcbb2a468` | 1 | exit |
| 13 | `0xffffffffcd3d0fb0` | 65213 | read |
| 14 | `0xffffffffccbd20c6` | 34848 | write |
| 16 | `0xffffffffcd3d13b0` | 65212 | openat |
| 17 | `0xffffffffccc84ba6` | 34648 | close |
| ... | ... | ... | ... |
| **24** | **`0x1b58`** | 1 | **nosys CANDIDATE** |
| ... | ... | ... | ... |
| **699** | **`0xfffffff01800000`** | 0 | **NOSYS CONFIRMED** ⭐ |
| ... | ... | ... | ... |

---

## ⚡ Critical sysent Parameters

| Parameter | Value | Notes |
|-----------|-------|-------|
| **sysent Base** | `0xffffffffcd3d0a50` | From `proc+0xA08` (PID 0) |
| **Stride** | **0x20 (32 bytes)** | Confirmed via raw hex dump |
| **nosys Index** | **699** | **Confirmed** (like 14.10) |
| **nosys Handler** | `0xfffffff01800000` | Offset `0xfffffff35250000` |
| **Kernel Base** | `0xffffffffcc5b0000` | From ARGS |
| **Kernel Text** | `0xffffffffcb8d0000` | `DATA - 0xCE0000` |

---

## 🏗️ sysentvec Structure

| Offset | Field | Value |
|--------|-------|-------|
| `+0x00` | `sv_maxsys` | Max syscall |
| `+0x08` | **`sv_table`** | **Pointer to sysent array** ⭐ |
| `+0x10` | `sv_size` | 1024 |
| `+0x18` | `sv_mask` | 0x3FF |
| `+0x20` | `sv_errsize` | |
| `+0x28` | `sv_errtbl` | Error table |

**Verified:** `sv_table` at `sysentvec+0x08`, points to sysent array.

---

## 🗂️ Mount Structure (Embedded vnode + Mount Fields)

| Field | Offset | Notes |
|-------|--------|-------|
| `mnt_next` | `+0x020` | Next mount in list ⭐ |
| `mnt_root` | `+0x038` | Root vnode ⭐ |
| `mnt_vnodelist` | `+0x1F8` | Vnode list head |
| `mnt_stat` | `+0x1F0` | statfs pointer |
| `mnt_opt` | `+0x2A0` / `+0x2A8` | Options string |
| `mnt_next` (alt) | `+0x0B8` | Alternative next |
| `mnt_root` (dup) | `+0x0C0` | Duplicate |

**Verified:** `mnt_next` at `+0x020`, `mnt_root` at `+0x038` (matches rootvnode).

---

## 📁 Vnode Structure (Stride 0x340)

| Field | Offset | Notes |
|-------|--------|-------|
| `v_op` | `+0x000` | vnops pointer ⭐ |
| `v_freelist` | `+0x008` | |
| `v_data` | `+0x010` | fs-specific |
| `v_vfsp` | `+0x020` | Mount pointer ⭐ |
| `v_type` | `+0x080` | 1=VREG, 2=VDIR, etc. |
| `v_flag` | `+0x070/0x088/0x090` | Lock flags |
| `v_next` | `+0x0B8` | mntvnodes list |

**Stride:** `0x340` (832 bytes) - confirmed via vnode_dump.

---

## 🗺️ VFS Walk Results (22 Mounts)

| # | Mount Addr | Root Vnode | fstype | Notes |
|---|------------|------------|--------|-------|
| 0 | `0xffffc7b70281a940` | `0xffffc7b702818960` | (root) | |
| 1 | `0xffffc7b702842760` | `0xffffc7b70281a940` | | |
| 2 | `0xffffc7b702840d20` | `0xffffc7b702842760` | | |
| ... | ... | ... | | |
| 21 | `0xffffc7b74b817660` | `0xffffc7b702c5e580` | | Last |

**Confirmed Offsets:**
- `mnt_next`: `+0x020` ✅
- `mnt_root`: `+0x038` ✅
- `mnt_vnodelist`: `+0x1F8` ✅
- `mnt_next` (alt): `+0x0B8` ✅
- `mnt_root` (dup): `+0x0C0` ✅

---

## 🔐 HV Gap Analysis

| Range | Status | Details |
|-------|--------|---------|
| `0x64000000 - 0x6482C000` | HV Gap | |
| `PA 0x64800000` | **Mapped** | 2M page (RW, NX, PS=1) |
| `PA 0x64800000` | **SLB2 Magic** | `0x0000000332424c53` ("SLB2") |
| `PA 0x64800000` | **Content** | SLB2 container (version 3, 2 entries) |
| `PA 0x64800000` | **Attributes** | RW=1, NX=1, PS=1, US=0 |

**Only mapped page in HV gap:** 2M page at `PA 0x64800000` (RW, NX).

---

## 🔐 Kernel-pmap (PID 0 / Shared)

| Field | Value | Source |
|-------|-------|--------|
| `pid0_proc` | `0xffffffffcee88f18` | allproc walk |
| `pid0_vmspace` | `0xffffffffcee881e0` | `proc+0x200` |
| `pid0_pmap` | `vmspace+0x2E8` | SDK offset ✅ |
| `pml4u` | `0xffffffff86cb7300` | `pmap+0x20` |
| `cr3` | `0x0CCE4000` | `pmap+0x28` |
| `dmap_base` | `0xffffc7b700000000` | `pml4u - cr3` |

**Works for ALL processes** - hvpre v2 proved kernel page table walk works.

---

## 🎯 HV-GAGGED Port - Missing Offsets

| Offset | Status | Priority |
|--------|--------|----------|
| Stack Canary | ❌ Missing | **HIGH** |
| VMMCALL sysent | ❌ Missing | **HIGH** |
| pop rdi gadget | ❌ Missing | **HIGH** |
| pop rsi gadget | ❌ Missing | **HIGH** |
| pop rdx gadget | ❌ Missing | **HIGH** |
| pop rax gadget | ❌ Missing | **HIGH** |
| syscall gadget | ❌ Missing | **HIGH** |
| vmcall gadget | ❌ Missing | **HIGH** |
| Canary Offset | ❌ Missing | **HIGH** |
| VMMCALL sysent | ❌ Missing | **HIGH** |

---

## 📝 Notes

- **Cross-boot verification:** PID 0 proc at `TEXT+0x35B8F18` on both boots (different KASLR)
- **Kernel-pmap works for ALL processes** - hvpre v2 proved it
- **User-proc pmap NULL** at vmspace+0x2E8 (stale SDK offset)
- **hvpre v2 pmap walk** = Kernel pmap (works for all)
- **sysentvec** at `proc+0xA08` → `sv_table` at `+0x08` → sysent array at stride 0x30
- **nosys at 699** confirmed (like 14.10)
- **HV gap** only one mapped page: 2M at PA 0x64800000 (SLB2, RW, NX)

---

*Last Updated: 2027-01-02*  
*Source: Live PS5-483 14.22 testing via iSH + krw_read payloads*