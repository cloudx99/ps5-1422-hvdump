# PS5 14.22 Payload Specifications

**Last Updated:** 2027-01-02

---

## 📦 Payload Registry

| Version | File | SHA-256 | Size | Purpose | Status |
|---------|------|---------|------|---------|--------|
| v29 | krw_read.elf | `7004336c576870898dd35272f0f91399d6a9d5738b84b42f447f935212dc55d8` | 99656 | sysentvec raw + sysent at sv_table (stride 0x30) | ✅ Built |
| v28 | krw_read.elf | `12e147ec3a24b0d2c3990e61f04d761e7bd8c3c9e99fac8db2064950d7019422` | 99656 | Canary/VMMCALL/Gadget Finder | 🔄 Panic |
| v27 | krw_read.elf | `535595901327240974fa0f4335fbd61184018f3a6c1114414c204e9beb3a7424` | 99656 | Complete sysent dump (1024 entries) | ✅ Done |
| v26 | krw_read.elf | `7a8ee78e84512d844b133f9adee530e8597e64ee4784af6b4a2a1f33b28f2979` | 99656 | sysent walk (allproc → PID 0) | ✅ Done |
| v25 | krw_read.elf | `a200101b11eab21eb391547d3920e80060c74e1f17106718f20d9b6947f2607a` | 99656 | sysent dump (hardcoded PID 0) | 🔄 Panic |
| v24 | krw_read.elf | `ff1c83bce798c4c0959b631c9c17a23cceedb75df19310ce226b8a1196653966` | 99656 | 16K vmspace dump + pmap finder | 🔄 Panic |
| v23 | krw_read.elf | `901f9b79ea190847944ac9dd194495ca4551632c3a418c9e6f0cd17aeddf2a2d` | 99656 | Comprehensive pmap finder | ❌ No pmap |
| v22 | krw_read.elf | `fad54e673b9915608f0170c82719215c7a698c528c9b062742fd03a66fd21fb5` | 99656 | HV gap page samples | ✅ Done |
| v21 | krw_read.elf | `dd9278f055088463c15d34f0ba4408463e4890b094dd9f50bc145094974dd4c1` | 99656 | HV preflight v2 | ✅ Done |
| v20 | krw_read.elf | `1d72aeb0cd789dd7f914f98f693392e1dd57568bbd094b80669020ec6074a3f7` | 99656 | VFS walk | ✅ Done |
| v19 | krw_read.elf | `cf4024d3c4281af7328addec9ec0f4be69bcd2b73219bf7ce1508c35f8e9d144` | 99656 | Mount list walk | ✅ Done |
| v18 | krw_read.elf | `834ed1fbc627b5f1d317c8e64d719c0051127d1a0c9e56db7f1392cdad8b5878` | 99656 | Mount dump | ✅ Done |
| v17 | krw_read.elf | `49d0d545c51faa30d0fa06c76df6ba6405e90dcf827f4c67a7e560b689989662` | 99656 | Targeted KRW read | ✅ Done |
| v16 | krw_read.elf | `0365fa48c1be2ff6a36cab492c7870553d713131cf15423df77db95027e4af90` | 99656 | PID 0 ucred dump | ❌ String table |
| v15 | krw_read.elf | `0021e0c15e588105c90bf88da6cf5966beba4be0248264a899fa003c87c25389` | 99656 | PID 0 proc dump | ✅ Done |
| v14 | krw_read.elf | `d2d4aa416a2f9e5744318ac28f5b23c2f88937b44b0ffbe206248e0c20a5` | 99656 | ucred finder | ❌ String table |
| v13 | krw_read.elf | `cf4024d3c4281af7328addec9ec0f4be69bcd2b73219bf7ce1508c35f8e9d144` | 99656 | PID 95 vmspace walk | ❌ pmap=0 |
| v12 | krw_read.elf | `dd9278f055088463c15d34f0ba4408463e4890b094dd9f50bc145094974dd4c1` | 99656 | HV preflight v2 | ✅ Done |
| v11 | krw_read.elf | `b5434818544c1b8ac85a4bd36f633a207fefb568e4da881cdca34f44fe7480e0` | 99656 | HV preflight v1 | 🔄 Panic |

---

## 📋 Payload Specifications

### krw_read v29 (Latest)
- **File:** `ps5_krw_read.c` → `krw_read.elf`
- **SHA-256:** `7004336c576870898dd35272f0f91399d6a9d5738b84b42f447f935212dc55d8`
- **Target:** sysentvec at `0xffffffffcd3d0a50` + sysent table at `sv_table`
- **Phases:**
  1. Raw sysentvec dump (64 bytes) at `0xffffffffcd3d0a50`
  2. Extract `sv_table` from offset +0x08
  3. Full sysent table dump at `sv_table` (1024 × 0x30 = 48KB)
  4. Parse with stride 0x30, find nosys at index 699
- **Output:** Raw sysentvec dump, sv_table, full sysent table with nosys at 699

### krw_read v28 (Canary/VMMCALL/Gadget Finder)
- **File:** `ps5_krw_read.c` → `krw_read.elf`
- **SHA-256:** `12e147ec3a24b0d2c3990e61f04d761e7bd8c3c9e99fac8db2064950d7019422`
- **Phases:**
  1. **Canary Finder:** PID 0 thread struct + stack probe
  2. **VMMCALL Finder:** sysent scan + kernel text scan for `vmcall` (0x0F 0x01 / 0x0F 0xC1)
  3. **Gadget Scanner:** 1MB kernel text scan for ROP gadgets
- **Status:** 🔄 Kernel Panic at CAND[13] (KERNEL_TEXT_BASE)

### krw_read v27 (Complete sysent Dump)
- **SHA-256:** `535595901327240974fa0f4335fbd61184018f3a6c1114414c204e9beb3a7424`
- **Complete sysent table dump:** 1024 entries, stride 0x20
- **Found:** nosys at index 699 (call=0xfffffff01800000)

### krw_read v26 (sysent Walk)
- **SHA-256:** `7a8ee78e84512d844b133f9adee530e8597e64ee4784af6b4a2a1f33b28f2979`
- **Allproc walk** → PID 0 → sysent dump
- **Confirmed:** sysent base, stride 0x20, nosys at index 24 (false positive)

### krw_read v24 (16K vmspace Dump)
- **SHA-256:** `ff1c83bce798c4c0959b631c9c17a23cceedb75df19310ce226b8a1196653966`
- **16K vmspace dump** → 279 kernel pointers → 25 unique candidates
- **Result:** All 14 tested candidates invalid, panic at CAND[13] (KERNEL_TEXT_BASE)

### krw_read v23 (Comprehensive pmap Finder)
- **SHA-256:** `901f9b79ea190847944ac9dd194495ca4551632c3a418c9e6f0cd17aeddf2a2d`
- **Tests 7 candidates** from vmspace dump
- **Result:** All pml4u=0

### krw_read v22 (HV Gap Page Samples)
- **SHA-256:** `fad54e673b9915608f0170c82719215c7a698c528c9b062742fd03a66fd21fb5`
- **13 samples** across 2M page (PA 0x64800000-0x64A00000)
- **Only first and last 4K non-zero**

### krw_read v21 / hvpre v2 (HV Preflight v2)
- **SHA-256:** `dd9278f055088463c15d34f0ba4408463e4890b094dd9f50bc145094974dd4c1`
- **DMAP/PML4/CR3 derivation + PML4 walk + HV gap probes**
- **Success:** DMAP=0xffffc7b700000000, CR3=0xeb1d0000, HV gap scan

### krw_read v20 (VFS Walk)
- **SHA-256:** `1d72aeb0cd789dd7f914f98f693392e1dd57568bbd094b80669020ec6074a3f7`
- **22 mounts, 44 vnodes** - complete VFS walk
- **Offsets working:** mnt_next (+0x020), mnt_root (+0x038), mnt_vnodelist (+0x1F8)
- **Broken:** mnt_stat (+0x1F0), mnt_opt (+0x100) - wrong offsets

### krw_read v19 (Multi-Mount Dump)
- **SHA-256:** `5a823d23bc775b4bb54c88b317d0cb6b1b4cea275fb51756256a8843cb8e9345`
- **3 Mounts dumped** for offset comparison
- **Found:** mnt_stat at +0x1F0, mnt_opt at +0x2A0/+0x2A8

### krw_read v18 (Mount Dump)
- **SHA-256:** `834ed1fbc627b5f1d317c8e64d719c0051127d1a0c9e56db7f1392cdad8b5878`
- **Single mount dump** (4K) for offset discovery

### krw_read v17 (Mount List Walk)
- **SHA-256:** `49d0d545c51faa30d0fa06c76df6ba6405e90dcf827f4c67a7e560b689989662`
- **22 Mounts walked** via mnt_next (+0x020)

### krw_read v16 (PID 0 ucred Dump)
- **SHA-256:** `0365fa48c1be2ff6a36cab492c7870553d713131cf15423df77db95027e4af90`
- **Target:** ucred at `0xffffffff856bb54d`
- **Result:** String table (not ucred)

### krw_read v15 (PID 0 Proc Dump)
- **SHA-256:** `1d72aeb0cd789dd7f914f98f693392e1dd57568bbd094b80669020ec6074a3f7`
- **Target:** PID 0 proc at `0xffffffff879b8f18`
- **Result:** 758 non-zero qwords, all offsets confirmed

### krw_read v14 (ucred Finder)
- **SHA-256:** `d2d4aa416a2f9e5744318ac28f5b23c2f88937b44b0ffbe206248e0c20a5`
- **Scans all proc pointers** for ucred layout
- **Result:** No ucred found in proc pointers

### krw_read v13 (PID 95 vmspace Walk)
- **SHA-256:** `cf4024d3c4281af7328addec9ec0f4be69bcd2b73219bf7ce1508c35f8e9d144`
- **Target:** PID 95 vmspace
- **Result:** pmap=0 at vmspace+0x2E8

### krw_read v12 (PID 0 Proc Dump - Hardcoded)
- **SHA-256:** `98052f6e1c7bdbe717ef9d0d1c10bb3965c2adc46fabd1a0553e12857b2abba4`
- **Target:** Hardcoded PID 0 proc
- **Result:** Panic (wrong KASLR)

### krw_read v12 (hvpre v2)
- **SHA-256:** `dd9278f055088463c15d34f0ba4408463e4890b094dd9f50bc145094974dd4c1`
- **HV preflight v2** - DMAP/PML4/CR3 derivation + PML4 walk
- **Success:** DMAP base derived, PML4 walk complete

### krw_read v11 (hvpre v1)
- **SHA-256:** `b5434818544c1b8ac85a4bd36f633a207fefb568e4da881cdca34f44fe7480e0`
- **HV preflight v1** - panic after "hvpre v1"

---

## 🎮 A53 Payloads

| Payload | SHA-256 | Target | Status |
|---------|---------|--------|--------|
| a53t1.elf | `78c7b9204e6fa2b02bb345e491edb7c22812ab7827ec529a0a3793cd1af6d7cb` | T1 capture | ✅ |
| a53p1.elf | `a5f76df0c57678ab6ca5bbbcba4d351bbf935e6945f7a9287fe74e1b7b7d93a8` | T1+0x148 | ✅ |
| a53p2.elf | `65374cc6c8bf191d02a0b12470c27c47cefb2786d0c658d245157c11bd3360db` | T1+0x000 | ✅ |
| a53p3.elf | `f3a60054dae15b2c665d3cf468fd1b89672487e4b312d52b848c171f1b53e29a` | T1+0xb8 | ✅ |
| a53p4.elf | `1fa9e04b37c0a6fb7885614bf422039a028572a7ae866ce84114e5357ab870ea` | T1+0x1e0 | ✅ |
| a53p5.elf | `47424517ba45da777ba50a8259a2d7308c29bd9b08b0efae4dc8be14ed02efb8` | T1+0x248 | 🔄 Panic |
| a53p6.elf | `c29770ce0026f2b0792f04b5e8b29ae6aaada28d21e923e6b45516ff488e213d` | T1+0x2b0 | 🔄 |
| a53p7.elf | `c629fd6414c4dd04fbbd03415f4caa8358bdd204240ed737895015787b3cc7da` | T1+0x318 | 🔄 |
| a53p8.elf | `5f5a4429f53f67f567893b63cc973fb66c47ab677aa96f8ffa90db0c82a2161b` | T1+0x380 | 🔄 |
| a53p9.elf | `d016aa4c2a7f0e92deffd28d3ab971fd6b700348d1fd421fb928cabcd86bff88` | T1+0x448 | 🔄 |

---

## 🏃 Runner & Bridge

### ps5_1422_ish.py (iSH Runner)
- **SHA-256:** `bec184e11c01f20122e6e638405b23e6cfd0a5e6d7fc412eaf249d7e4b5d19a5`
- **Size:** 6481 bytes
- **Features:**
  - Whitelist by SHA-256
  - TCP_NODELAY
  - Partial output on Ctrl-C
  - Live progress indicator
  - Output filtering (STEP, OK, NZ, FATAL, END, HIT, etc.)

### kk-download-server.js (Bridge)
- **Port:** 8087 (127.0.0.1)
- **Public:** https://files.scopeps.online/dl-8f2c1a97e4/
- **Token:** `dl-8f2c1a97e4`
- **Files served:** All payloads + runner + tools
- **Status endpoint:** `/status` → `{ready:true,...}`

---

## 🔧 Build Script

### build_krw_read.sh
```bash
#!/usr/bin/env bash
set -euo pipefail
SDK=/tmp/ps5sdk
REPO="/mnt/c/Users/Next Level/AppData/Local/Temp/opencode/hvdump2-repo"
if [ -L "$SDK" ] || [ ! -x "$SDK/bin/prospero-clang" ]; then
  rm -rf "$SDK"
  cp -a "/mnt/c/Users/Next Level/AppData/Local/Temp/opencode/ps5sdk-v050/ps5-payload-sdk" "$SDK"
fi
mkdir -p /tmp/krw_read
cp -f "$REPO/ps5_krw_read.c" /tmp/krw_read/ps5_krw_read.c
"$SDK/bin/prospero-clang" -Wall -Wextra -O2 -o /tmp/krw_read/krw_read_raw.elf /tmp/krw_read/ps5_krw_read.c
"$SDK/bin/prospero-strip" -s /tmp/krw_read/krw_read_raw.elf -o /tmp/krw_read/krw_read.elf
sha256sum /tmp/krw_read/krw_read.elf
ls -la /tmp/krw_read/krw_read.elf
cp -f /tmp/krw_read/krw_read.elf "$REPO/krw_read.elf"
```

---

## 📝 Build Process

```bash
# 1. Edit ps5_krw_read.c
# 2. Run build script
./build_krw_read.sh

# 3. Verify hash
sha256sum krw_read.elf

# 3. Update runner whitelist
# Edit ps5_1422_ish.py KNOWN dict with new hash

# 4. Test on PS5
python3 ps5_1422_ish.py krw_read.elf output.txt
```

---

*Last Updated: 2027-01-02*