# PS5 14.22 PUP — Offline-Analyse (2026-12-29)

Copyright KernelKatio

Reine Offline-Analyse der bereits auf der Konsole entschlüsselten und entpackten
14.22-PUP (`PS5UPDATE1.PUP` / `PS5UPDATE2.PUP`). Kein Payload-Lauf, keine
Konsolen-Interaktion. Wo etwas nicht belegt ist, steht **unbelegt**.

## Quelle und Lauf

- Hardware-Lauf `pup1422_decrypt_unpack.elf` vom 2026-12-28 19:17 (`pup1422.log`):
  authid `0x4801000000000013`, BLS ok 2 entries, 33 + 11 Segmente verifiziert und
  entschlüsselt, rc=0.
- `pup_extracted.zip` (106 MB) → entpackt nach `pup_analysis\` (44 Dateien).
- Scanner `pup_scan.py` (stdlib-only, ~14 s): 44 Dateien, 7308 interessante Strings.
  Ergebnis in `results/`: `report.md`, `inventory.tsv`, `bls_entries.tsv`,
  `elf_segments.tsv`, `eap_blobs.tsv`, `secldr_blobs.tsv`, `tables.tsv`,
  `zip_entries.tsv`, `strings_interesting.tsv.gz`.
  (Lokal zusätzlich `strings_all.tsv.gz`: 496.480 Roh-Strings aus allen Dateien,
  davon 37.873 aus `2_updatemode.self` und 53.441 aus `5_kernel.bin`.)
- Detail-Auswertungen (Ergebnisse in `results/`): `deep_dive.txt`, `detail2.txt`,
  `table_verify.txt`, `upmode_detail.txt`, `updatemode_strings.txt`,
  `a53io_annot.txt`, `a53io_read_annot.txt`, `flow_annot.txt`, `xref_a53.txt`.

```
python pup_scan.py <entpacktes_pup_verzeichnis> --out results
```

## Inventar (Kurzfassung)

| Datei | Größe (B) | H | Format | Befund |
|---|---|---|---|---|
| `2_updatemode.self` | 11.776.836 | 7,83 | ELF/SELF x86-64 | Updater (Update1 = Update2, sha-gleich); 6 PHDRs |
| `5_kernel.bin` | 32.699.392 | 8,00 | opak (2. Schicht) | Magic `0x98BD6337`, 63 Blöcke (Tabelle `16_for_5` hash-only) |
| `11_titania.bls` | 21.249.024 | 7,99 | BLS2 v3, 15 EAP | `C3000005`–`C3000014`, kind `0xff0100`, je ~1,3–1,5 MB Payload |
| `14_eap_kbl.bin`, `21_eap_kbl_2.bin` | je 358.400 | 7,95 | EAP | kind `0xff0200`, Body 348.160 B; Header 0x10..0x49f verschieden |
| `259/260/262_oberon_sec_ldr_*.bin`, `unknown/263.img` | 443.136 / 443.472 / 443.472 / 442.464 | 8,00 | sec_ldr | Magic `0x027cdbe4`, Header 1024 B, Body 442.112 / 442.448 / 442.448 / 441.440 |
| `16_emc_salina_c.bls` / `20_emc_salina_d.bls` | je 477.696 | 7,99 | BLS3 | `C0000001` (476.416 B) + `C0008001` (64 B); c/d nur in 461 B unterschiedlich |
| `17_floyd_salina_c.bls` | 240.128 | 8,00 | BLS3 | `C0040001` 115.712 B, `C0040002` 123.904 B |
| `18_usb_pdc_salina_c.bls` | 47.616 | 6,50 | BLS3 → verschachtelt | 2× inneres BLS2 (`C0050100` 30.624 / 14.336 B, `C0058100` 12 B) |
| `1_eula.xml` | 2.191.045 | 6,28 | XML | `eula_version="0x01000000"`; 264 URLs / 76 unique, nur Rechts-URLs |
| `22_font.zip` | 10.627.489 | 8,00 | ZIP | `DFHEI5-SONY2022.ttf` 8.393.676 B, `SIE-EmojiStyle-PS5.ttf` 6.701.216 B |
| `12_version_name.xml` | 134 | 4,77 | XML | `<prefix_version>26.07</prefix_version>` |
| `15_bd_firm_info.json` | 424 | 3,80 | JSON | BD_FIRM_501R/0028, 502R/1305, 503R/2305 |
| `4_mbr.bin` | 512 | 0,84 | roh | `SonyInteractiveEntertainmentLLC` @0; Felder 5, `0x20000`, `0x867f2231`, `0x378a6379` |
| `tables/*.img` | 40 … 92.480 | — | PUP-Blocktabellen | 32 B Hash/Block + optional 8 B Block-Info/Block |
| `dev/513,515,516,519*` | **0** | 0 | leer | Extraktion schlug fehl („Inflate failed for block 0“), nur Tabellen vorhanden |

`2_updatemode.self` ist in beiden Update-Bäumen byte-identisch; ebenso `1_eula.xml`,
`12_version_name.xml`, `22_font.zip`. Die zugehörigen Tabellen-Hashes unterscheiden
sich zwischen Update1 und Update2 vollständig (siehe PUP-Tabellen).

## PUP-Tabellen — Format geklärt (belegt)

Abgeglichen mit `pup_tool.c` (`decrypt_segment_blocks`, `extract_segment`) und an
allen 16 Tabellen nachgerechnet (`results/table_verify.txt`, `detail2.txt`):

- `N = ceil(owner_size / block_size)` Blöcke; Blockgröße aus `seg->flags`
  (`1 << (((flags & 0xF000) >> 12) + 12)`), bei uns 524.288 (Ausnahme `10_for_519`:
  262.144).
- **Hash-Teil**: `32 * N` Bytes (32 B pro Block). Kein Klartext-SHA-256: 0 Treffer für
  SHA-256 der entpackten 512-K-Blöcke (bzw. zero-padded). Bei identischen Dateien
  (z. B. `4_for_12.img` = 1 Block `12_version_name.xml`, `8_for_2.img` = 23 Blöcke
  `2_updatemode.self`) sind **alle** Hash-Einträge zwischen Update1 und Update2
  verschieden → keyed MAC oder Hash über den Ciphertext-Block (**unbelegt** welches).
- **Info-Teil** (nur bei komprimierten Ownern, `32*N + 8*N` Bytes): `pup_block_info
  {u32 offset; u32 size}`.
  - `offset` = Byte-Offset relativ zum Segmentanfang, 16-B- bzw. 512-B-aligned.
  - `offset[i] == offset[i-1] + (size[i-1] & ~mask)` gilt für **alle** Tabellen
    ausnahmslos (seq_ok = n-1/n-1; `mask` = `0xf` für 16-B-, `0x1ff` für 512-B-Padding,
    `pup_tool.c`: `mask = (flags2 & 1) ? 0x1ff : 0xf`; Zuordnung aus den Daten).
  - `size` kodiert `(gepolsterte Spanne) | Padding`: Spanne `= size & ~mask`,
    Padding `= size & mask`, komprimierte Länge `= Spanne - Padding`.
    `size == block_size` (Padding 0) ⇒ Block roh/unkomprimiert abgelegt.
  - Rohblöcke: `6_for_22` 19/20, `22_for_11` 25/41, `30_for_515` 176/916,
    `32_for_516` 871/2312, `10_for_519` 410/560.
- **Hash-only** (kein Info-Teil): `8_for_2.img` (23×32 = 736 B, `2_updatemode.self`)
  und `16_for_5.img` (63×32 = 2016 B, `5_kernel.bin`) → Own­er werden roh gespeichert
  (kein zlib), daher keine Info-Tabelle nötig.
- Tabellen der nicht entpackten `dev/`-Images (nur Metadaten):
  `28_for_513` 3 Blöcke (Spanne 1.193.984 B), `30_for_515` 916 Blöcke (356.965.376 B),
  `32_for_516` 2312 Blöcke (827.094.016 B), `10_for_519` 560 Blöcke à 256 K
  (134.431.744 B). `513_wlanbt`, `515_ssd0.system_b`, `516_ssd0.system_ex_b`,
  `519_ssd0.preinst` sind im Zip 0 B (Extraktionsfehler im Hardware-Lauf) — Inhalte
  fehlen offline.

## `2_updatemode.self` (Updater, x86-64)

ELF, OSABI 0x09 (FreeBSD), `e_type 0xfe00`, Entry `0x400080`, 6 PHDRs:

| # | Typ | Flags | Offset | Vaddr | Filesz | MemSz | H | Inhalt |
|---|---|---|---|---|---|---|---|---|
| 0 | PT_LOAD | R X | 0x4000 | 0x400000 | 0x9DC7C | 0x9DC7C | 6,54 | Code (174.738 Instruktionen, 646 KB dekodiert) |
| 1 | PT_LOAD | R | 0xA4000 | 0x4A0000 | 0x93200 | 0x93200 | 5,69 | rodata, Strings |
| 2 | PT_LOAD | RW | 0x138000 | 0x534000 | 0xA03344 | 0xABB530 | 7,91 | Daten (10,5 MB; erste 512 K H 5,65–6,88; 62× PNG-Magic, 163× `78 9c` + 171× `78 da`, 1× JPEG; kein ZIP/gzip/SLB2/ELF) |
| 3 | 0x61000001 | R | 0x1371A0 | 0x5331A0 | 0x60 | 0x60 | 1,57 | — |
| 4 | 0x7 | R | 0x138000 | 0x534000 | 0x10 | 0x46 | 1,67 | — |
| 5 | 0x6474e550 | R | 0x13226C | 0x52E26C | 0x4F34 | 0x4F34 | 5,56 | — |

Strings: 37.873 roh, 2608 unique „texty“ Strings (`results/updatemode_strings.txt`),
992 je Kopie in den Kategorien (`upmode_cats.txt`, lokal). Wichtige Klassen/Funktionen:
`PupReader`, `BlsHeader`, `BlsBuffer`, `UpkgGroupMgr/UpkgGroupMgr`, `SieUpdater`,
`SceUpdaterCore`, `FirstImgReader`, `EncryptService`, `CpWriter`, `PdcWriter`,
`FloydWriter`, `EfcWriter`, `WlanBtWriter`, `NandGroupWriter/NandPkgWriter`,
`SFlashUtil`, `DeciClient`, `BdWriter/BdUpdater`, `UpcoreHander`.

Geräte (unique): `/dev/pup_update0`, `/dev/ssd0`, `/dev/ssd0.system`,
`/dev/ssd0.system_ex`, `/dev/ssd0.system_ex_b`, `/dev/ssd0.system_b`,
`/dev/ssd0.preinst`, `/dev/sflash0s0`, `/dev/sflash0s0x32b`, `/dev/sflash0s0x41b`,
`/dev/a53io`, `/dev/icc_floyd`, `/dev/icc_bddrive`, `/dev/icc_nvs`,
`/dev/icc_indicator`, `/dev/icc_device_power`, `/dev/wlanbt`, `/dev/rng`,
`/dev/usbc`, `/dev/hid`, `/dev/console`, `/dev/dipsw`, `/dev/da0`, `/dev/da0x4`,
`/dev/da0x5`, `/dev/dmem%d`, `/dev/gc`, `/dev/xpt0`, `/dev/geom.ctl`,
`/dev/nsid1.ctl`, `/dev/notification2`, `/dev/iccnvs1`, `/dev/iccnvs4`, `/dev/dce`,
`/dev/cd0`, `/dev/deci/deci5s/big/big_deci`, `/dev/driveauth`.

Pfade/Dateien: `/mnt/update/PS5UPDATE.PUP`, `/update/PS5UPDATE.PUP`,
`/update/PROSPEROUPDATE.PUP`, `/update/update_state.txt`, `/update/updateinfo.json`,
`/update/update_error.json`, `/update/mnt/system`, `/update/priv/bd`, `./mecz`.
PUP-Namen `PS5UPDATE1/2.PUP`, `PROSPEROUPDATE1/2.PUP`.

Prüf-/Fehlermeldungen (Auswahl): `Not NoKeyX PUP File.`,
`BlsHeader::%s Recovery PUP` / `Auto PUP` / `not bls header 0x%x`,
`BlsBuffer::%s wrong magic 0x%x`, `PupReader::%s:%u wrong magic`,
`checkSegmentUpdate failed: 0x%x`, `sceKernelIsGenuineCEX failed: 0x%x`,
`UpcoreHander::%s: VerifySign failed: %#x`, `FirstImgReader::%s ...`,
`[SieUpdater] NandGroupWriter::%s: kernel start = %#x / sec ldr start = %#x /
sec ldr size = %#x`, `[SieUpdater] direct mem: start %#lx size %lu`,
`[SieUpdater] flex mem: size %lu %lx (%.1f GiB)`,
`BlsBuffer::%s wrong offset and size %u %u %lu`.

### A53-Bezug im Updater (neu, belegt aus Code+Xrefs)

- `EncryptService::Initialize` (0x40bf70) öffnet `/dev/pup_update0` (Xref 0x40bfac).
- `UpkgGroupMgr::OpenPupFile` (0x40a36d-Xref) ruft `FirstImgReader::Open`
  (0x418f10):
  1. `sceKernelGetFirstImageAddr(&offset)` (Import 0x467000; Log
     „sceKernelGetFirstImageAddr failed“).
  2. `open("/dev/a53io", 0, 0)` (0x418fbc; Xref-Liste `xref_a53.txt`).
  3. `FirstImgReader::initBls` (0x4190f0) und `FirstImgReader::readImg` (0x419240),
     beide → `readDevice` (0x419780), jeweils mit `use_ioctl = 1`.
  4. `close(fd)`.
- `readDevice(fd, buf, size, offset, use_ioctl, out)`:
  - `use_ioctl != 0`: Stack-Struct `{ u64 offset; u64 size; u64 buf; }` (24 B = `0x18`),
    `ioctl(fd, 0x80186111, &struct)` (0x4197c3); Erfolg → `*out = size`.
  - sonst: `pread(fd, buf, size, offset)`.
- Kernel-Gegenstück `ioctl__a53io` @ `0xffffffff807c4d10` (14.22-Decomp,
  `ioctl__a53io.c`):
  - `0x80186111`: Auth-Gate (5 Prädikate `FUN_ffffffff808117c0/…790/…6e0/…f60/…a50`
    auf `file+0x140`), `malloc(param_3[1])`,
    `FUN_ffffffff805ad310(*param_3, (u32)param_3[1], tmp)`, dann
    `copyout(tmp, param_3[2], param_3[1])`. ⇒ **liest `size` Bytes ab
    A53-Adresse `*param_3` in den User-Puffer `param_3[2]`**.
  - `0x80186112`: Schreibpendant: `copyin(user → tmp)`, dann
    `vsc_write_dram(*param_3, size, tmp)`.
  - Ohne Auth → Rückgabe `1` (EPERM). Weitere Kommandos `0x80046101..105`
    (Telemetrie/Counters/enable ctrlr) sind ebenfalls auth-gated.
- Bedeutung: Der Updater holt sich das **„First Image“ über den A53-DRAM-Lesepfad**
  (`/dev/a53io`). Für den A53-Payload-Pfad heißt das: es gibt im Kernel einen
  Read/Write-Primitiv auf A53-DRAM (`0x80186111`/`0x80186112`), gated durch dieselbe
  System-Auth wie `a53io` (Payload-Lauf `a53read`: authid gesetzt, trotzdem EPERM →
  die 5 Prädikate prüfen mehr als die authid; **unbelegt**, was genau). Ob sich das
  Gate mit Kernel-R/W (z. B. `kernel_set_ucred_authid` + weitere Felder) öffnen lässt
  und ob das „A53-DRAM“-Fenster die A53-Firmware/Pagetables oder die HV-Lücke sieht:
  **unbelegt**.

## EAP-Blobs (`0x7747331d`)

Kopf (belegt): `0x00` Magic `0x7747331d`; `0x04` Kind (`0xff0100` Titania,
`0xff0200` KBL); `0x08` Payload-Größe; `0x0c` Header-Größe `0x2800` (10.240);
`0x10..0x4a0` Crypto-/Signaturblob (0x490 B, H ≈ 7,8); `0x4a0..0x4a8` Null;
`0x4a8` Flags; `0x4ac` Zähler; `0x4b0` Versionsstring (22 Zeichen); `0x4d8` Code
(5 Zeichen). Payload H ≈ 8,0 (verschlüsselt/komprimiert, **unbelegt**).

Titania (`11_titania.bls`, 15 Einträge, kind `0xff0100`, Body 1,29–1,50 MB):

| Name | Version | Code | w4a8 | w4ac | sig0 (16 B) |
|---|---|---|---|---|---|
| C3000005 | `t2.0.100.S.02.0275a000` | 0A80B | 0x2000068 | 1 | `582e2420ecd919908ecd73d7a5e8cba3` |
| C3000006 | `t2.0.100.S.03.0c888000` | 0A80B | 0x2000068 | 1 | `582e2420…` |
| C3000007 | `t2.0.100.T.00.027f0000` | 0A80B | 0x2000068 | 1 | `582e2420…` |
| C3000009 | `t2.0.100.W.00.027f0000` | 0A80B | 0x2000068 | 1 | `582e2420…` |
| C300000A | `t2.0.100.K.00.02568000` | 0AZ04 | 0x2000068 | 1 | `582e2420…` |
| C300000B | `t2.0.100.W.02.02568000` | 0B903 | 0x2000068 | 1 | `582e2420…` |
| C300000C | `t2.0.100.S.04.025cb000` | 30W04 | 0x2000100 | 2 | `582e2420…` |
| C300000D | `t3.0.100.H.02.02940000` | 50P00 | 0x2000104 | 4 | `ad4fc4c25a23b2713db29e54e9ab0193` |
| C300000E | `t3.0.100.S.06.02628000` | 41F06 | 0x2000104 | 4 | `ad4fc4c2…` |
| C300000F | `t3.0.100.K.02.023e0000` | 41F06 | 0x2000104 | 4 | `ad4fc4c2…` |
| C3000010 | `t3.0.100.W.04.023e0000` | 41F06 | 0x2000104 | 4 | `ad4fc4c2…` |
| C3000011 | `t3.0.100.S.08.026a0400` | 41S01 | 0x2000104 | 4 | `ad4fc4c2…` |
| C3000012 | `t3.0.100.K.04.0ca80000` | 50I01 | 0x2000104 | 4 | `ad4fc4c2…` |
| C3000013 | `t3.0.100.S.09.026a0400` | 41Y00 | 0x2000104 | 4 | `ad4fc4c2…` |
| C3000014 | `t3.0.100.K.03.023e0000` | 41Y00 | 0x2000104 | 4 | `ad4fc4c2…` |

- Die 16-B-Präfixe gruppieren sich mit `w4a8`/`w4ac`: `582e2420…` (1×/2×) vs.
  `ad4fc4c2…` (4×) — vermutlich Signatur-/Key-Slots, **unbelegt**.
- KBL (`14_eap_kbl.bin`, `21_eap_kbl_2.bin`, kind `0xff0200`, je 358.400 B):
  Header nur 0x0..0x4a0 belegt (keine Version/Code/Flags); `0x10..0x49f` sind
  zwischen beiden komplett verschieden (1.166 Byte Diff, Body ebenfalls verschieden:
  nur 149 von 348.160 B gleich) — zwei eigenständige KBL-Blobs, **unbelegt** ob
  Schlüsselblob/Signatur.

## sec_ldr-Blobs (`0x027cdbe4`)

Header 1024 B (`0x400`), dann Body. Felder: `0x00` Magic `0x027cdbe4`, `0x04`
Header-Größe `0x400`, `0x08` `0xb0` (176), `0x0c` Body-Größe
(`0x6bf00` = 442.112 / `0x6c050` = 442.448 / `0x6c050` / `0x6bc60` = 441.440),
`0x20..0x40` 32-B-Hash (≠ SHA-256 des Bodys), `0x40..0x52` ASCII `"0123456789abcdef"`,
`0xf0 = 0x80`, `0x11c..0x11e = ff ff ff`, `0x120..0x400` 736 B hochentropisch
(mutmaßlich Signatur/Zertifikat, **unbelegt**), Rest Null. Bodys H = 8,0.
`260` vs. `262`: nur 1994 von 443.472 B gleich (Header `0x20..0x40` und Body
verschieden) → eigenständige Blobs.

## Salina-BLS

- `16_emc_salina_c.bls` / `20_emc_salina_d.bls` (BLS3, je 2 Einträge):
  `C0000001` 476.416 B, Kopf `aa f9 8f d4 | 03 00 55 48 | 00 02 00 00 | 00 43 07 00 |
  00 0c 10 00 | 00 0c 10 00 | ff ad be ef ca fe be be | de af be ef ca fe be be |
  f1..f8 | …`; `C0008001` 64 B (`01 00 00 00 … 1e 00 01 00 …`). c vs. d: 461 Bytes
  Unterschied nur im Payload-Bereich `0x30..0x1ff` (4 Runs), ab Payload `0x200`
  byte-identisch → gleicher Inhalt, unterschiedliches Metadaten-/Signaturfeld
  (**unbelegt** welches).
- `17_floyd_salina_c.bls` (BLS3): Magic `0xef6bab47`, Felder `1`, `0x200`, `0x1c200`
  bzw. `0x1e200` (= Eintragsgröße 115.712 / 123.904), `0x10000`, `1`.
- `18_usb_pdc_salina_c.bls`: äußeres BLS2 mit 2 Einträgen, die jeweils ein inneres
  BLS2 enthalten (`C0050100` 30.624 / 14.336 B, H 6,61 / 6,78; `C0058100` 12 B).
  Nutzdaten sind kein ARM-Code am Offset 0 (A64/Thumb/x64-Decode liefert Unsinn);
  vermutlich Firmware-Container (USB-PD), **unbelegt**.

## Sonstiges

- `1_eula.xml`: 2.191.045 B, `<eula_list><version eula_version="0x01000000"/>`;
  264 URLs / 76 unique; nur Rechts-Domains: `www.playstation.com` (183),
  `doc.dl.playstation.net` (59), `www.adr.org` (18+), `us.playstation.com` (2).
  Keine weiteren URLs in anderen Textdateien.
- `4_mbr.bin`: 512 B, nur `0x00..0x3a` belegt; „SonyInteractiveEntertainmentLLC“ @0.
- Fonts: siehe Inventar.
- Update1 vs. Update2: gemeinsame Dateien identisch (EULA, version_name, font.zip,
  updatemode.self); Update2 enthält zusätzlich `tables/10_for_519.img` und
  `dev/519_ssd0.preinst` (0 B); Update1 enthält `dev/513/515/516` + Tabellen 28/30/32.
  Alle Tabellen-Hashes unterscheiden sich (auch bei gleichem Inhalt) → keyed/über
  Ciphertext.

## Bewertung: Angriffsflächen / Hypothesen

Belegt ist nur das Format/die Datenlage; alles zur Ausnutzbarkeit ist **unbelegt**:

1. **A53-DRAM über `/dev/a53io`** (`0x80186111` lesen, `0x80186112` schreiben via
   `vsc_write_dram`): Der Updater nutzt den Lesepfad mit System-Auth, um das
   „First Image“ zu holen. Der Payload-Kontext bekommt EPERM, selbst mit gesetzter
   authid (a53read-Lauf). Falls das Auth-Gate über Kernel-R/W (ucred-Felder, die die
   5 Prädikate lesen) geöffnet werden kann, wäre das ein direkter A53-DRAM-Zugriff
   ohne `a53mm`/sc-Kontext — Kandidat für die A53-Route, **unbelegt**.
2. **Keine Klartext-Geheimnisse** in der PUP: alle Nutzlasten (Titania, KBL, sec_ldr,
   Salina, Kernel, dev-Images) H ≈ 8,0; Updater-Strings enthalten keine Schlüssel/URLs.
3. **Updater-Integrität**: `VerifySign`, `sceKernelIsGenuineCEX`, `checkSegmentUpdate`,
   Hash-Tabellen und BLS-Header sind die Prüfstellen — eine Manipulation müsste im
   Systemkontext des Updaters greifen (**unbelegt**).
4. **5_kernel.bin**: weiterhin opak (2. Schicht); offline kein Schlüssel.

## Offene Punkte

- Offline nichts Kritisches mehr offen; `strings_all.tsv.gz` (5,4 MB) liegt nur lokal.
- Braucht Konsole: Self-Pager-Entschlüsselung (`pagertab`) für Kernel/sec_ldr/Titania;
  A53-Route (`a53win.elf` nach Rückkehr des Users, iSH-Befehle im README) und
  `titancore-a53.elf`. Bis dahin keine Payload-Läufe.
