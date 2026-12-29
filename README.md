# PS5 14.22 Hypervisor Dump & A53-Payload Project

## Overview
This repository contains payloads and tools for dumping the PS5 hypervisor on firmware 14.22, and executing the A53 payload (`titancore-a53.elf`). The core technique uses kernel copyout to read canonical KVA, with various scan payloads of increasing range.

## Current Status (as of 2026-12-29)

### ✅ Completed
- **Kernel-R/W confirmed** via `krw-1422.elf` (patched at file-offset `0x63BA`: `0x23→0x22`)
- **KVA readability confirmed**:
  - `kvaprobe2`: 32/32 Seiten OK (kanonisches KVA `0xffffff80a03da000`)
  - `kvadump2`: 513/513 Seiten OK im 1 MiB+4 MiB Bereich
  - `kvadump2_v2`: 1317/1317 Seiten OK im 16 MiB Bereich
- **Hypervisor scans executed**:
  - `hvscan`/`hvsig`: 5 Signatur-Treffer, alle waren Kopien/Fragmente (12–42% Statustrübereinstimmung)
  - No full 37-Byte `HyLonome`/`HV loader` signature found yet
- **Payloads built and pushed**: `kvaprobe.elf`, `kvaprobe2.elf`, `kvapte.elf`, `kvadump.elf`, `kvadump2.elf`, `kvadump2_v2.elf`, `ptfind.elf`, `curfind.elf`, `hvsig.elf`, `hvscan.elf`, `sigdump.elf`, `segdump.elf`, `ptwalk.elf`, `ptwalk_wide.elf`, `kvascan.elf`, `dmaptest.elf`

### 🔬 Active
- **Erweiterter Scan `kvadump2_v2.elf`**: 16 MiB Range um Center-KVA `0xffffff80a03da000` gescannt
  - Ergebnis: 0 `sig_hits`, 106 `interesting_pages` (nicht-null Daten, keine SVM-Opcodes, kein `HyL` Präfix)
  - HV-Signatur nicht im 16 MiB Bereich gefunden
- **A53-Payload `titancore-a53.elf`**: wartet auf erfolgreichen HV-Dump; SHA-256 `3b7b0989...`
- **Konsole**: wieder online nach Kernel-Panic (IP `192.168.2.66`)

### ❌ Blocked
- **Live-Hypervisor nicht gefunden**: Trotz bestätigter KVA-Lesbarkeit (513/513 OK) wurde die 37-Byte `HyLonome`-Signatur im gescannten Bereich nicht gefunden
- **Range erweitern nötig**: Nächstes Ziel ist Erweitern des Scans oder anderes Center-KVA

## Payload-Übersicht

| Datei | Zweck | Status |
|-------|-------|--------|
| `kvaprobe.elf` | Nicht-kanonischer KVA Probe | Alle 513 Seiten `FAIL` (EFAULT) |
| `kvaprobe2.elf` | Kanonischer KVA Probe | **32/32 Seiten `OK`** – KVA lesbar via `kernel_copyout()` |
| `kvadump.elf` | 1 MiB+4 MiB Scan um Center-KVA | 513/513 Seiten `OK`, 0 `sig_hits` |
| `kvadump2.elf` | Verbessertes 1 MiB+4 MiB Layout | 513/513 Seiten `OK`, 0 `sig_hits` |
| `kvadump2_v2.elf` | **16 MiB Scan** (aktuell) | 1317/1317 Seiten `OK`, 0 `sig_hits`, 106 `interesting_pages` |
| `hvsig.elf` | Scanner für 37-Byte `HyLonome`-Signatur | 5 Treffer, alle fragmentar |
| `hvscan.elf` | Genereller HV-Signatur-Scan | 5 Treffer, keine volle Signatur |
| `ptfind.elf` | Page-Table-Finder | Ergebnis: `0xff80a03da000 → 0x5e7da000` |
| `ptwalk.elf` | Page-Table-Walker | HV-Loch: nur `0x64800000` gefunden |
| `kvapte.elf` | Erweiterter A53-Exploit | Wartet auf HV-Dump |
| `titancore-a53.elf` | Ziel-A53-Payload | SHA-256 `3b7b0989...`, Quelldatei in `Downloads/Telegram Desktop/` |

## Test-Workflow

### Voraussetzungen
1. Konsole `192.168.2.66` muss online sein (elfldr auf TCP `9021` offen)
2. Netzwerkzugriff von PC auf Konsole (alternativ Upload via Telegram/ Bridge)
3. GitHub CLI oder `curl` für Payload-Deployment

### Standard-Testlauf (kvadump2_v2)

```bash
# 1. Neuen Payload laden + prüfen
curl -sS -o kvadump2_v2.elf \
  "https://raw.githubusercontent.com/cloudx99/ps5-1422-hvdump/77710eb/kvadump2_v2.elf"

sha256sum kvadump2_v2.elf  # Soll: 1d6a5ec48b547ebe4f78569a9a2f75e0f9c3335a1ee13243bc9aa3ae15ca64aa

# 2. An Konsole schicken + Ergebnis speichern
nc -w 5 192.168.2.66 9021 < kvadump2_v2.elf &
sleep 2
nc -w 5 192.168.2.66 9997 > kvadump2_v2.txt

# 3. Ergebnis analysieren (siehe unten)
```

### Ergebnis-Analyse

Öffne `kvadump2_v2.txt` und suche nach:

1. **Abschlusszeile:** `ok=<gesamt> fail=<0> sig_hits=<Treffer> interesting=<Seiten>`
   - `sig_hits > 0`: HV-Signatur gefunden – Dump-Building möglich
   - `sig_hits = 0`: Signatur nicht in diesem Range

2. **Seiten-Details (PAGE/EXT Einträge):**
   - `PAGE 0x... OK hex=... sig_off=-1 interesting=1`:
     - `interesting=1`: Daten sind nicht-null (üblich)
     - `interesting=2`: Bytes beginnen mit `0f 01` (SVM-Opcodes: VMRUN/VMLOAD/...)
     - `interesting=3`: Bytes beginnen mit `HyL` (Teil der Signatur)
   - `EXT 0x... OK hex=... sig_off=-1`: Seiten jenseits des Center-Bereichs

3. **Beispiel-Output-Format:**
   ```
   ok=1317 fail=0 sig_hits=0 interesting=106
   PAGE 0xffffff80a01da000 OK hex=3a0000003b0000003b0000003b000000 sig_off=-1 interesting=1
   EXT 0xffffff80a06eb000 OK hex=00000000000000000000000000000000 sig_off=-1
   ```

### Nach erfolgreichem HV-Dump

Wenn `sig_hits > 0` oder interessante Strukturen gefunden wurden:

1. **Exacte KVA-Seite ermitteln** und gezielter Dump bauen (`kvadump` mit präzisem Range)
2. **`titancore-a53.elf` an Konsole schicken:**
   ```bash
   nc -w 5 192.168.2.66 9021 < titancore-a53.elf
   ```
3. **Vault `NM-Findings.md` aktualisieren** mit neuen Ergebnissen (KVA-Lesbarkeit, Dump-Bereiche, gefundene Strukturen)

## Dokumentation jedes Laufs

Jeder Payload-Test muss im Vault `C:\Users\Next Level\tasks\ps5-14.10-research\NEURAL_MAP\NM-Findings.md` unter einem datierten Abschnitt dokumentiert werden:

### Format für Protokolleinträge

```markdown
### 2026-12-29 — kvadump2_v2 Scan

**Scan-Bereich:** 16 MiB (4096 Seiten) um KVA `0xffffff80a03da000`
**Payload-Hash:** `1d6a5ec48b547ebe4f78569a9a2f75e0f9c3335a1ee13243bc9aa3ae15ca64aa`
**Konsole:** `192.168.2.66` (online nach Kernel-Panic-Reset)

**Ergebnis:**
- Gesamtseiten: 1317 (1024 PAGE + 293 EXT)
- `sig_hits`: 0 (37-Byte HV-Signatur nicht gefunden)
- `interesting_pages`: 106 (nicht-null Daten, kein SVM-Muster, kein `HyL` Präfix)
- Alle Seiten `OK`: KVA Lesbarkeit bestätigt

**Deutung:**
- HV-Signatur nicht im 16 MiB Range → Range erweitern oder anderes Center-KVA probieren
- KVA-Lesbarkeit via `kernel_copyout()` gesichert (bereits durch `kvaprobe2` 32/32 OK bestätigt)
- 106 interessante Seiten haben nicht-null Daten, aber keine HV-Signatur-Muster

**Nächster Schritt:** Range auf 32 MiB erweitern oder Center-KVA bei `0xffffff80a01da000` probieren. Falls Konsole down: nach Reboot warten und Test von Schritt 1 wiederholen.
```

### Protokoll-Regeln
- **Jeder Lauf** (auch Fehlschläge) muss eingetragen werden
- **Immer den Hash** des verwendeten Payloads notieren
- **Konsole-Status** (online/offline, Kernel-Panic-Geschichte) dokumentieren
- **Ergebnisse** (`sig_hits`, `interesting_pages`, Seiten-Anteilen) immer exakt aufschreiben
- **Nächste Schritte** klar benennen, wer/wo als nächstes dran ist

## Bau der Payloads

Alle Payloads werden mit `prospero-clang` kompiliert und gestript:

```bash
# WSL-Build-Muster (funktioniert)
wsl.exe bash -c "
  rm -rf /tmp/ps5sdk /tmp/<name>
  cp -a '/mnt/c/Users/Next Level/AppData/Local/Temp/opencode/ps5sdk-v050/ps5-payload-sdk' /tmp/ps5sdk
  mkdir -p /tmp/<name>
  cp '<cfile>' /tmp/<name>/
  /tmp/ps5sdk/bin/prospero-clang -Wall -Wextra -O2 -o /tmp/<name>/<raw>.elf /tmp/<name>/<cfile>
  /tmp/ps5sdk/bin/prospero-strip -s /tmp/<name>/<raw>.elf -o /tmp/<name>/<out>.elf
  cp /tmp/<name>/<out>.elf '<win-dir>/<out>.elf'
  sha256sum /tmp/<name>/<out>.elf
"
```

## Repository-Struktur

- **ELFs/**: Kompilierte Payload-ELF-Dateien
- **Source/**: C-Quelldateien (`ps5_*.c`)
- **README.md**: Diese Datei (laufend aktualisiert)
- **Vault**: `NM-Findings.md` für langfristige Protokollierung

## Standing Preferences (aus CLAUDE.md)

- **Immer Ergebnisse in Vault** `NM-Findings.md` eintragen – nie nur in Chat
- **Keine Tokens/Secrets veröffentlichen**
- **Unbelegte Aussagen als "unbelegt" markieren**
- **Vault Einträge sind datiert** – jeder neue Abschnitt hat ein Datum
- **Konsole 192.168.2.66**: `elfldr` auf TCP `9021` dauerhaft offen
- **PC `10.99.99.46` kann Konsole nicht erreichen** (Ping-Timeout) – alle Konsolenbefehle über iSH/Uploads
- **Ponytail full** aktiv – kleinste komplette Lösung priorisieren