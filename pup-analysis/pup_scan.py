#!/usr/bin/env python3
# Copyright KernelKatio
"""pup_scan - offline scanner / analysis API for the extracted PS5 14.22 PUP tree.

Usage: python pup_scan.py <pup_analysis_dir> [--out DIR] [--min-string 6]

API: entropy, find_magics, parse_elf, parse_bls2, parse_eap_blob,
     parse_secldr_blob, parse_pup_table, parse_ttf_names, parse_zip_names,
     extract_strings, good_string, classify_string, analyze_file, scan_tree

Only Python stdlib; no network, no console interaction.
"""
from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import json
import math
import os
import re
import struct
import sys
import zipfile

# PUP uncompressed sizes from the 2026-12-28 hardware run log (owner ID -> bytes);
# used only to infer the block size of tables/*.img, never trusted blindly.
PUP_UNCOMPRESSED = {
    1: 2191045, 2: 11772452, 5: 32699392, 11: 21249024, 12: 134,
    14: 358400, 21: 358400, 22: 10627489, 513: 1433600,
    515: 479789056, 516: 1211760640, 519: 146735104,
}

MAGICS = {
    'ELF': b'\x7fELF', 'SLB2': b'SLB2', 'EAP': b'\x1d\x33\x47\x77',
    'SECLDR': b'\xe4\xdb\x7c\x02', 'KERNEL_LAYER': b'\x37\x63\xbd\x98',
    'PUP/SELF': b'\x54\x14\xf5\xee', 'PS4_SELF': b'\x4f\x15\x3d\x1d',
    'zlib_789c': b'\x78\x9c', 'gzip': b'\x1f\x8b\x08', 'ZIP': b'PK\x03\x04',
}

CATS = [
    ('url', re.compile(r'https?://|ftp://|ws://')),
    ('device', re.compile(r'/dev/')),
    ('path', re.compile(r'(^|[\s(=])(/(mnt|update|data|system|user|app|tmp|proc)/|\./)')),
    ('pup', re.compile(r'PS5UPDATE|PROSPEROUPDATE|PUP\b|pup_update|PupReader|PupReader|Bls\w*|BLS')),
    ('updater', re.compile(r'\[Sce|\[Sie|Updater|UpdateMode|updateinfo')),
    ('error', re.compile(r'error|fail|invalid|wrong|denied|not permitted|overflow|corrupt|too (small|large|short)|short buffer', re.I)),
    ('version', re.compile(r'[A-Za-z]\d+\.\d+\.\d+\.[0-9A-Za-z]+\.[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)?|\b\d+\.\d+\.\d+\b')),
    ('secret', re.compile(r'private key|passwd|password|secret|token|api[_-]?key|BEGIN [A-Z ]+KEY', re.I)),
    ('sce', re.compile(r'Sce[A-Z]|Sony|PlayStation|PS5|sceKernel|sceSbl|sceGnm|scePad')),
]


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = collections.Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def find_magics(data: bytes) -> dict:
    return {name: data.count(sig) for name, sig in MAGICS.items() if data.count(sig)}


def parse_elf(data: bytes) -> dict:
    if len(data) < 64 or data[:4] != b'\x7fELF' or data[4] != 2:
        raise ValueError('not ELF64')
    e = struct.unpack_from('<16sHHIQQQIHHHHHH', data, 0)
    phdrs = []
    for i in range(e[10]):
        off = e[5] + i * e[9]
        if off + 56 > len(data):
            break
        p = struct.unpack_from('<IIQQQQQQ', data, off)
        seg = data[p[2]:p[2] + p[5]]
        phdrs.append({
            'index': i, 'type': p[0], 'flags': p[1], 'offset': p[2], 'vaddr': p[3],
            'filesz': p[5], 'memsz': p[6], 'align': p[7],
            'entropy': round(entropy(seg), 3) if seg else 0.0,
        })
    return {
        'osabi': data[7], 'type': e[1], 'machine': e[2], 'entry': e[4],
        'phoff': e[5], 'phnum': e[10], 'self': e[1] >= 0xFE00, 'phdrs': phdrs,
    }


def parse_eap_blob(data: bytes) -> dict:
    if data[:4] != b'\x1d\x33\x47\x77':
        raise ValueError('not EAP blob')
    kind, body_size, hdr_size = struct.unpack_from('<3I', data, 4)
    header = data[:hdr_size] if 0x100 <= hdr_size <= len(data) else data[:0x2800]
    payload = data[len(header):]
    hstr = [{'offset': m.start(), 'text': m.group().decode('ascii', 'replace')}
            for m in re.finditer(rb'[ -~]{5,}', header)]
    version = re.search(rb'[A-Za-z]\d+\.\d+\.\d+\.[0-9A-Za-z]+\.[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)?', header)
    code = header[0x4d8:0x4e8].split(b'\0')[0]
    return {
        'kind': hex(kind), 'header_size': hdr_size, 'body_size': body_size,
        'size_matches': hdr_size + body_size == len(data),
        'version': version.group().decode('ascii') if version else None,
        'code': code.decode('ascii', 'replace') if len(code) and all(32 <= c < 127 for c in code) else None,
        'header_strings': hstr,
        'payload_entropy': round(entropy(payload), 3) if payload else 0.0,
    }


def parse_secldr_blob(data: bytes) -> dict:
    if data[:4] != b'\xe4\xdb\x7c\x02':
        raise ValueError('not sec_ldr blob')
    magic, hdr_size, sub, body = struct.unpack_from('<4I', data, 0)
    return {
        'magic': hex(magic), 'header_size': hdr_size, 'sub': sub, 'body_size': body,
        'size_matches': hdr_size + body == len(data),
        'hash32': data[0x20:0x40].hex(), 'hex_alphabet': data[0x40:0x52].decode('ascii', 'replace'),
        'flag_f0': data[0xf0],
        'payload_entropy': round(entropy(data[hdr_size:]), 3) if len(data) > hdr_size else 0.0,
    }


def parse_bls2(data: bytes, depth: int = 0, limit: int = 4) -> dict:
    if data[:4] != b'SLB2':
        raise ValueError('not SLB2')
    magic, ver, flags, fcount, bcount = struct.unpack_from('<5I', data, 0)
    out = {'version': ver, 'flags': flags, 'file_count': fcount, 'block_count': bcount, 'entries': []}
    for i in range(min(fcount, 4096)):
        o = 0x20 + i * 0x30
        if o + 0x30 > len(data):
            break
        bo, sz = struct.unpack_from('<II', data, o)
        name = data[o + 16:o + 48].split(b'\0')[0].decode('latin1', 'replace')
        eo = bo * 512
        blob = data[eo:eo + sz] if eo + sz <= len(data) else data[eo:]
        ent = {
            'index': i, 'name': name, 'block_offset': bo, 'offset': eo, 'size': sz,
            'entropy': round(entropy(blob), 3) if blob else 0.0,
            'head16': blob[:16].hex(), 'truncated': eo + sz > len(data),
        }
        if blob[:4] == b'SLB2' and depth < limit:
            try:
                ent['nested'] = parse_bls2(blob, depth + 1, limit)
            except ValueError:
                pass
        elif blob[:4] == b'\x1d\x33\x47\x77':
            try:
                ent['eap'] = parse_eap_blob(blob)
            except ValueError:
                pass
        out['entries'].append(ent)
    return out


def _block_infos_ok(d: bytes, n: int) -> bool:
    if n <= 0 or 32 * n + 8 * n > len(d):
        return False
    infos = [struct.unpack_from('<II', d, 32 * n + 8 * i) for i in range(n)]
    prev_off, prev_end = -1, -1
    for off, size in infos:
        if off < prev_off or size > (16 << 20) or (off == 0 and size == 0):
            return False
        if off < prev_off + 0:  # offsets must be non-decreasing
            return False
        prev_off, prev_end = off, off + size
    return infos[0][0] == 0 and prev_end < (4 << 30)


def parse_pup_table(data: bytes, owner_size: int | None = None, owner_id: int | None = None) -> dict:
    res = {'size': len(data), 'layout': 'unknown', 'blocks': 0, 'infos': []}
    n40 = len(data) // 40 if len(data) % 40 == 0 else 0
    n32 = len(data) // 32 if len(data) % 32 == 0 else 0
    if n40 and _block_infos_ok(data, n40):
        res.update(layout='hash32+info8', blocks=n40)
        res['infos'] = [list(struct.unpack_from('<II', data, 32 * n40 + 8 * i)) for i in range(n40)]
    elif n32:
        res.update(layout='hash32', blocks=n32)
    if owner_size and res['blocks']:
        cands = [bs for bs in (1 << k for k in range(12, 23))
                 if (owner_size + bs - 1) // bs == res['blocks']]
        res['block_size_candidates'] = cands
    return res


def parse_ttf_names(data: bytes) -> list:
    names = []
    for m in re.finditer(rb'(?:\x00[ -~]){4,}', data):
        try:
            s = m.group().decode('utf-16-be')
        except UnicodeDecodeError:
            continue
        if s not in names:
            names.append(s)
    return names[:24]


def parse_zip_names(data: bytes) -> list:
    with zipfile.ZipFile(__import__('io').BytesIO(data)) as z:
        return [{'name': i.filename, 'size': i.file_size, 'compressed': i.compress_size}
                for i in z.infolist()]


def extract_strings(data: bytes, min_len: int = 6) -> list:
    out = []
    pat_a = re.compile(rb'[ -~]{%d,}' % min_len)
    for m in pat_a.finditer(data):
        out.append((m.start(), 'ascii', m.group().decode('ascii')))
    pat_u = re.compile(rb'(?:[ -~]\x00){%d,}' % min_len)
    for m in pat_u.finditer(data):
        out.append((m.start(), 'utf16le', m.group()[::2].decode('ascii')))
    out.sort(key=lambda x: (x[0], x[1]))
    return out


def good_string(s: str) -> bool:
    if len(s) < 6:
        return False
    alpha = sum(c.isalpha() for c in s) / len(s)
    if alpha < 0.55:
        return False
    if any(c in s for c in ' /:%[(@_=<>\\"\']'):
        return True
    return bool(re.search(r'\d', s)) and bool(re.search(r'[A-Za-z]{2,}', s)) and len(s) >= 8


def classify_string(s: str) -> list:
    return [name for name, rx in CATS if rx.search(s)]


def analyze_file(path: str, rel: str) -> dict:
    data = open(path, 'rb').read()
    rec = {
        'relpath': rel.replace('\\', '/'), 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
        'entropy': round(entropy(data), 4), 'magics': find_magics(data), 'format': 'raw',
    }
    printable = sum(1 for b in data[:4096] if b in (9, 10, 13) or 32 <= b < 127)
    try:
        if data[:4] == b'\x7fELF':
            rec['format'] = 'elf/self'
            rec['elf'] = parse_elf(data)
        elif data[:4] == b'SLB2':
            rec['format'] = 'bls2'
            rec['bls2'] = parse_bls2(data)
        elif data[:4] == b'\x1d\x33\x47\x77':
            rec['format'] = 'eap'
            rec['eap'] = parse_eap_blob(data)
        elif data[:4] == b'\xe4\xdb\x7c\x02':
            rec['format'] = 'secldr'
            rec['secldr'] = parse_secldr_blob(data)
        elif data[:4] == b'\x37\x63\xbd\x98':
            rec['format'] = 'kernel-layer2'
            rec['kernel_layer'] = {'magic': '0x98bd6337', 'blocks_512k': (len(data) + 524287) // 524288}
        elif data[:4] == b'PK\x03\x04':
            rec['format'] = 'zip'
            rec['zip'] = parse_zip_names(data)
        elif '/tables/' in '/' + rec['relpath']:
            m = re.match(r'(\d+)_for_(\d+)\.img$', os.path.basename(rel))
            owner = int(m.group(2)) if m else None
            rec['format'] = 'pup-table'
            rec['table'] = parse_pup_table(data, PUP_UNCOMPRESSED.get(owner), owner)
            if m:
                rec['table'].update(table_id=int(m.group(1)), owner_id=owner,
                                    owner_size=PUP_UNCOMPRESSED.get(owner))
        elif rel.lower().endswith(('.ttf', '.otf')):
            rec['format'] = 'font'
            rec['font_names'] = parse_ttf_names(data)
        elif rel.lower().endswith(('.xml', '.json', '.txt')) or (printable / max(1, min(len(data), 4096)) > 0.95 and len(data) > 0):
            rec['format'] = 'text'
            try:
                rec['text_head'] = data[:400].decode('utf-8', 'replace')
            except Exception:
                pass
            if rel.lower().endswith('.xml'):
                rec['urls'] = sorted(set(u.decode('latin1') for u in re.findall(rb'https?://[^\s"<>]+', data)))[:50]
    except Exception as exc:  # a malformed file must not abort the scan
        rec['parse_error'] = '%s: %s' % (type(exc).__name__, exc)
    return rec


def _fmt_md_table(headers: list, rows: list) -> str:
    out = ['| ' + ' | '.join(headers) + ' |', '|' + '|'.join(['---'] * len(headers)) + '|']
    for r in rows:
        out.append('| ' + ' | '.join(str(c).replace('|', '\\|') for c in r) + ' |')
    return '\n'.join(out)


def scan_tree(root: str, out_dir: str, min_len: int = 6) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    files = []
    for base, _dirs, names in os.walk(root):
        for fn in names:
            full = os.path.join(base, fn)
            rel = os.path.relpath(full, root).replace('\\', '/')
            if rel.startswith('__MACOSX/'):
                continue
            files.append((rel, full))
    files.sort()

    inv_rows, bls_rows, elf_rows, eap_rows, sec_rows, tab_rows, zip_rows, str_interesting = ([] for _ in range(8))
    strings_path = os.path.join(out_dir, 'strings_all.tsv.gz')
    records = []
    with gzip.open(strings_path, 'wt', encoding='utf-8', newline='\n') as sf:
        sf.write('relpath\toffset\tencoding\ttext\n')
        for rel, full in files:
            rec = analyze_file(full, rel)
            records.append(rec)
            data = open(full, 'rb').read()
            summary = rec['format']
            if 'elf' in rec:
                e = rec['elf']
                summary = 'ELF/SELF type=%#x machine=%#x phnum=%d self=%s' % (e['type'], e['machine'], e['phnum'], e['self'])
                for p in e['phdrs']:
                    elf_rows.append((rel, p['index'], hex(p['type']), p['flags'], hex(p['offset']), hex(p['vaddr']), hex(p['filesz']), hex(p['memsz']), p['entropy']))
            if 'bls2' in rec:
                b = rec['bls2']
                summary = 'BLS2 v%d files=%d blocks=%d' % (b['version'], b['file_count'], b['block_count'])

                def walk_bls(relname, node, depth):
                    for e in node['entries']:
                        note = ''
                        if 'eap' in e:
                            note = 'EAP kind=%s ver=%s code=%s' % (e['eap']['kind'], e['eap']['version'], e['eap']['code'])
                        if 'nested' in e:
                            note = 'nested BLS2: ' + ', '.join('%s(%d)' % (x['name'], x['size']) for x in e['nested']['entries'])
                        bls_rows.append((relname, depth, e['index'], e['name'], e['offset'], e['size'], e['entropy'], e['head16'], note))
                        if 'nested' in e:
                            walk_bls(relname, e['nested'], depth + 1)
                walk_bls(rel, b, 0)
            if 'eap' in rec:
                e = rec['eap']
                summary = 'EAP kind=%s hdr=%d body=%d ver=%s code=%s' % (e['kind'], e['header_size'], e['body_size'], e['version'], e['code'])
                eap_rows.append((rel, e['kind'], e['header_size'], e['body_size'], e['version'], e['code'], '; '.join('%s@%#x' % (h['text'][:40], h['offset']) for h in e['header_strings'][:6])))
            if 'secldr' in rec:
                s = rec['secldr']
                summary = 'sec_ldr hdr=%d body=%d flag_f0=%#x' % (s['header_size'], s['body_size'], s['flag_f0'])
                sec_rows.append((rel, s['magic'], s['header_size'], s['sub'], s['body_size'], s['size_matches'], s['flag_f0'], s['payload_entropy']))
            if 'table' in rec:
                t = rec['table']
                summary = 'table %s blocks=%d owner=%s bs=%s' % (t['layout'], t['blocks'], t.get('owner_id'), t.get('block_size_candidates'))
                first = t['infos'][0] if t['infos'] else None
                last = t['infos'][-1] if t['infos'] else None
                tab_rows.append((rec['relpath'], t['size'], t['layout'], t['blocks'], t.get('table_id'), t.get('owner_id'), t.get('owner_size'), ','.join(str(x) for x in t.get('block_size_candidates', [])), first, last))
            if 'zip' in rec:
                summary = 'zip entries=%d' % len(rec['zip'])
                for z in rec['zip']:
                    zip_rows.append((rec['relpath'], z['name'], z['size'], z['compressed']))
            if 'font_names' in rec:
                summary = 'font names=%s' % (rec['font_names'][:3])
            rec['summary'] = summary
            inv_rows.append((rec['relpath'], rec['size'], rec['sha256'], rec['entropy'], rec['format'], summary))

            # strings: full dump gz, plus filtered interesting list
            for off, enc, s in extract_strings(data, min_len):
                sf.write('%s\t%d\t%s\t%s\n' % (rec['relpath'], off, enc, s))
                if good_string(s):
                    cats = classify_string(s)
                    if cats:
                        str_interesting.append((rec['relpath'], off, enc, ','.join(cats), s))

    def write_tsv(name, header, rows):
        p = os.path.join(out_dir, name)
        with open(p, 'w', encoding='utf-8', newline='\n') as f:
            f.write('\t'.join(header) + '\n')
            for r in rows:
                f.write('\t'.join(str(x).replace('\t', ' ').replace('\n', ' ') for x in r) + '\n')

    write_tsv('inventory.tsv', ['relpath', 'size', 'sha256', 'entropy', 'format', 'summary'], inv_rows)
    write_tsv('bls_entries.tsv', ['relpath', 'depth', 'index', 'name', 'offset', 'size', 'entropy', 'head16', 'note'], bls_rows)
    write_tsv('elf_segments.tsv', ['relpath', 'index', 'type', 'flags', 'offset', 'vaddr', 'filesz', 'memsz', 'entropy'], elf_rows)
    write_tsv('eap_blobs.tsv', ['relpath', 'kind', 'header_size', 'body_size', 'version', 'code', 'header_strings'], eap_rows)
    write_tsv('secldr_blobs.tsv', ['relpath', 'magic', 'header_size', 'sub', 'body_size', 'size_matches', 'flag_f0', 'payload_entropy'], sec_rows)
    write_tsv('tables.tsv', ['relpath', 'table_size', 'layout', 'blocks', 'table_id', 'owner_id', 'owner_size', 'block_size_candidates', 'first_info', 'last_info'], tab_rows)
    write_tsv('zip_entries.tsv', ['relpath', 'entry', 'size', 'compressed'], zip_rows)
    write_tsv('strings_interesting.tsv', ['relpath', 'offset', 'encoding', 'categories', 'text'], str_interesting)

    with open(os.path.join(out_dir, 'summary.json'), 'w', encoding='utf-8') as f:
        json.dump(records, f, indent=1)

    # Markdown report
    lines = ['# PUP offline scan report', '', 'Source: `%s`  ·  files: %d  ·  interesting strings: %d' % (root, len(records), len(str_interesting)), '']
    lines += ['## Inventory', '', _fmt_md_table(['relpath', 'size', 'entropy', 'format', 'summary'], [(r[0], r[1], r[3], r[4], r[5]) for r in inv_rows]), '']
    if elf_rows:
        lines += ['## ELF / SELF segments', '', _fmt_md_table(['relpath', 'idx', 'type', 'flags', 'offset', 'vaddr', 'filesz', 'memsz', 'entropy'], elf_rows), '']
    if bls_rows:
        lines += ['## BLS2 entries', '', _fmt_md_table(['relpath', 'depth', 'idx', 'name', 'offset', 'size', 'entropy', 'head16', 'note'], bls_rows), '']
    if eap_rows:
        lines += ['## EAP blobs (kind 0x7747331d)', '', _fmt_md_table(['relpath', 'kind', 'hdr', 'body', 'version', 'code', 'header strings'], eap_rows), '']
    if sec_rows:
        lines += ['## sec_ldr blobs (magic 0x027cdbe4)', '', _fmt_md_table(['relpath', 'magic', 'hdr', 'sub', 'body', 'size_ok', 'f0', 'payload H'], sec_rows), '']
    if tab_rows:
        lines += ['## PUP tables', '', _fmt_md_table(['relpath', 'size', 'layout', 'blocks', 'table', 'owner', 'owner size', 'block size candidates', 'first info', 'last info'], tab_rows), '']
    if zip_rows:
        lines += ['## ZIP entries', '', _fmt_md_table(['relpath', 'entry', 'size', 'compressed'], zip_rows), '']
    by_cat = collections.Counter()
    for _, _, _, cats, _ in str_interesting:
        for c in cats.split(','):
            by_cat[c] += 1
    lines += ['## String categories (interesting)', '', _fmt_md_table(['category', 'count'], sorted(by_cat.items(), key=lambda x: -x[1])), '']
    with open(os.path.join(out_dir, 'report.md'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines))
    return {'files': len(records), 'interesting': len(str_interesting), 'out': out_dir}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description='Offline scanner for extracted PS5 PUP trees')
    ap.add_argument('root', help='directory containing PS5UPDATE1.PUP / PS5UPDATE2.PUP')
    ap.add_argument('--out', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'results'))
    ap.add_argument('--min-string', type=int, default=6)
    a = ap.parse_args(argv)
    res = scan_tree(a.root, a.out, a.min_string)
    print('scanned %(files)d files, %(interesting)d interesting strings -> %(out)s' % res)
    return 0


if __name__ == '__main__':
    sys.exit(main())
