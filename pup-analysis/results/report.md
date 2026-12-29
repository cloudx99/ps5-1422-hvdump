# PUP offline scan report

Source: `C:\Users\Next Level\AppData\Local\Temp\opencode\pup_analysis`  ·  files: 44  ·  interesting strings: 7308

## Inventory

| relpath | size | entropy | format | summary |
|---|---|---|---|---|
| PS5UPDATE1.PUP/11_titania.bls | 21249024 | 7.9948 | bls2 | BLS2 v3 files=15 blocks=41502 |
| PS5UPDATE1.PUP/12_version_name.xml | 134 | 4.765 | text | text |
| PS5UPDATE1.PUP/14_eap_kbl.bin | 358400 | 7.9517 | eap | EAP kind=0xff0200 hdr=10240 body=348160 ver=None code=None |
| PS5UPDATE1.PUP/15_bd_firm_info.json | 424 | 3.7959 | text | text |
| PS5UPDATE1.PUP/16_emc_salina_c.bls | 477696 | 7.9985 | bls2 | BLS2 v3 files=2 blocks=933 |
| PS5UPDATE1.PUP/17_floyd_salina_c.bls | 240128 | 7.9984 | bls2 | BLS2 v3 files=2 blocks=469 |
| PS5UPDATE1.PUP/18_usb_pdc_salina_c.bls | 47616 | 6.5031 | bls2 | BLS2 v3 files=2 blocks=93 |
| PS5UPDATE1.PUP/1_eula.xml | 2191045 | 6.2847 | text | text |
| PS5UPDATE1.PUP/20_emc_salina_d.bls | 477696 | 7.9985 | bls2 | BLS2 v3 files=2 blocks=933 |
| PS5UPDATE1.PUP/21_eap_kbl_2.bin | 358400 | 7.951 | eap | EAP kind=0xff0200 hdr=10240 body=348160 ver=None code=None |
| PS5UPDATE1.PUP/22_font.zip | 10627489 | 7.9993 | zip | zip entries=2 |
| PS5UPDATE1.PUP/22_font/DFHEI5-SONY2022.ttf | 8393676 | 6.7196 | font | font names=['*FNV', '%)-5', '*.26'] |
| PS5UPDATE1.PUP/22_font/SIE-EmojiStyle-PS5.ttf | 6701216 | 7.7495 | font | font names=['<#*9', 'Copyright ', ' 2024 Sony Interactive Entertainment Inc.SIE-EmojiStyleRegularSIE-EmojiStyle RegularVersion 1.000'] |
| PS5UPDATE1.PUP/259_oberon_sec_ldr_c.bin | 443136 | 7.9996 | secldr | sec_ldr hdr=1024 body=442112 flag_f0=0x80 |
| PS5UPDATE1.PUP/260_oberon_sec_ldr_d.bin | 443472 | 7.9995 | secldr | sec_ldr hdr=1024 body=442448 flag_f0=0x80 |
| PS5UPDATE1.PUP/262_oberon_sec_ldr_f.bin | 443472 | 7.9995 | secldr | sec_ldr hdr=1024 body=442448 flag_f0=0x80 |
| PS5UPDATE1.PUP/2_updatemode.self | 11776836 | 7.8299 | elf/self | ELF/SELF type=0xfe00 machine=0x3e phnum=6 self=True |
| PS5UPDATE1.PUP/4_mbr.bin | 512 | 0.8385 | raw | raw |
| PS5UPDATE1.PUP/5_kernel.bin | 32699392 | 8.0 | kernel-layer2 | kernel-layer2 |
| PS5UPDATE1.PUP/dev/513_wlanbt.bin | 0 | 0.0 | raw | raw |
| PS5UPDATE1.PUP/dev/515_ssd0.system_b | 0 | 0.0 | raw | raw |
| PS5UPDATE1.PUP/dev/516_ssd0.system_ex_b | 0 | 0.0 | raw | raw |
| PS5UPDATE1.PUP/tables/16_for_5.img | 2016 | 7.9005 | pup-table | table hash32 blocks=63 owner=5 bs=[524288] |
| PS5UPDATE1.PUP/tables/18_for_14.img | 40 | 4.9317 | pup-table | table hash32+info8 blocks=1 owner=14 bs=[524288, 1048576, 2097152, 4194304] |
| PS5UPDATE1.PUP/tables/20_for_21.img | 40 | 4.8817 | pup-table | table hash32+info8 blocks=1 owner=21 bs=[524288, 1048576, 2097152, 4194304] |
| PS5UPDATE1.PUP/tables/22_for_11.img | 1640 | 7.5643 | pup-table | table hash32+info8 blocks=41 owner=11 bs=[524288] |
| PS5UPDATE1.PUP/tables/28_for_513.img | 120 | 6.2025 | pup-table | table hash32+info8 blocks=3 owner=513 bs=[524288] |
| PS5UPDATE1.PUP/tables/2_for_1.img | 200 | 6.6843 | pup-table | table hash32+info8 blocks=5 owner=1 bs=[524288] |
| PS5UPDATE1.PUP/tables/30_for_515.img | 36640 | 7.7869 | pup-table | table hash32+info8 blocks=916 owner=515 bs=[524288] |
| PS5UPDATE1.PUP/tables/32_for_516.img | 92480 | 7.7476 | pup-table | table hash32+info8 blocks=2312 owner=516 bs=[524288] |
| PS5UPDATE1.PUP/tables/4_for_12.img | 40 | 4.8306 | pup-table | table hash32+info8 blocks=1 owner=12 bs=[4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288, 1048576, 2097152, 4194304] |
| PS5UPDATE1.PUP/tables/6_for_22.img | 840 | 7.2018 | pup-table | table hash32+info8 blocks=21 owner=22 bs=[524288] |
| PS5UPDATE1.PUP/tables/8_for_2.img | 736 | 7.7129 | pup-table | table hash32 blocks=23 owner=2 bs=[524288] |
| PS5UPDATE1.PUP/unknown/263.img | 442464 | 7.9995 | secldr | sec_ldr hdr=1024 body=441440 flag_f0=0x80 |
| PS5UPDATE2.PUP/12_version_name.xml | 134 | 4.765 | text | text |
| PS5UPDATE2.PUP/1_eula.xml | 2191045 | 6.2847 | text | text |
| PS5UPDATE2.PUP/22_font.zip | 10627489 | 7.9993 | zip | zip entries=2 |
| PS5UPDATE2.PUP/2_updatemode.self | 11776836 | 7.8299 | elf/self | ELF/SELF type=0xfe00 machine=0x3e phnum=6 self=True |
| PS5UPDATE2.PUP/dev/519_ssd0.preinst | 0 | 0.0 | raw | raw |
| PS5UPDATE2.PUP/tables/10_for_519.img | 22400 | 7.5925 | pup-table | table hash32+info8 blocks=560 owner=519 bs=[262144] |
| PS5UPDATE2.PUP/tables/2_for_1.img | 200 | 6.7331 | pup-table | table hash32+info8 blocks=5 owner=1 bs=[524288] |
| PS5UPDATE2.PUP/tables/4_for_12.img | 40 | 4.8306 | pup-table | table hash32+info8 blocks=1 owner=12 bs=[4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288, 1048576, 2097152, 4194304] |
| PS5UPDATE2.PUP/tables/6_for_22.img | 840 | 7.2531 | pup-table | table hash32+info8 blocks=21 owner=22 bs=[524288] |
| PS5UPDATE2.PUP/tables/8_for_2.img | 736 | 7.7248 | pup-table | table hash32 blocks=23 owner=2 bs=[524288] |

## ELF / SELF segments

| relpath | idx | type | flags | offset | vaddr | filesz | memsz | entropy |
|---|---|---|---|---|---|---|---|---|
| PS5UPDATE1.PUP/2_updatemode.self | 0 | 0x1 | 1 | 0x4000 | 0x400000 | 0x9dc7c | 0x9dc7c | 6.54 |
| PS5UPDATE1.PUP/2_updatemode.self | 1 | 0x1 | 4 | 0xa4000 | 0x4a0000 | 0x93200 | 0x93200 | 5.69 |
| PS5UPDATE1.PUP/2_updatemode.self | 2 | 0x1 | 6 | 0x138000 | 0x534000 | 0xa03344 | 0xabb530 | 7.908 |
| PS5UPDATE1.PUP/2_updatemode.self | 3 | 0x61000001 | 4 | 0x1371a0 | 0x5331a0 | 0x60 | 0x60 | 1.57 |
| PS5UPDATE1.PUP/2_updatemode.self | 4 | 0x7 | 4 | 0x138000 | 0x534000 | 0x10 | 0x46 | 1.674 |
| PS5UPDATE1.PUP/2_updatemode.self | 5 | 0x6474e550 | 4 | 0x13226c | 0x52e26c | 0x4f34 | 0x4f34 | 5.556 |
| PS5UPDATE2.PUP/2_updatemode.self | 0 | 0x1 | 1 | 0x4000 | 0x400000 | 0x9dc7c | 0x9dc7c | 6.54 |
| PS5UPDATE2.PUP/2_updatemode.self | 1 | 0x1 | 4 | 0xa4000 | 0x4a0000 | 0x93200 | 0x93200 | 5.69 |
| PS5UPDATE2.PUP/2_updatemode.self | 2 | 0x1 | 6 | 0x138000 | 0x534000 | 0xa03344 | 0xabb530 | 7.908 |
| PS5UPDATE2.PUP/2_updatemode.self | 3 | 0x61000001 | 4 | 0x1371a0 | 0x5331a0 | 0x60 | 0x60 | 1.57 |
| PS5UPDATE2.PUP/2_updatemode.self | 4 | 0x7 | 4 | 0x138000 | 0x534000 | 0x10 | 0x46 | 1.674 |
| PS5UPDATE2.PUP/2_updatemode.self | 5 | 0x6474e550 | 4 | 0x13226c | 0x52e26c | 0x4f34 | 0x4f34 | 5.556 |

## BLS2 entries

| relpath | depth | idx | name | offset | size | entropy | head16 | note |
|---|---|---|---|---|---|---|---|---|
| PS5UPDATE1.PUP/11_titania.bls | 0 | 0 | C3000005 | 1024 | 1310720 | 7.994 | 1d3347770001ff0000d8130000280000 | EAP kind=0xff0100 ver=t2.0.100.S.02.0275a000 code=0A80B |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 1 | C3000006 | 1311744 | 1310720 | 7.994 | 1d3347770001ff0000d8130000280000 | EAP kind=0xff0100 ver=t2.0.100.S.03.0c888000 code=0A80B |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 2 | C3000007 | 2622464 | 1300480 | 7.994 | 1d3347770001ff0000b0130000280000 | EAP kind=0xff0100 ver=t2.0.100.T.00.027f0000 code=0A80B |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 3 | C3000009 | 3922944 | 1310720 | 7.994 | 1d3347770001ff0000d8130000280000 | EAP kind=0xff0100 ver=t2.0.100.W.00.027f0000 code=0A80B |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 4 | C300000A | 5233664 | 1320960 | 7.994 | 1d3347770001ff000000140000280000 | EAP kind=0xff0100 ver=t2.0.100.K.00.02568000 code=0AZ04 |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 5 | C300000B | 6554624 | 1331200 | 7.994 | 1d3347770001ff000028140000280000 | EAP kind=0xff0100 ver=t2.0.100.W.02.02568000 code=0B903 |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 6 | C300000C | 7885824 | 1454080 | 7.995 | 1d3347770001ff000008160000280000 | EAP kind=0xff0100 ver=t2.0.100.S.04.025cb000 code=30W04 |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 7 | C300000D | 9339904 | 1495040 | 7.995 | 1d3347770001ff0000a8160000280000 | EAP kind=0xff0100 ver=t3.0.100.H.02.02940000 code=50P00 |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 8 | C300000E | 10834944 | 1484800 | 7.995 | 1d3347770001ff000080160000280000 | EAP kind=0xff0100 ver=t3.0.100.S.06.02628000 code=41F06 |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 9 | C300000F | 12319744 | 1474560 | 7.995 | 1d3347770001ff000058160000280000 | EAP kind=0xff0100 ver=t3.0.100.K.02.023e0000 code=41F06 |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 10 | C3000010 | 13794304 | 1474560 | 7.995 | 1d3347770001ff000058160000280000 | EAP kind=0xff0100 ver=t3.0.100.W.04.023e0000 code=41F06 |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 11 | C3000011 | 15268864 | 1495040 | 7.995 | 1d3347770001ff0000a8160000280000 | EAP kind=0xff0100 ver=t3.0.100.S.08.026a0400 code=41S01 |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 12 | C3000012 | 16763904 | 1505280 | 7.995 | 1d3347770001ff0000d0160000280000 | EAP kind=0xff0100 ver=t3.0.100.K.04.0ca80000 code=50I01 |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 13 | C3000013 | 18269184 | 1495040 | 7.995 | 1d3347770001ff0000a8160000280000 | EAP kind=0xff0100 ver=t3.0.100.S.09.026a0400 code=41Y00 |
| PS5UPDATE1.PUP/11_titania.bls | 0 | 14 | C3000014 | 19764224 | 1484800 | 7.995 | 1d3347770001ff000080160000280000 | EAP kind=0xff0100 ver=t3.0.100.K.03.023e0000 code=41Y00 |
| PS5UPDATE1.PUP/16_emc_salina_c.bls | 0 | 0 | C0000001 | 512 | 476416 | 8.0 | aaf98fd4030055480002000000430700 |  |
| PS5UPDATE1.PUP/16_emc_salina_c.bls | 0 | 1 | C0008001 | 477184 | 64 | 0.316 | 0100000000000000000000001e000100 |  |
| PS5UPDATE1.PUP/17_floyd_salina_c.bls | 0 | 0 | C0040001 | 512 | 115712 | 7.998 | 47ab6bef010000000002000000c20100 |  |
| PS5UPDATE1.PUP/17_floyd_salina_c.bls | 0 | 1 | C0040002 | 116224 | 123904 | 7.998 | 47ab6bef010000000002000000e20100 |  |
| PS5UPDATE1.PUP/18_usb_pdc_salina_c.bls | 0 | 0 | C0050001 | 512 | 31744 | 6.486 | 534c4232030000000000000002000000 | nested BLS2: C0050100(30624), C0058100(12) |
| PS5UPDATE1.PUP/18_usb_pdc_salina_c.bls | 1 | 0 | C0050100 | 512 | 30624 | 6.614 | 04320000000000009077000000180020 |  |
| PS5UPDATE1.PUP/18_usb_pdc_salina_c.bls | 1 | 1 | C0058100 | 31232 | 12 | 1.781 | 020000010100000004000032 |  |
| PS5UPDATE1.PUP/18_usb_pdc_salina_c.bls | 0 | 1 | C0050002 | 32256 | 15360 | 6.531 | 534c4232030000000000000002000000 | nested BLS2: C0050100(14336), C0058100(12) |
| PS5UPDATE1.PUP/18_usb_pdc_salina_c.bls | 1 | 0 | C0050100 | 512 | 14336 | 6.784 | 0008002019030000190300001b030000 |  |
| PS5UPDATE1.PUP/18_usb_pdc_salina_c.bls | 1 | 1 | C0058100 | 14848 | 12 | 1.551 | 020000020400000002000016 |  |
| PS5UPDATE1.PUP/20_emc_salina_d.bls | 0 | 0 | C0000001 | 512 | 476416 | 8.0 | aaf98fd4030055480002000000430700 |  |
| PS5UPDATE1.PUP/20_emc_salina_d.bls | 0 | 1 | C0008001 | 477184 | 64 | 0.316 | 0100000000000000000000001e000100 |  |

## EAP blobs (kind 0x7747331d)

| relpath | kind | hdr | body | version | code | header strings |
|---|---|---|---|---|---|---|
| PS5UPDATE1.PUP/14_eap_kbl.bin | 0xff0200 | 10240 | 348160 | None | None | \zQaus@0x10a; jdVNg@0x112; V,!B[@0x1f5; GxV&j@0x256; *0g`1@0x2a2; K-u\|%@0x405 |
| PS5UPDATE1.PUP/21_eap_kbl_2.bin | 0xff0200 | 10240 | 348160 | None | None | %*07w@0x31; }&l$w9@0x3c; <BwYx@0x56;  Ijo-@0x2fc; wVs,,@0x373; Sg?ry@0x3bc |

## sec_ldr blobs (magic 0x027cdbe4)

| relpath | magic | hdr | sub | body | size_ok | f0 | payload H |
|---|---|---|---|---|---|---|---|
| PS5UPDATE1.PUP/259_oberon_sec_ldr_c.bin | 0x27cdbe4 | 1024 | 176 | 442112 | True | 128 | 8.0 |
| PS5UPDATE1.PUP/260_oberon_sec_ldr_d.bin | 0x27cdbe4 | 1024 | 176 | 442448 | True | 128 | 8.0 |
| PS5UPDATE1.PUP/262_oberon_sec_ldr_f.bin | 0x27cdbe4 | 1024 | 176 | 442448 | True | 128 | 8.0 |
| PS5UPDATE1.PUP/unknown/263.img | 0x27cdbe4 | 1024 | 176 | 441440 | True | 128 | 8.0 |

## PUP tables

| relpath | size | layout | blocks | table | owner | owner size | block size candidates | first info | last info |
|---|---|---|---|---|---|---|---|---|---|
| PS5UPDATE1.PUP/tables/16_for_5.img | 2016 | hash32 | 63 | 16 | 5 | 32699392 | 524288 | None | None |
| PS5UPDATE1.PUP/tables/18_for_14.img | 40 | hash32+info8 | 1 | 18 | 14 | 358400 | 524288,1048576,2097152,4194304 | [0, 350177] | [0, 350177] |
| PS5UPDATE1.PUP/tables/20_for_21.img | 40 | hash32+info8 | 1 | 20 | 21 | 358400 | 524288,1048576,2097152,4194304 | [0, 350162] | [0, 350162] |
| PS5UPDATE1.PUP/tables/22_for_11.img | 1640 | hash32+info8 | 41 | 22 | 11 | 21249024 | 524288 | [0, 515682] | [20854944, 277504] |
| PS5UPDATE1.PUP/tables/28_for_513.img | 120 | hash32+info8 | 3 | 28 | 513 | 1433600 | 524288 | [0, 335285] | [808960, 385024] |
| PS5UPDATE1.PUP/tables/2_for_1.img | 200 | hash32+info8 | 5 | 2 | 1 | 2191045 | 524288 | [0, 178035] | [706000, 38402] |
| PS5UPDATE1.PUP/tables/30_for_515.img | 36640 | hash32+info8 | 916 | 30 | 515 | 479789056 | 524288 | [0, 5770] | [356945920, 19484] |
| PS5UPDATE1.PUP/tables/32_for_516.img | 92480 | hash32+info8 | 2312 | 32 | 516 | 1211760640 | 524288 | [0, 1279] | [827078144, 16239] |
| PS5UPDATE1.PUP/tables/4_for_12.img | 40 | hash32+info8 | 1 | 4 | 12 | 134 | 4096,8192,16384,32768,65536,131072,262144,524288,1048576,2097152,4194304 | [0, 104] | [0, 104] |
| PS5UPDATE1.PUP/tables/6_for_22.img | 840 | hash32+info8 | 21 | 6 | 22 | 10627489 | 524288 | [0, 524288] | [10485328, 141729] |
| PS5UPDATE1.PUP/tables/8_for_2.img | 736 | hash32 | 23 | 8 | 2 | 11772452 | 524288 | None | None |
| PS5UPDATE2.PUP/tables/10_for_519.img | 22400 | hash32+info8 | 560 | 10 | 519 | 146735104 | 262144 | [0, 519] | [134278656, 153476] |
| PS5UPDATE2.PUP/tables/2_for_1.img | 200 | hash32+info8 | 5 | 2 | 1 | 2191045 | 524288 | [0, 178035] | [706000, 38402] |
| PS5UPDATE2.PUP/tables/4_for_12.img | 40 | hash32+info8 | 1 | 4 | 12 | 134 | 4096,8192,16384,32768,65536,131072,262144,524288,1048576,2097152,4194304 | [0, 104] | [0, 104] |
| PS5UPDATE2.PUP/tables/6_for_22.img | 840 | hash32+info8 | 21 | 6 | 22 | 10627489 | 524288 | [0, 524288] | [10485328, 141729] |
| PS5UPDATE2.PUP/tables/8_for_2.img | 736 | hash32 | 23 | 8 | 2 | 11772452 | 524288 | None | None |

## ZIP entries

| relpath | entry | size | compressed |
|---|---|---|---|
| PS5UPDATE1.PUP/22_font.zip | DFHEI5-SONY2022.ttf | 8393676 | 4842789 |
| PS5UPDATE1.PUP/22_font.zip | SIE-EmojiStyle-PS5.ttf | 6701216 | 5784372 |
| PS5UPDATE2.PUP/22_font.zip | DFHEI5-SONY2022.ttf | 8393676 | 4842789 |
| PS5UPDATE2.PUP/22_font.zip | SIE-EmojiStyle-PS5.ttf | 6701216 | 5784372 |

## String categories (interesting)

| category | count |
|---|---|
| sce | 4901 |
| error | 1270 |
| version | 836 |
| url | 534 |
| updater | 416 |
| pup | 102 |
| device | 84 |
| path | 29 |
