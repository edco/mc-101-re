# Roland sibling firmware packages - extraction & encryption summary

All encrypted App containers use 3-key 3DES-ECB with keys taken from the MC-101 Silicon Boot ROM key table at `0x012023B0`.

## fantom678ex_sys_v111 - extraction & encryption summary

| Container | Type | Encrypted | Key | Decryption | Inner files | Build string |
|---|---|---|---|---|---|---|
| `bmc0_KY019_C0A_up.bin` | APP | yes | 0xb6 | decrypted | - | Roland KY019_C0AVER.1.11BLD.0431Commit:049b... |
| `bmc0_KY019_C1A_up.bin` | RAW_HDR | no | - | not encrypted | - | Roland KY019_C1AVER.1.11BLD.0431Commit:b605... |
| `bmc0_KY019_C1C_up.bin` | QSPI | no | - | not encrypted (plain QSPI image) | 8 | Roland KY019_C1CVER.1.11BLD.0431Commit:b605... |
| `bmc1_KY019_C0A_up.bin` | APP | yes | 0xb6 | decrypted | - | Roland KY019_C0AVER.1.11BLD.0431Commit:049b... |
| `bmc1_KY019_C1A_up.bin` | RAW_HDR | no | - | not encrypted | - | Roland KY019_C1AVER.1.11BLD.0431Commit:dc55... |
| `bmc1_KY019_C1C_up.bin` | QSPI | no | - | not encrypted (plain QSPI image) | 31 | Roland KY019_C1CVER.1.11BLD.0431Commit:dc55... |
| `bmc2_KY019_C0A_up.bin` | APP | yes | 0xb6 | decrypted | - | Roland KY019_C0AVER.1.11BLD.0431Commit:049b... |
| `bmc2_KY019_C1A_up.bin` | RAW_HDR | no | - | not encrypted | - | Roland KY019_C1AVER.1.11BLD.0431Commit:dc55... |
| `bmc2_KY019_C1C_up.bin` | QSPI | no | - | not encrypted (plain QSPI image) | 31 | Roland KY019_C1CVER.1.11BLD.0431Commit:dc55... |
| `bmc3_KY019_C0A_up.bin` | APP | yes | 0xb6 | decrypted | - | Roland KY019_C0AVER.1.11BLD.0431Commit:049b... |
| `bmc3_KY019_C1A_up.bin` | RAW_HDR | no | - | not encrypted | - | Roland KY019_C1AVER.1.11BLD.0431Commit:7b3c... |
| `bmc3_KY019_C1C_up.bin` | QSPI | no | - | not encrypted (plain QSPI image) | 16 | Roland KY019_C1CVER.1.11BLD.0431Commit:7b3c... |
| `esc2_KY019_PNL_up.bin` | ESCC2 | no | - | not encrypted | - | Roland KY019ESC2VER.1.11-BLD.431--/----/--/... |

## Ancillary files

| File | Type | Encrypted | Status |
|---|---|---|---|
| `_DATA` | POSIX tar archive (factory data, not firmware) | no | not encrypted |
| `update` | OpenSSL salted ciphertext (password unknown) | yes | could not decrypt (no password) |


## gp9_9m_sys_v108 - extraction & encryption summary

| Container | Type | Encrypted | Key | Decryption | Inner files | Build string |
|---|---|---|---|---|---|---|
| `r080_c0a_up.bin` | APP | yes | 0xb6 | decrypted | - | Roland CX21C_C0AVER.1.08-BLD.07324 1106 15 ... |
| `r080_c0c_up.bin` | FAT_HDR | no | - | not encrypted (plain FAT image) | 542 | Roland CX21C_C0CVER.1.08-BLD.07324 1106 15 ... |
| `r080_c1a_up.bin` | LZSS | no | - | not encrypted (LZSS-compressed; decompressed successfully) | 0 | Roland CX21C_C1AVER.1.08-BLD.07324 1106 15 ... |
| `r080_c1c_up.bin` | LZSS | no | - | not encrypted (LZSS-compressed; decompressed successfully) | 10 | Roland CX21C_C1CVER.1.08-BLD.07324 1106 15 ... |
| `r080_mk_up.bin` | ARM | no | - | not encrypted | - |  |
| `r080_s0_up.bin` | LZSS | no | - | not encrypted (LZSS-compressed; decompressed successfully) | 0 | Roland CX21C_S0_VER.1.08-BLD.07324 1106 15 ... |
| `r080_s0w_up.bin` | RAW_HDR | no | - | not encrypted | - | Roland CX21C_S0WVER.1.08-BLD.07324 1106 15 ... |
| `r080_st_up.bin` | ARM | no | - | not encrypted | - |  |


## hplx_sys_v115 - extraction & encryption summary

| Container | Type | Encrypted | Key | Decryption | Inner files | Build string |
|---|---|---|---|---|---|---|
| `ble_app_roland.hex` | IHEX | no | - | not encrypted | - |  |
| `r066_c0a_up.bin` | APP | yes | 0xb6 | decrypted | - | Roland CX18C_C0AVER.1.15-BLD.13917 0908 15 ... |
| `r066_c0c_up.bin` | FAT_HDR | no | - | not encrypted (plain FAT image) | 428 | Roland CX18C_C0CVER.1.15-BLD.13917 0908 15 ... |
| `r066_c1a_up.bin` | RAW_HDR | no | - | not encrypted | - | Roland CX18C_C1AVER.1.15-BLD.13917 0908 15 ... |
| `r066_c1c_up.bin` | QSPI | no | - | not encrypted (plain QSPI image) | 19 | Roland CX18C_C1CVER.1.15-BLD.13917 0908 15 ... |
| `r066_ext_exec.bin` | APP | yes | 0xb5 | decrypted | - | Roland CX18C_EXTVER.1.15-BLD.13917 0908 16 ... |


## integra7_sys_121 - extraction & encryption summary

| Container | Type | Encrypted | Key | Decryption | Inner files | Build string |
|---|---|---|---|---|---|---|
| `integra7_e_up.bin` | ESCC2 | no | - | not encrypted | - | Roland MI069ESC2VER.1.21-BLD.06115 0610 10 ... |
| `integra7_s_up.bin` | ESCC2 | no | - | not encrypted | - | Roland MI069SSCAVER.1.21-BLD.06115 0610 10 ... |


## jupiter08nvision_sys_v101 - extraction & encryption summary

| Container | Type | Encrypted | Key | Decryption | Inner files | Build string |
|---|---|---|---|---|---|---|
| `BQ7_C0A_up.bin` | APP | yes | 0xb6 | decrypted | - | Roland   BQ7_C0AVER.1.01-BLD.03726 1007 17 ... |
| `BQ7_C0C_up.bin` | QSPI | no | - | not encrypted (plain QSPI image) | 12 | Roland   BQ7_C0CVER.1.01-BLD.03726 1007 17 ... |
| `BQ7_C1A_up.bin` | QSPI | no | - | not encrypted (plain QSPI image) | 2 | Roland   BQ7_C1AVER.1.01-BLD.03726 1007 17 ... |
| `BQ7_C1C_up.bin` | QSPI | no | - | not encrypted (plain QSPI image) | 20 | Roland   BQ7_C1CVER.1.01-BLD.03726 1007 17 ... |

