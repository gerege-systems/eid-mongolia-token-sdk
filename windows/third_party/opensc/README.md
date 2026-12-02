# OpenSC 0.26.1 — Windows PKCS#11 module (x64, x86)

| Файл | Эх сурвалж | SHA-256 |
|---|---|---|
| `x64/opensc-pkcs11.dll` | OpenSC 0.26.1-ийн албан ёсны release `OpenSC-0.26.1_win64.msi` → `OpenSC Project/OpenSC/pkcs11/opensc-pkcs11.dll`, өөрчлөлтгүй | `6c1eb3705a477fbec73cf007b6f868c77cb8a58b902fab9f6d884570c9c4e68e` |
| `x86/opensc-pkcs11.dll` | OpenSC 0.26.1-ийн албан ёсны release `OpenSC-0.26.1_win32.msi` → `OpenSC Project/OpenSC/pkcs11/opensc-pkcs11.dll`, өөрчлөлтгүй | `5faa2abf95485a14aefb4278ed28ea0c5b2b67009a5fc05a65126e9e9e27f427` |
| `COPYING` | `opensc-0.26.1.tar.gz` — GNU LGPL-2.1 | — |
| `OPENSSL-LICENSE.txt` | OpenSSL 1.1.1 (`OpenSSL_1_1_1w/LICENSE`) — release-ийн DLL OpenSSL 1.1-ийг статикаар агуулна | — |

- MSI (x64): <https://github.com/OpenSC/OpenSC/releases/download/0.26.1/OpenSC-0.26.1_win64.msi>,
  SHA-256 `bb2a47bd7a87617f38828c17eb7129a40fe27fe6656781882f2924fc2c9cf96e`.
- MSI (x86): <https://github.com/OpenSC/OpenSC/releases/download/0.26.1/OpenSC-0.26.1_win32.msi>,
  SHA-256 `fde5dbd86fd21424eb048484d7b151c0a9b2953decab44576ad54ac98366cfc7` (18 837 504 байт). 0.26.1 release
  (2025-01-14) нь GitHub-ийн asset digest гарахаас өмнөх тул release-ийн мэдээлэлд digest байхгүй — MSI ба DLL-ийн
  Authenticode гарын үсгээр шалгасан.
- Хоёр MSI ба хоёр DLL хоёулаа хүчинтэй Authenticode гарын үсэгтэй: «SignPath Foundation» (OpenSC төслийн гарын үсэг
  зурах үйлчилгээ; олгогч GlobalSign GCC R45 CodeSigning CA 2020, thumbprint `F00F42392A9875428BEC9EBF2D35E76C95EBC148`,
  DigiCert timestamp). Windows дээр `Get-AuthenticodeSignature`-аар шалгана.
- Задалсан арга: `msiexec /a <msi> /qn TARGETDIR=<tmp>` (GitHub-hosted windows-latest); ижил аргаар x64 MSI-ээс
  дээрх x64 SHA-256 яг давтагдсан.
- Эх код: <https://github.com/OpenSC/OpenSC/releases/tag/0.26.1> (`opensc-0.26.1.tar.gz`, SHA-256
  `f16291a031d86e570394762e9f35eaf2fcbc2337a49910f3feae42d54e1688cb`).
- PE: x64 — machine `0x8664`, x86 — `0x14c` (i386). Хамаарал хоёуланд ижил, зөвхөн Windows-ийн системийн DLL
  (USER32, ADVAPI32, CRYPT32, WS2_32, COMCTL32, SHELL32, SHLWAPI, KERNEL32; CRT статик) — VC++ redistributable
  шаардахгүй. OpenSSL-ийн DLL (`libcrypto`) импортлохгүй: x86 DLL нь x64-тэй адил OpenSSL-ийн кодыг статикаар агуулна
  (ижил release build), тиймээс ижил `COPYING` ба `OPENSSL-LICENSE.txt` хамаарна.
- **Модулийн bitness нь ачаалах процесстой таарна:** x64 DLL-ийг зөвхөн 64-bit процесс, x86 DLL-ийг зөвхөн 32-bit
  процесс (64-bit Windows дээр WOW64) ачаална.
- Зөвхөн PKCS#11 модуль: OpenSC-ийн хэрэгслүүд (`pkcs15-init.exe` г.м.), `opensc.dll`, profile файлууд энд БАЙХГҮЙ.
- CI (`token-sdk-windows`) багц бүрд DLL бүрийн SHA-256-г дээрх утгатай тулгана (`OPENSC_PKCS11_SHA256`,
  `OPENSC_PKCS11_X86_SHA256`).
