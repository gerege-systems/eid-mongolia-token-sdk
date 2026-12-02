# Windows x86 (32-bit) PKCS#11 модуль ба `eid-token-test-windows-x86.zip`

- **Юу:** `windows/third_party/opensc/x86/opensc-pkcs11.dll` — OpenSC 0.26.1-ийн албан ёсны `OpenSC-0.26.1_win32.msi`-ээс
  өөрчлөлтгүй задалсан DLL (MSI SHA-256 `fde5dbd8…cfc7`, DLL SHA-256 `5faa2abf…f427`, PE i386 `0x14c`, Authenticode
  хүчинтэй — SignPath Foundation, x64-тэй ижил гэрчилгээ; хамаарал зөвхөн Windows-ийн системийн DLL). CI x86-д
  `eid-token-check`-ийг `win-x86` self-contained publish хийж `eid-token-test-windows-x86.zip` гаргана (зөвхөн CLI —
  WinUI апп x64 хэвээр); x86 DLL-ийн SHA-256 бэхлэлт (`OPENSC_PKCS11_X86_SHA256`), хориотой файлын шалгалт, хувилбарын
  шалгалт, smoke (exe ба DLL i386 эсэх, 32-bit процесст модуль ачаалагдаж «Токен олдсонгүй» гарах, байхгүй модуль → exit 3).
  `release.yml` x86 zip-ийг `SHA256SUMS` ба release-ийн тайлбарт нэмсэн. `EidTokenTest.Cli.csproj` RID-ээр (`win-x86` →
  x86) модулийг сонгоно.
- **Яагаад:** 32-bit процесстой интеграторууд x64 модулийг ачаалж чадахгүй (модулийн bitness процесстой таарна).
- **Хаана:** `windows/third_party/opensc/`, `windows/src/EidTokenTest.Cli/EidTokenTest.Cli.csproj`,
  `.github/workflows/token-sdk-windows.yml`, `.github/workflows/release.yml`, `README.md` (§3, §5.1, §8, §9), `windows/README.md`.
- **Хэрхэн шалгасан:** MSI-г GitHub-hosted windows-latest дээр `msiexec /a`-аар задалж hash, гарын үсэг, PE, `dumpbin
  /dependents` шалгасан (ижил аргаар x64 MSI-ээс одоогийн x64 hash яг давтагдсан). 0.26.1 release-д GitHub asset digest
  байхгүй (digest гарахаас өмнөх) тул MSI-г Authenticode-оор баталсан. PR CI (x64 + x86).
- **Үлдсэн:** бодит токентой x86 шалгалт (office-win офлайн байсан); x86 WinUI апп хийгээгүй; ARM64 модуль байхгүй.
