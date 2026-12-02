# Windows: x86-ийг x64 zip дотор — release-д хоёр zip

- **Юу:** тусдаа `eid-token-test-windows-x86.zip`-ийг хассан; x86 `eid-token-check` (win-x86 self-contained) ба x86
  `opensc-pkcs11.dll` (SHA-256 `5faa2abf…f427`), `COPYING`, `OPENSSL-LICENSE.txt` одоо
  `eid-token-test-windows-x64.zip`-ийн `eid-token-test-windows-x64\x86\eid-token-check\`-д. Zip-ийн нэр хэвээр тул
  `releases/latest/download/eid-token-test-windows-x64.zip` холбоос ажилласаар. Release-д: macOS zip, Windows zip,
  `SHA256SUMS`. Хамгаалалт хэвээр, шинэ зам руу: x86 publish, хувилбарын шалгалт, x86 smoke (exe ба DLL i386, 32-bit
  процесст модуль ачаалагдаж «Токен олдсонгүй», байхгүй модуль → exit 3), багцын файл/хориотой файлын шалгалт (`x86\`
  орно), `OPENSC_PKCS11_X86_SHA256` бэхлэлт; x64 шалгалт өөрчлөгдөөгүй.
- **Яагаад:** нэг Windows татац — хэрэглэгч аль zip-ийг авахаа сонгох шаардлагагүй; release-ийн файл цөөрнө.
- **Хаана:** `.github/workflows/token-sdk-windows.yml`, `.github/workflows/release.yml`, `README.md` (татах холбоос, §3,
  §4, §5.1, §8, §9), `windows/README.md`.
- **Хэрхэн шалгасан:** PR CI (`gate`); CI artifact-ийг татаж `x86\eid-token-check\`-ийн агуулга ба DLL-ийн SHA-256-ийг
  тулгасан; release v0.3.0.
- **Үлдсэн:** бодит токентой x86 шалгалт; x86 WinUI апп байхгүй; ARM64 модуль байхгүй.
