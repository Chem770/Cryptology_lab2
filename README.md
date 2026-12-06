# Lab 02 — Ứng dụng chia sẻ ghi chú

Đồ án Nhập môn mã hóa mật mã. Repo này là bản làm việc của nhóm. Bài nộp cuối vẫn là file zip theo cấu trúc trong đề (`project_02_source`, `project_02_report`, `project_02_test`).

Đề gốc: `Lab02 (2).pdf`.

Ngôn ngữ: C++20. Thư viện mã hóa: [libsodium](https://libsodium.gitbook.io/). Các thư viện khai báo trong `vcpkg.json`.

## Ai làm file nào

| Người | Việc | File được sửa |
|---|---|---|
| 1 | AES-256-GCM, khóa từng ghi chú, X25519, bọc khóa, fragment URL | `project_02_source/src/crypto/crypto.cpp`, `project_02_test/test_crypto.cpp` |
| 2 | Đăng ký, đăng nhập, Argon2id, JWT | `project_02_source/src/auth/`, `project_02_test/test_auth.cpp` |
| 3 | Server, lưu bản mã, link tạm, hết hạn, hủy chia sẻ | `project_02_source/src/server/`, `project_02_test/test_share_link.cpp` |
| 4 | CLI và luồng chia sẻ giữa hai user | `project_02_source/src/client/`, `project_02_test/test_e2e.cpp` |

Hợp đồng giữa bốn người nằm ở `docs/api-contract.md` và các header trong `project_02_source/include/note_share/`. Đổi chữ ký hàm thì báo cả nhóm trước.

## Build bản khung

Cần CMake 3.20+ và MSVC, Clang, hoặc GCC. Bản khung chưa cần libsodium.

```powershell
cmake -S . -B build
cmake --build build --config Release
.\build\project_02_source\Release\note_share.exe
```

Khi đã cài vcpkg và muốn chạy test:

```powershell
cmake -S . -B build -DBUILD_TESTS=ON -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## Người 1 bắt đầu từ đâu

1. Cài libsodium qua vcpkg: `vcpkg install libsodium`.
2. Bỏ comment hai dòng `find_package` / `target_link_libraries` trong `project_02_source/CMakeLists.txt`.
3. Viết các hàm trong `src/crypto/crypto.cpp`. Hàm `is_implemented()` đổi thành `return true` khi xong.
4. Chạy `project_02_test/test_crypto.cpp`. Tám test đang skip sẽ chạy thật.

Trong libsodium dùng `crypto_aead_aes256gcm_encrypt` / `crypto_aead_aes256gcm_decrypt` (AES-256-GCM). Kiểm tra `crypto_aead_aes256gcm_is_available()` trước khi mã hóa. Khóa phiên: `crypto_scalarmult` rồi `crypto_generichash` để hai phía ra cùng một khóa 32 byte. Xóa khóa bằng `sodium_memzero`.

`decrypt` và `unwrap_key` ném `std::runtime_error` khi tag sai hoặc khóa sai.
