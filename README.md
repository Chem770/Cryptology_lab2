# Lab 02 — Ứng dụng chia sẻ ghi chú

Đồ án Nhập môn mã hóa mật mã. Repo này là bản làm việc của nhóm. Bài nộp cuối vẫn là file zip theo cấu trúc trong đề (`project_02_source`, `project_02_report`, `project_02_test`).

Đề gốc: `Lab02 (2).pdf`.

Ngôn ngữ: C++20. Thư viện mã hóa: [libsodium](https://libsodium.gitbook.io/). Các thư viện khai báo trong `vcpkg.json`.

[Demo web cho giảng viên](docs/web-demo.md)

[Hướng dẫn demo CLI với hai tài khoản trên Windows](docs/cli-demo.md)

## Hợp đồng công việc

Đổi chữ ký hàm thì báo cả nhóm trước. Chi tiết request nằm ở `docs/api-contract.md`.

### Đã xong

| Phần | Gồm | File |
|---|---|---|
| Người 1 | AES-256-GCM, khóa từng ghi chú, X25519, bọc khóa, fragment URL, `access_allowed` | `src/crypto/crypto.cpp`, `src/share/access.cpp` |
| Phụ cho người 4 | `seal_note_key_for`, `open_note_key`, `to_base64url`, `from_base64url` | `src/crypto/crypto.cpp` |
| Phụ cho người 3 | `KeyStore`, `NoteStore`, `ShareStore`, `create_share_id` | `src/server/key_store.cpp`, `src/server/note_store.cpp`, `src/server/share_store.cpp` |

Ba file kho không viết lại. Người 3 chỉ gọi.

### Còn lại

| Người | Việc còn lại | File được sửa |
|---|---|---|
| 2 | Đăng ký, đăng nhập, Argon2id, JWT, `authenticate_header` | `project_02_source/src/auth/`, `project_02_test/test_auth.cpp` |
| 3 | HTTP server. Ghi chú gọi `NoteStore`, link gọi `ShareStore`, khóa gọi `KeyStore`. Route cần đăng nhập gọi `authenticate_header`. Mở link gọi `access_allowed`, rồi `count_view` | file HTTP mới trong `project_02_source/src/server/`, `project_02_test/test_server.cpp` |
| 4 | CLI. Upload gọi `encrypt`, tải gọi `decrypt`, chia sẻ gọi `seal_note_key_for`, nhận gọi `open_note_key` | `project_02_source/src/client/`, `project_02_test/test_e2e.cpp` |

## Build bản khung

Cần CMake 3.20+ và MSVC, Clang, hoặc GCC. Bản khung chưa cần libsodium.

```powershell
cmake -S . -B build
cmake --build build --config Release
.\build\project_02_source\Release\note_share.exe
```

Cấu hình bằng toolchain của vcpkg ở chế độ manifest, để lấy đúng baseline trong `vcpkg.json`.
`cpp-httplib` cần bản 0.58.0 vì client gọi `httplib::encode_uri_component`. Bản cũ như 0.18.7 không có hàm này.

Khi đã cài vcpkg và muốn chạy test:

```powershell
cmake -S . -B build -DBUILD_TESTS=ON -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

`BUILD_TESTS=ON` chạy cả unit test và E2E. Cần Python 3. Dùng đúng thư viện trong `vcpkg.json`; `cpp-httplib` phải là bản có `encode_uri_component`, bản đang dùng là 0.58.0.

## Người 1 bắt đầu từ đâu

1. Cài libsodium qua vcpkg: `vcpkg install libsodium`.
2. Bỏ comment hai dòng `find_package` / `target_link_libraries` trong `project_02_source/CMakeLists.txt`.
3. Viết các hàm trong `src/crypto/crypto.cpp`. Hàm `is_implemented()` đổi thành `return true` khi xong.
4. Viết `access_allowed` trong `src/share/access.cpp`. Hàm `rules_implemented()` đổi thành `return true` khi xong. `max_views == 0` nghĩa là không giới hạn lượt. Hết hạn khi `now_unix >= expires_at_unix`.
5. Chạy `test_crypto.cpp` và `test_share_link.cpp`. Các test đang skip sẽ chạy thật.

Trong libsodium dùng `crypto_aead_aes256gcm_encrypt` / `crypto_aead_aes256gcm_decrypt` (AES-256-GCM). Kiểm tra `crypto_aead_aes256gcm_is_available()` trước khi mã hóa. Khóa phiên: `crypto_scalarmult` rồi `crypto_generichash` để hai phía ra cùng một khóa 32 byte. Xóa khóa bằng `sodium_memzero`.

`decrypt` và `unwrap_key` ném `std::runtime_error` khi tag sai hoặc khóa sai.
