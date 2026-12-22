# Lab 02 — Ứng dụng chia sẻ ghi chú

Đồ án Nhập môn mã hóa mật mã. Ứng dụng mã hóa ghi chú trên máy người dùng trước khi gửi lên máy chủ.

Cấu trúc bài nộp:

- `project_02_source`: mã nguồn, CMake, thư viện và hướng dẫn chạy
- `project_02_report`: báo cáo PDF
- `project_02_test`: kiểm thử

Ngôn ngữ: C++20. Thư viện mã hóa bắt buộc: libsodium. Các thư viện khác khai báo trong `project_02_source/vcpkg.json`.

## Yêu cầu

- CMake 3.20 trở lên
- Trình biên dịch C++20: MSVC, GCC hoặc Clang
- vcpkg ở chế độ manifest
- Python 3 nếu chạy kiểm thử

Cấu hình bằng toolchain của vcpkg để lấy đúng baseline. `cpp-httplib` phải là bản 0.58.0 vì client gọi `httplib::encode_uri_component`. Bản cũ như 0.18.7 không có hàm này. Nếu máy đã cài bản cũ, xóa `vcpkg_installed` rồi cấu hình lại.

Giải nén bài nộp, rồi mở terminal tại thư mục chứa ba thư mục chính.

Trên Windows, nếu PowerShell báo không nhận ra `cmake` hoặc `ctest`, mở **Developer PowerShell for VS**. Đặt `VCPKG_ROOT` tới thư mục vcpkg trước khi cấu hình. Với Visual Studio, đường dẫn thường là `C:\Program Files\Microsoft Visual Studio\<phiên bản>\Community\VC\vcpkg`.

## Biên dịch

```powershell
cmake -S project_02_source -B build -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
cmake --build build --config Release
```

Trên Windows, chương trình nằm ở `build\Release\`.

## Chạy demo dòng lệnh

Mở máy chủ ở một cửa sổ:

```powershell
.\build\Release\note_server.exe 8080
```

Mở CLI ở cửa sổ khác:

```powershell
.\build\Release\note_share.exe --server http://127.0.0.1:8080
```

Hướng dẫn hai tài khoản: [docs/cli-demo.md](docs/cli-demo.md).

## Chạy demo web

Cổng 8081 phải đang trống. Script tự bật trang web ở cổng 8081. Nếu cổng 8080 chưa có máy chủ, script cũng bật `note_server`; nếu cổng 8080 đã mở, script dùng lại máy chủ đó.

```powershell
powershell -ExecutionPolicy Bypass -File .\project_02_source\demo-web.ps1
```

Trình duyệt mở `http://127.0.0.1:8081`. Hướng dẫn demo: [docs/web-demo.md](docs/web-demo.md).

## Kiểm thử

Cần Python 3. `BUILD_TESTS=ON` chạy cả unit test và E2E, tổng cộng 75 kiểm thử.

```powershell
cmake -S project_02_source -B build -DBUILD_TESTS=ON -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## Tài liệu thêm

- Hợp đồng API: [docs/api-contract.md](docs/api-contract.md)
- Demo web: [docs/web-demo.md](docs/web-demo.md)
- Demo CLI: [docs/cli-demo.md](docs/cli-demo.md)
