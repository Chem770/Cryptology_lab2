# Demo CLI với hai tài khoản trên Windows

Cần `note_share.exe` và `note_server.exe` đã tích hợp xác thực. Bản máy chủ dùng trong demo được ghép từ nhánh `http-server` tại `f1dc1e1` và nhánh `auth-password-jwt` tại `75ebc70`. Dùng địa chỉ loopback và tài khoản thử nghiệm trên một máy chủ mới. Mở ba cửa sổ PowerShell để giữ máy chủ và hai phiên CLI chạy cùng lúc.

## Chuẩn bị

Trong cửa sổ máy chủ, tạo thư mục cho lần demo và một tệp nhị phân thử nghiệm. Thay đường dẫn mẫu bằng đường dẫn tuyệt đối tới các executable đã build.

```powershell
$demo = Join-Path $env:TEMP ('note-share-demo-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $demo
[IO.File]::WriteAllBytes((Join-Path $demo 'demo note.bin'), [byte[]](0..255))
$demo
Set-Location -LiteralPath $demo
& 'C:\path\to\note_server.exe' 8080
```

Trong hai cửa sổ CLI, gán `$demo` bằng đường dẫn vừa in. Dùng `alice` làm `$profile` ở cửa sổ Alice và `bob` ở cửa sổ Bob. Giữ nguyên `$env:LOCALAPPDATA` này khi mở lại CLI của cùng tài khoản.

```powershell
$demo = 'C:\path\printed\above'
$profile = 'alice' # Cửa sổ Bob dùng 'bob'.
$cli = 'C:\path\to\note_share.exe'
$env:LOCALAPPDATA = Join-Path $demo $profile
Set-Location -LiteralPath $demo
& $cli --server http://127.0.0.1:8080
```

## Chạy hai phiên

1. Trong phiên Bob, chạy `register bob`, `login bob`, `list`, rồi `vault init`. Nhập mật khẩu thử nghiệm của Bob mỗi khi CLI hỏi. Giữ phiên Bob đang đăng nhập sau khi CLI báo sẵn sàng nhận chia sẻ.
2. Trong phiên Alice, chạy `register alice`, `login alice`, `vault init`, rồi `upload "demo note.bin"`. Ghi lại mã tệp từ dòng `Uploaded note`. Lệnh `list` hiển thị tệp trong phiên đang đăng nhập.
3. Gõ `exit` ở phiên Alice và mở lại `note_share.exe` với cùng địa chỉ và hồ sơ. Giữ máy chủ cùng phiên Bob đang chạy. Đăng nhập Alice bằng mật khẩu cũ và kiểm tra dòng `Local vault opened.`. Chạy `download <note_id> owner.bin` và `share-user <note_id> bob`. Thay `<note_id>` bằng mã tệp vừa tải lên.
4. Trong phiên Bob, chạy `inbox`, lấy mã chia sẻ rồi chạy `receive <grant_id> receiver.bin` ngay trong phiên đang đăng nhập.
5. Trong phiên Alice, chạy `share-link <note_id> 120 1`. Dùng toàn bộ URL vừa nhận trong phiên Bob với lệnh `open-link <url> linked.bin`. Mở lại URL bằng `open-link <url> second.bin` sẽ bị từ chối vì link chỉ có một lượt mở.

Trong PowerShell, so từng byte của các tệp đã tải và kiểm tra `second.bin` không tồn tại. Ba lệnh `fc.exe` phải báo không có khác biệt.

```powershell
fc.exe /b 'demo note.bin' owner.bin
fc.exe /b 'demo note.bin' receiver.bin
fc.exe /b 'demo note.bin' linked.bin
Test-Path -LiteralPath second.bin
```

## Thử đăng nhập khi thiếu kho khóa

Trong cửa sổ Alice, thoát CLI rồi chạy `$env:LOCALAPPDATA = Join-Path $demo 'alice-without-vault'`. Mở CLI với cùng địa chỉ máy chủ rồi đăng nhập Alice. `list` vẫn thấy mã tệp. Cả `upload "demo note.bin"` và `download <note_id> blocked.bin` đều báo thiếu kho và gợi ý `vault init`. `blocked.bin` không được tạo. Chạy `$env:LOCALAPPDATA = Join-Path $demo 'alice'` để mở kho cũ ở lần đăng nhập sau.

Khi xong demo, gõ `exit` ở hai phiên CLI và nhấn Ctrl+C trong cửa sổ máy chủ. Thư mục `$demo` chứa các kho và tệp của riêng lần demo.
