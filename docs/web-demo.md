# Demo web theo yêu cầu mật mã

Chạy một lệnh, mở trình duyệt, bấm theo 4 phần của đề. Mã hóa vẫn làm bằng C++ trên máy local. Mở tab Network của trình duyệt trong suốt buổi demo.

## Chạy

Build bản Release, rồi chỉ chạy demo web khi không cần bật thêm máy chủ bằng tay:

```powershell
powershell -ExecutionPolicy Bypass -File .\demo-web.ps1
```

Script tự bật `note_server` ở cổng 8080 và `note_web` ở cổng 8081. Nếu cổng 8080 đã có máy chủ, script dùng lại máy chủ đó và không bật thêm tiến trình thứ hai.

Demo CLI thì khác: chạy `note_server.exe 8080` trước, rồi mở `note_share.exe`. Không chạy `demo-web.ps1` song song với bước CLI nếu không cần trang web.

Trình duyệt mở `http://127.0.0.1:8081`. Chuẩn bị `secret.txt` với nội dung `MAT-KHAU-BI-MAT`. Nhấn Enter trong PowerShell để tắt demo.

## 1. Xác thực

1. Đăng ký `alice` với mật khẩu `alice-pass`.
2. Đăng xuất, đăng nhập lại đúng mật khẩu.
3. Đăng xuất, nhập sai mật khẩu. Trang báo từ chối.
4. Bấm **Đăng ký** lại với `alice`. Trang báo tài khoản đã tồn tại.

Server băm mật khẩu bằng pepper và Argon2id, rồi cấp JWT. Mật khẩu gốc không được lưu.

## 2. Mã hóa phía client

1. Đăng nhập `alice`.
2. Chọn `secret.txt`, bấm **Tải lên**.
3. Trong Network, mở `POST /notes`. Body chỉ có `filename` và `sealed_bytes`, không có chữ `MAT-KHAU-BI-MAT`.
4. Bấm **Tải về**. File tải về đúng nội dung gốc.

Máy local mã hóa AES-256-GCM trước khi file rời máy. Mỗi ghi chú một khóa. Server không có khóa nên không giải được.

## 3. Mã hóa đầu-cuối

1. Đăng xuất. Đăng ký `bob` với mật khẩu `bob-pass`, rồi đăng xuất.
2. Đăng nhập lại `alice`.
3. Ở ghi chú vừa tải, nhập `bob`, bấm **Chia sẻ**.
4. Trong Network, request grant chỉ có `recipient_id`, `sender_public` và `wrapped_key`.
5. Đăng nhập `bob`, bấm **Nhận**. File về đúng nội dung.

Alice tạo khóa X25519 tạm, lấy khóa công khai của Bob, tạo khóa phiên riêng cho lần chia sẻ đó, rồi bọc khóa ghi chú. Chỉ vault của Bob mở được gói đó.

## 4. Link tạm, hủy chia sẻ, xóa ghi chú

1. Đăng nhập `alice`.
2. Đặt thời hạn `120`, số lượt `1`, bấm **Tạo link**. Chỉ URL đầy đủ, gồm `#k=...`.
3. Trong Network, request lên server không chứa `#k=`.
4. Mở link lần một: tải được file. Mở lại: bị từ chối.
5. Tạo link mới với thời hạn `2`. Chờ hơn 2 giây rồi mở: bị từ chối vì hết hạn.
6. Tạo link mới, tick **Cần đăng nhập**. Đăng xuất rồi mở link: bị từ chối. Đăng nhập rồi mở: tải được file.
7. Tạo link mới, bấm **Hủy link**, rồi mở lại: bị từ chối.
8. Bấm **Xóa**. Ghi chú biến khỏi danh sách.

Vault của lần demo nằm trong thư mục tạm, tách khỏi hồ sơ thật trên máy.
