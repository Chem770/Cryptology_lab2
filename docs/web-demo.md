# Demo web theo yêu cầu mật mã

Trình duyệt chỉ nói chuyện với `note_web` ở cổng 8081. `note_web` mã hóa bằng C++ trên máy local, rồi mới gửi dữ liệu đã mã hóa sang `note_server` ở cổng 8080.

Tab Network của trình duyệt chỉ thấy request tới `127.0.0.1:8081`. Các request nội bộ từ `note_web` sang `note_server` không hiện trong tab đó. Muốn xem máy chủ lưu trữ nhận gì, hỏi thẳng cổng 8080 bằng PowerShell.

## Chạy

Build bản Release. Cổng 8081 phải đang trống. Nếu cổng 8080 đã có `note_server`, script dùng lại máy chủ đó.

```powershell
powershell -ExecutionPolicy Bypass -File .\project_02_source\demo-web.ps1
```

Script tự bật `note_server` ở cổng 8080 và `note_web` ở cổng 8081.

Demo CLI thì khác: chạy `note_server.exe 8080` trước, rồi mở `note_share.exe`.

Trình duyệt mở `http://127.0.0.1:8081`. Chuẩn bị `secret.txt` với nội dung `MAT-KHAU-BI-MAT`. Mở thêm một cửa sổ PowerShell thứ hai để hỏi cổng 8080. Nhấn Enter trong cửa sổ demo để tắt trang web.

## 1. Xác thực

1. Đăng ký `alice` với mật khẩu `alice-pass`.
2. Đăng xuất, đăng nhập lại đúng mật khẩu.
3. Đăng xuất, nhập sai mật khẩu. Trang báo từ chối.
4. Bấm **Đăng ký** lại với `alice`. Trang báo tài khoản đã tồn tại.

Trong Network, request đăng nhập gửi tới `note_web` ở cổng 8081 có mật khẩu, vì trình duyệt đang nói với ứng dụng local. `note_web` chuyển tiếp sang `note_server`. Máy chủ băm mật khẩu bằng pepper và Argon2id, rồi cấp JWT. Mật khẩu gốc không được lưu.

## 2. Mã hóa phía client

1. Đăng nhập `alice`.
2. Chọn `secret.txt`, bấm **Tải lên**.
3. Trong Network, tìm `POST /upload` tới cổng 8081. Request này vẫn chứa file gốc, vì trình duyệt đang gửi file cho ứng dụng web local.
4. Sang PowerShell thứ hai, hỏi máy chủ lưu trữ:

```powershell
$login = Invoke-RestMethod -Method POST -Uri http://127.0.0.1:8080/login -ContentType "application/json" -Body '{"username":"alice","password":"alice-pass"}'
$h = @{ Authorization = "Bearer $($login.token)" }
$list = Invoke-RestMethod -Uri http://127.0.0.1:8080/notes -Headers $h
$id = $list.notes[0].note_id
$note = Invoke-RestMethod -Uri "http://127.0.0.1:8080/notes/$id" -Headers $h
$note.filename
$note.sealed_bytes
$note.sealed_bytes.Contains("MAT-KHAU-BI-MAT")
```

5. Bấm **Tải về**. File tải về đúng nội dung gốc.

`POST /upload` là dữ liệu trình duyệt gửi cho `note_web`. `note_web` mã hóa AES-256-GCM rồi mới `POST /notes` sang cổng 8080 với `filename` và `sealed_bytes`. Dòng cuối của lệnh trên in `False`: máy chủ không chứa `MAT-KHAU-BI-MAT`. Mỗi ghi chú một khóa. Server không có khóa nên không giải được.

## 3. Mã hóa đầu-cuối

1. Đăng xuất. Đăng ký `bob` với mật khẩu `bob-pass`, rồi đăng xuất.
2. Đăng nhập lại `alice`.
3. Ở ghi chú vừa tải, nhập `bob`, bấm **Chia sẻ**.
4. Trong Network, tìm `POST /share-user` tới cổng 8081. Đây là thao tác trên trang web local, chưa phải gói gửi lên máy chủ lưu trữ.
5. Sang PowerShell, đăng nhập Bob vào cổng 8080 rồi xem grant:

```powershell
$bob = Invoke-RestMethod -Method POST -Uri http://127.0.0.1:8080/login -ContentType "application/json" -Body '{"username":"bob","password":"bob-pass"}'
$hb = @{ Authorization = "Bearer $($bob.token)" }
$grants = Invoke-RestMethod -Uri http://127.0.0.1:8080/grants -Headers $hb
$grants.grants[0] | Select-Object sender_id, sender_public, wrapped_key, sealed_bytes
```

6. Đăng nhập `bob` trên trang web, bấm **Nhận**. File về đúng nội dung.

Khi Alice bấm **Chia sẻ**, trình duyệt gửi `POST /share-user` tới `note_web`. `note_web` tạo khóa X25519 tạm, lấy khóa công khai của Bob, tạo khóa phiên riêng cho lần chia sẻ đó, bọc khóa ghi chú, rồi mới gửi grant sang cổng 8080. Lệnh tạo grant gửi `recipient_id`, `sender_public` và `wrapped_key`. Khi Bob hỏi `GET /grants`, máy chủ trả `sender_id`, `sender_public`, `wrapped_key` và `sealed_bytes`. Chỉ vault của Bob mở được gói đó.

## 4. Link tạm, hủy chia sẻ, xóa ghi chú

Mỗi lần mở link thành công, kể cả lệnh `GET /s/{share_id}` trên cổng 8080, đều tính một lượt. Vì vậy phải kiểm tra bản mã trên máy chủ bằng một link riêng, rồi mới tạo link một lượt để mở trên trình duyệt.

1. Đăng nhập `alice`.
2. Đặt thời hạn `120`, số lượt `0`, bấm **Tạo link**. Số lượt `0` nghĩa là không giới hạn. Copy mã link, tức phần giữa `/o/` và `#k=`.
3. Kiểm tra máy chủ chỉ trả bản mã. Thay mã vừa copy vào lệnh dưới:

```powershell
$share = "DAN_MA_LINK_VAO_DAY"
$opened = Invoke-RestMethod -Uri "http://127.0.0.1:8080/s/$share"
$opened.filename
$opened.sealed_bytes
$opened.sealed_bytes.Contains("MAT-KHAU-BI-MAT")
```

Dòng cuối in `False`. Phản hồi chỉ có `filename` và `sealed_bytes`.

4. Tạo link mới: thời hạn `120`, số lượt `1`. Copy toàn bộ URL, gồm `#k=...`.
5. Mở URL đầy đủ. Trình duyệt đọc khóa sau dấu `#` rồi gửi khóa đó cho `note_web` ở cổng 8081. `note_web` hỏi `note_server` bằng mã link, không gửi khóa lên cổng 8080. Lần một tải được file. Mở lại: bị từ chối.
6. Tạo link mới với thời hạn `2`. Chờ hơn 2 giây rồi mở: bị từ chối vì hết hạn.
7. Tạo link mới, tick **Cần đăng nhập**. Đăng xuất rồi mở link: bị từ chối. Đăng nhập rồi mở: tải được file.
8. Tạo link mới, bấm **Hủy link**, rồi mở lại: bị từ chối.
9. Bấm **Xóa**. Ghi chú biến khỏi danh sách.

Phần `#k=` không nằm trong request HTTP mà trình duyệt gửi khi mở trang. Khóa chỉ được `note_web` dùng trên máy local để giải mã bản mã nhận từ cổng 8080.

Vault của lần demo nằm trong thư mục tạm, tách khỏi hồ sơ thật trên máy.
