# Hợp đồng API

Server lưu bản mã và metadata. Server không nhận plaintext và không nhận khóa ghi chú.

## Định dạng bản mã

`serialize` ghép đúng thứ tự, không thêm độ dài:

```
nonce (12 byte) || ciphertext (N byte) || tag (16 byte)
```

`N` bằng độ dài plaintext. File rỗng vẫn hợp lệ (`N = 0`), tổng độ dài tối thiểu là 28 byte.

## Link tạm

```
/s/{share_id}#k={base64url(note_key)}
```

`share_id` do server tạo. Phần sau `#` do client giữ. Fragment không gửi lên server.

`access_allowed` do người 1 viết. Server của người 3 chỉ gọi hàm này. Hàm trả về true khi đồng thời:

- `revoked == false`
- `now_unix < expires_at_unix`
- `max_views == 0` hoặc `views_used < max_views`
- `require_auth == false` hoặc người gọi đã đăng nhập

Khi tạo link mới, server xóa các share đã hết hạn. Khi mở một link vừa hết hạn, server trả 403 rồi xóa share đó.

## HTTP

Mọi route trừ đăng ký, đăng nhập và mở link công khai đều cần header `Authorization: Bearer <jwt>`. Server gọi `authenticate_header` của người 2.

| Method | Path | Body | Kết quả |
|---|---|---|---|
| POST | `/register` | `username`, `password` | 201, hoặc 409 nếu trùng username |
| POST | `/login` | `username`, `password` | `token` |
| POST | `/notes` | `filename`, `sealed_bytes` | `note_id` |
| GET | `/notes` | | danh sách ghi chú của chủ sở hữu |
| GET | `/notes/{id}` | | `sealed_bytes` nếu đúng chủ |
| DELETE | `/notes/{id}` | | xóa ghi chú và mọi link của nó |
| POST | `/notes/{id}/shares` | `expires_at_unix`, `max_views`, `require_auth` | `share_id` |
| DELETE | `/shares/{share_id}` | | `revoked = true` |
| GET | `/s/{share_id}` | | `sealed_bytes` nếu `access_allowed`, rồi tăng `views_used` |

Ghi chú nằm trong `NoteStore`: `save`, `find`, `list_for`, `remove`. Link nằm trong `ShareStore`: `create`, `find`, `revoke`, `count_view`, `remove_for_note`. Xóa ghi chú thì gọi `remove` rồi `remove_for_note`. Mở link thì `find` share, gọi `access_allowed`, `find` ghi chú, rồi `count_view`.

## Chia sẻ giữa hai user

Mỗi user có một cặp khóa X25519 dài hạn. Public key nằm trên hồ sơ. Secret chỉ ở client.

Mọi giá trị nhị phân trong JSON dùng base64url không padding, qua `to_base64url` và `from_base64url`.

| Method | Path | Body | Kết quả |
|---|---|---|---|
| PUT | `/me/public-key` | `public_key` | lưu khóa public của user đang đăng nhập vào `KeyStore::save_public_key` |
| GET | `/users/{id}/public-key` | | `public_key`, đọc bằng `KeyStore::find_public_key` |
| POST | `/notes/{id}/grants` | `recipient_id`, `sender_public`, `wrapped_key` | lưu `KeyGrant`. `wrapped_key` là `serialize` của bản bọc khóa |
| GET | `/grants` | | các grant của user đang đăng nhập, kèm `sealed_bytes` của ghi chú |

Client gửi khóa bọc bằng `seal_note_key_for`. Mỗi lần chia sẻ tạo một cặp X25519 tạm, dẫn xuất khóa phiên riêng với khóa công khai của người nhận, bọc khóa ghi chú, rồi xóa khóa phiên và khóa bí mật tạm. `sender_public` trong grant là khóa công khai tạm của lần chia sẻ đó. Client nhận bằng `open_note_key`, rồi `decrypt` ghi chú. Server chỉ lưu public key và bản bọc khóa.
