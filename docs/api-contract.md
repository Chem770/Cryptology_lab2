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

## Chia sẻ giữa hai user

Mỗi user có một cặp khóa X25519 dài hạn. Public key nằm trên hồ sơ. Secret chỉ ở client.

1. Alice tính `session = derive_session_key(alice_secret, bob_public)`.
2. Alice gửi `wrap_key(session, note_key)` kèm `alice_public`.
3. Alice gọi `wipe` cho `session`.
4. Bob tính `session = derive_session_key(bob_secret, alice_public)`, `unwrap_key`, giải mã ghi chú, rồi `wipe` session.

Hai phía phải ra cùng một `session`. Server chỉ lưu public key và bản bọc khóa.
