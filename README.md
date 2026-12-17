# FileLock

FileLock mã hóa thư mục trên Windows x64 thành một tệp `.lock`. Ứng dụng và bộ cài đều viết bằng Rust. Bạn có thể quản lý thư mục thông thường hoặc mở Chrome với hồ sơ riêng sau khi giải mã.

**Bản thử nghiệm.** Thao tác khóa có thể xóa thư mục gốc sau khi xác minh bản mã hóa. Hãy thử với bản sao và giữ một bản sao lưu độc lập trước khi dùng cho dữ liệu quan trọng.

[Hướng dẫn sử dụng](README.txt) · [Nâng cấp và kiểm thử](MIGRATION.md) · [Định dạng tệp](FORMAT.md) · [GitHub Actions](https://github.com/Akai-Sin/FileLock/actions/workflows/build-preview.yml)

## Bắt đầu

- **Cài đặt** bằng `FileLock-Setup.exe` cho tài khoản Windows hiện tại hoặc giải nén `FileLock.zip` và chạy `FileLock.exe`. Bộ cài hoạt động ngoại tuyến.
- **Khóa** bằng cách chọn thư mục, đóng các ứng dụng đang sử dụng dữ liệu rồi bấm **KHÓA THƯ MỤC**. Lần đầu, đặt mật khẩu tối thiểu 8 ký tự và xác nhận mã dự phòng. FileLock có thể tự dùng lại mật khẩu đã lưu cho lần khóa sau.
- **Mở khóa** bằng cách chọn tệp `.lock`, nhập mật khẩu và bấm **MỞ KHÓA FILELOCK**. Nút **HIỆN** cho phép xem mật khẩu đang nhập.
- **Đổi mật khẩu** khi thư mục đang mở và không có giao dịch dở dang. Lưu mã mới trước khi khóa lại. Bản sao tệp đã khóa từ trước vẫn cần mật khẩu tương ứng lúc tạo.

### Khi ứng dụng còn chạy

Trước khi khóa, FileLock kiểm tra các tiến trình có tệp thực thi trong thư mục đã chọn và các thư mục con. Nếu có cảnh báo, hãy lưu công việc, thoát ứng dụng được liệt kê rồi bấm THỬ LẠI. HỦY dừng lần khóa này. FileLock cũng kiểm tra tệp đang mở, kể cả khi chỉ đọc. Windows có thể hạn chế việc nhận diện một số tiến trình. FileLock không cưỡng chế tắt ứng dụng.

## Mã dự phòng

Trong **Lưu mã dự phòng**, bấm **Sao chép** để lấy đủ 8 nhóm ký tự hoặc chọn văn bản rồi nhấn **Ctrl+C**. Lưu mã trong trình quản lý mật khẩu bên ngoài thư mục cần khóa. Bấm **Tiếp tục** và dán bằng **Ctrl+V** để xác nhận. Sau đó xóa mã khỏi clipboard và lịch sử sao chép nếu có.

Khi quên mật khẩu, chọn đúng đường dẫn ban đầu rồi bấm **Quên mật khẩu** dưới nút **HIỆN**. Cần cả mã và bản ghi tương ứng trong `%LOCALAPPDATA%\FileLock`. FileLock điền mật khẩu ở dạng ẩn để bạn chủ động mở khóa. Ô chưa chỉnh sửa sẽ tự xóa sau 60 giây. Clipboard có thể vẫn còn mã.

**Ai có cả mã và bản ghi đều có thể khôi phục mật khẩu.** Cất riêng hai thứ này. Xóa bản ghi sẽ mất khả năng khôi phục từ bản ghi đó. Nếu chưa từng được cấp mã, bạn cần mật khẩu gốc.

## Bảo vệ dữ liệu

- Tệp mới dùng định dạng 03 với Argon2id cần 2 GiB bộ nhớ và AES-256-GCM xác thực từng khối. Bản 01 chỉ đọc để phục hồi. Bản 02 không được hỗ trợ.
- Windows DPAPI bảo vệ mật khẩu dùng lại trên máy. Bản khôi phục riêng dùng AES-128-GCM với khóa ngẫu nhiên 128 bit và gắn với đường dẫn. Mã không nằm trong tệp `.lock`.
- Trên NTFS, FileLock hạn chế ghi và xóa trực tiếp tệp. Quyền xóa từ thư mục cha, quản trị viên hoặc phần mềm độc hại chạy cùng tài khoản vẫn có thể gây mất dữ liệu. Trên hệ thống tệp khác, bảo vệ chỉ có hiệu lực trong phiên.
- Nếu thấy **CẦN KIỂM TRA**, giữ nguyên tệp, thư mục và nhật ký giao dịch. Làm theo [hướng dẫn phục hồi](MIGRATION.md#phuc-hoi) trước khi thử lại.

## Biên dịch

Dùng Windows x64, Rust stable MSVC, Visual Studio C++ Build Tools, Windows SDK, Perl và NASM cho OpenSSL đi kèm mã nguồn. Chạy từ thư mục gốc trong môi trường MSVC.

```powershell
cargo +stable build --release --locked --target x86_64-pc-windows-msvc --bin FileLock
```

Tệp thực thi nằm trong `target\x86_64-pc-windows-msvc\release`. Tính năng mặc định cho phép hoàn tất khóa và mở khóa. Dùng `--no-default-features` để thử chế độ tạo và phục hồi bản sao. Xem [quy trình CI](.github/workflows/build-preview.yml) để đóng gói bộ cài, chạy kiểm thử và tạo bảng SHA-256.
