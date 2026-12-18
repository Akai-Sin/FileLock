# Nâng cấp và kiểm thử FileLock trên Windows

[Trang chính](README.md) · [Hướng dẫn sử dụng](README.txt) · [Định dạng .lock](FORMAT.md)

## Chuyển sang bản Rust hiện tại

`main` chứa ứng dụng, bộ cài và các bài kiểm thử Rust. Bộ cài hoạt động ngoại tuyến. Thư mục dữ liệu người dùng tách biệt với nơi cài ứng dụng. Bản di động vẫn dùng kho của tài khoản Windows hiện tại.

1. Đóng mọi phiên FileLock và Chrome đang dùng hồ sơ cần chuyển. Sao lưu dữ liệu, các tệp đã khóa, thư mục phục hồi, nhật ký giao dịch và kho mật khẩu hiện có. Cất mã dự phòng riêng.
2. Cập nhật tại thư mục đã đăng ký. Nếu đang dùng bộ cài thử nghiệm cũ có mục gỡ riêng, gỡ đúng mục trong Windows Settings. Bộ cài từ chối ghi đè tệp chưa đăng ký. Không xóa thủ công thư mục chứa dữ liệu người dùng.
3. Mở ứng dụng và chọn lại đường dẫn ban đầu. Kiểm tra một bản sao trước. Tệp định dạng 01 vẫn có trình đọc phục hồi. Định dạng 02 bị từ chối. Tệp mới dùng 03. Ứng dụng không tự chuyển đổi tệp khi khởi động.
4. Sau khi mở thành công, đối chiếu nội dung với bản sao độc lập. Nếu cần chuyển sang định dạng mới, giữ bản gốc riêng và khóa lại thư mục đã xác minh.

### Kho mật khẩu

Kho hiện tại là `%LOCALAPPDATA%\FileLock`. Khi chỉ có kho Rust cũ `FileLock-Rust-passwords`, ứng dụng kiểm tra chủ sở hữu, quyền truy cập và `store.guard` trước khi đổi tên. Nếu hai kho cùng tồn tại, ứng dụng dừng chuyển đổi. Giữ nguyên cả hai, sao lưu từng kho riêng và kiểm tra nguồn gốc trước khi xử lý. Không chép đè các bản ghi trùng tên.

DPAPI bảo vệ mật khẩu dùng lại khi khóa. Bản ghi có mã dự phòng còn lưu riêng mật khẩu được mã hóa bằng AES-128-GCM với nonce ngẫu nhiên, khóa 128 bit từ mã và đường dẫn chuẩn hóa làm dữ liệu xác thực. Việc khôi phục dùng mã và bản ghi khớp, không yêu cầu đăng nhập Windows bổ sung. Bản ghi cũ chưa có mã cần mật khẩu gốc và thao tác **ĐỔI MẬT KHẨU** khi thư mục đã mở.

Lần đổi thành công tạo mã mới. Xóa bản ghi tại máy không thu hồi các bản sao đã lưu ở nơi khác. Giữ mật khẩu tương ứng với những tệp cũ còn cần đọc. Không đưa mã, mật khẩu, kho cá nhân hoặc đường dẫn nhạy cảm vào báo cáo lỗi.

<a id="phuc-hoi"></a>
## Khi giao dịch bị gián đoạn

Nếu thấy **CẦN KIỂM TRA**, dừng ghi vào thư mục. Sao lưu toàn bộ trạng thái hiện có. Chọn tệp gốc hoặc đường dẫn tương ứng rồi mở menu chuột phải của **LÀM MỚI TRẠNG THÁI**.

| Lệnh | Khi sử dụng | Kết quả |
| --- | --- | --- |
| KHÔI PHỤC GIAO DỊCH | Còn tệp .lock và cần lấy lại dữ liệu | Giải mã sang `FileLock-recovered-*`, giữ nguyên tệp, nguồn, thư mục phục hồi và nhật ký |
| TIẾP TỤC KHÓA | Nguồn đã vắng, còn thư mục phục hồi và nhật ký `finalize-lock` khớp | Có thể xóa phần phục hồi sau khi xác thực tệp và đối chiếu SHA-256 từng tệp còn lại |
| THỬ LẠI KHÓA | Còn nguồn và nhật ký phù hợp của lần khóa gián đoạn | Kiểm tra loại giao dịch trước khi thử lại |
| XỬ LÝ JOURNAL | Còn dấu `finalize-unlock` nhưng không còn .lock hay .lock-recovery | Giữ dấu giao dịch dưới dạng lịch sử. Cần tự kiểm tra dữ liệu đã mở |

Nếu có dữ liệu mới, khác biệt hoặc thiếu nhật ký, giữ mọi bản và ưu tiên phục hồi riêng. Khi mở khóa thất bại sau khi gỡ ACL, ứng dụng thử khôi phục bảo vệ trên đúng tệp ban đầu. Nếu có cảnh báo, giữ cả tệp đã khóa, dữ liệu đã mở và nhật ký. Không có bảo đảm hoàn tác khi mất điện.

## Phạm vi bảo vệ và hiệu năng

Trên NTFS, thuộc tính chỉ đọc và quy tắc từ chối ghi, sửa thuộc tính và xóa trực tiếp có thể tồn tại sau khi đóng ứng dụng. Khi chọn hoặc làm mới, FileLock kiểm tra ACL đã ghi trước khi giữ lại handle chặn ghi và xóa cho tệp được chọn. Đây là kiểm tra quyền truy cập. Mật khẩu được xác thực riêng. Quyền `DELETE_CHILD` ở thư mục cha có thể cho phép xóa. FileLock không tự sửa ACL thư mục cha.

Khi phục hồi, tối đa 16 luồng ghi và 8 luồng băm xử lý dữ liệu. Trên ổ NTFS cố định có đủ quyền, ứng dụng có thể đồng bộ theo ổ với tối đa 8192 handle chờ. Nếu không thực hiện được, ứng dụng đồng bộ từng tệp. Không tự nâng quyền. Thời gian thử nghiệm trên dữ liệu tổng hợp không dự báo tốc độ của từng máy.

## Kiểm thử và đóng gói

[Workflow Windows](.github/workflows/build-preview.yml) kiểm tra phụ thuộc theo Cargo.lock, quét RustSec, biên dịch cho x64, thử cài đặt, cập nhật và gỡ cài đặt. CI so sánh danh sách tệp và SHA-256 sau giải nén. `FileLock.zip` chứa mã nguồn của commit phát hành. `FileLock-Portable.zip` chứa `FileLock.exe`, `README.txt` và `FORMAT.md`. Bộ cài, bảng SHA-256 và Cargo.lock được cung cấp riêng trong gói CI.

Chạy sau khi chuẩn bị môi trường theo [README](README.md#run-from-source).

```powershell
cargo +stable test --release --locked --no-fail-fast --target x86_64-pc-windows-msvc -- --test-threads=1
cargo +stable check --locked --target x86_64-pc-windows-msvc --no-default-features
```

Chỉ chạy bài sau trong phiên Windows thử nghiệm có thể ghi đè clipboard.

```powershell
cargo +stable test --release --locked --target x86_64-pc-windows-msvc --bin FileLock window::center_edit_tests::password_clipboard_roundtrip_on_ci -- --ignored --exact --test-threads=1
```

Khi chạy thủ công, bật `benchmark` để đo cả giao dịch hệ thống tệp và mã hóa trong bộ nhớ. Tùy chọn publish chỉ phát hành từ main sau khi build và kiểm tra phụ thuộc thành công. Đẩy mã lên main không tự phát hành.

### Mốc kiểm thử trước khi hợp nhất

[CI #112](https://github.com/Akai-Sin/FileLock/actions/runs/49917433417) tại [c26cb67](https://github.com/Akai-Sin/FileLock/commit/c26cb6789ff1f1b694ece64f3676e32e6193547f) đã vượt qua bước build và kiểm tra phụ thuộc. Bài clipboard riêng xác nhận mã mẫu giữ đủ ký tự và dấu gạch nối. SHA-256 của riêng FileLock.exe ở lần chạy đó là `c6d96c00a1bc98616b35e8ce47d677082c5ecd4d3877c619b032a83a49079c3e`. Với build khác, dùng SHA256SUMS.txt của chính lần chạy đó.

### Nghiệm thu thủ công còn cần thực hiện

Dùng thư mục mẫu và bản sao riêng. Kiểm thử tự động dừng tiến trình ở các điểm trong giao dịch chỉ mô phỏng gián đoạn phần mềm.

- Kiểm tra dấu •, HIỆN và ẨN, thứ tự Tab, biểu tượng thư mục, ổ khóa và thanh cuộn nhật ký ở nhiều mức DPI.
- Kiểm tra **Sao chép**, chọn mã bằng chuột, Ctrl+C, Ctrl+V, trường hợp clipboard bận, mã sai và Hủy. Đảm bảo sao chép không tự xác nhận.
- Khởi động lại, thử mã đúng ở đường dẫn gốc, xác nhận mật khẩu được che và tự xóa sau 60 giây khi chưa chỉnh sửa. Kiểm tra lại sau khi đổi mật khẩu và khóa lại.
- Kiểm tra Chrome đang dùng hồ sơ, quyền xóa trong Explorer, phục hồi sang thư mục riêng và đối chiếu SHA-256. Không dùng dữ liệu duy nhất để thử Delete hoặc Shift+Delete.

- Chạy ứng dụng từ thư mục con hoặc mở tệp bằng ứng dụng khác. Kiểm tra cảnh báo khi khóa, bấm **THỬ LẠI** khi tiến trình còn chạy rồi **HỦY**. Xác minh nguồn còn nguyên và chưa có tệp .lock mới. Thoát ứng dụng rồi thử khóa lại. Kiểm tra riêng trường hợp ứng dụng khởi động giữa lúc mã hóa.
