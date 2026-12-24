FileLock | Hướng dẫn sử dụng trên Windows x64

TRƯỚC KHI DÙNG

Giữ một bản sao dữ liệu độc lập và thử khóa, mở khóa trên thư mục mẫu trước. Quá trình khóa có thể xóa thư mục gốc sau khi xác minh. Chừa đủ dung lượng cho dữ liệu tạm và đủ bộ nhớ cho Argon2id (2 GiB ngoài bộ nhớ dùng cho hệ thống và ứng dụng).

Chạy FileLock-Setup.exe để cài ngoại tuyến cho tài khoản hiện tại. Với bản di động, giải nén FileLock-Portable.zip rồi chạy FileLock.exe. FileLock.zip chứa mã nguồn Rust. Cả hai đều lưu cấu hình và bản ghi mật khẩu trong %LOCALAPPDATA%\FileLock.

KHÓA THƯ MỤC

Trước khi khóa, FileLock kiểm tra các tiến trình có tệp thực thi trong thư mục đã chọn và các thư mục con. Nếu có cảnh báo, hãy lưu công việc, thoát ứng dụng được liệt kê rồi bấm THỬ LẠI. HỦY dừng lần khóa này. FileLock cũng kiểm tra tệp đang mở, kể cả khi chỉ đọc. Windows có thể hạn chế việc nhận diện một số tiến trình. FileLock không cưỡng chế tắt ứng dụng.

1. Bấm DUYỆT để chọn thư mục. Đóng ứng dụng đang dùng tệp bên trong. Có thể đặt FileLock.exe cạnh thư mục cần khóa, ví dụ Documents\FileLock.exe và Documents\Tien Profile. Không đặt ứng dụng hoặc bản sao lưu bên trong thư mục sẽ khóa.
2. Bấm KHÓA THƯ MỤC. Lần đầu, nhập và xác nhận mật khẩu tối thiểu 8 ký tự. Các lần khóa sau có thể dùng lại mật khẩu đã lưu cho đường dẫn đó.
3. Khi thấy Lưu mã dự phòng, bấm Sao chép để lấy đủ 8 nhóm, mỗi nhóm 4 ký tự từ 0–9 và A–F. Nếu thấy Thử lại, bấm lại hoặc chọn toàn bộ mã rồi nhấn Ctrl+C.
4. Lưu mã vào trình quản lý mật khẩu riêng. Bấm Tiếp tục rồi nhấn Ctrl+V hoặc nhập lại mã. Có thể bỏ dấu gạch nối. Hủy sẽ dừng thao tác. FileLock không hiển thị lại mã sau khi xác nhận.
5. Sau khi lưu và xác nhận, xóa mã khỏi clipboard và lịch sử sao chép nếu đã bật. Kiểm tra trạng thái và nhật ký trước khi đóng ứng dụng.

MỞ KHÓA VÀ ĐỔI MẬT KHẨU

Chọn tệp .lock hoặc đường dẫn tương ứng. Nhập mật khẩu rồi bấm MỞ KHÓA FILELOCK. Ô nhập hiển thị dấu •. Chỉ bấm HIỆN khi không có người khác nhìn màn hình. Nhấp chuột phải vào LÀM MỚI TRẠNG THÁI để tìm lệnh KIỂM TRA .lock.

Khi quên mật khẩu, chọn đường dẫn ban đầu, bấm Quên mật khẩu dưới nút HIỆN và nhập mã dự phòng. FileLock cần bản ghi khớp trong %LOCALAPPDATA%\FileLock. Khi khôi phục thành công, mật khẩu được điền ở dạng ẩn. Bấm MỞ KHÓA FILELOCK để xác thực tệp. Ô mật khẩu chưa sửa sẽ tự xóa sau 60 giây. Thao tác này không xóa clipboard.

Khi thư mục đã mở và không còn giao dịch dở dang, bấm ĐỔI MẬT KHẨU. Nhập mật khẩu hiện tại và xác nhận mật khẩu mới. Lưu mã mới và kiểm tra lần khóa tiếp theo. Giữ mật khẩu cũ nếu còn bản sao .lock cũ.

XÓA ĐÃ LƯU xóa cả bản khôi phục tương ứng trên máy. Mật khẩu tệp .lock vẫn giữ nguyên. Nếu chưa có mã hoặc mất bản ghi, hãy dùng mật khẩu gốc. Giữ mã tách biệt với bản sao kho mật khẩu. Người có cả hai có thể đọc mật khẩu.

CHROME PROFILE

Chọn thư mục hồ sơ và đường dẫn Chrome nếu ứng dụng không tự tìm thấy. Có thể bật tự mở hồ sơ sau khi mở khóa. Để dọn riêng một hồ sơ, chọn Default hoặc Profile 1, Profile 2… rồi đóng các cửa sổ và ứng dụng nền dùng hồ sơ đó. Các hồ sơ khác có thể tiếp tục chạy. Chọn thư mục User Data sẽ dọn cả cache chung và các hồ sơ được nhận diện. Nếu phát hiện hồ sơ đang bận ở bước kiểm tra trước khi xác nhận, FileLock hiện cảnh báo “Chrome Profile đang được sử dụng” và chưa xóa tệp cache nào. Bấm OK để đóng cảnh báo, lưu công việc, đóng cửa sổ và ứng dụng nền dùng hồ sơ rồi bấm DỌN CACHE lại. Khi chọn User Data, hộp xác nhận hiển thị phạm vi rộng hơn. Cookie, phiên đăng nhập, dữ liệu tiện ích và Service Worker được giữ nguyên. Nếu phát sinh xung đột trong lúc đang dọn, FileLock dừng; có thể một phần cache đã được dọn. Kiểm tra thông báo và nhật ký trước khi thử lại.

KHI THẤY CẦN KIỂM TRA

Giữ nguyên thư mục gốc, .lock, .lock-recovery và nhật ký giao dịch. Sao lưu tất cả trước khi xử lý. Chọn tệp .lock gốc, nhấp chuột phải vào LÀM MỚI TRẠNG THÁI và ưu tiên KHÔI PHỤC GIAO DỊCH để giải mã sang FileLock-recovered-* riêng.

TIẾP TỤC KHÓA có thể xóa dữ liệu phục hồi đã khớp sau khi kiểm tra. Không dùng khi còn dữ liệu khác biệt hoặc chưa xác minh bản sao. THỬ LẠI KHÓA dành cho lần khóa gián đoạn còn nguồn và nhật ký phù hợp. XỬ LÝ JOURNAL chỉ lưu lại dấu vết của lần mở khóa dở dang khi đủ điều kiện. Hãy kiểm tra dữ liệu khôi phục trước.

CẬP NHẬT VÀ GIỚI HẠN

Thoát FileLock trước khi cập nhật hoặc gỡ qua Windows Settings. Giữ bản sao kho mật khẩu. Nếu có cả FileLock-Rust-passwords và FileLock trong %LOCALAPPDATA%, giữ nguyên và sao lưu riêng cả hai. Ứng dụng dừng chuyển kho khi có xung đột.

Tệp mới dùng định dạng 03. Định dạng 01 chỉ hỗ trợ đọc để phục hồi. Định dạng 02 không được hỗ trợ. Xem FORMAT.md đi kèm. Quyền truy cập tùy chỉnh ban đầu không được lưu. Chống xóa nhầm trên NTFS vẫn có giới hạn với quyền thư mục cha và quản trị viên.

Hướng dẫn kỹ thuật và kiểm thử
https://github.com/Akai-Sin/FileLock/blob/main/MIGRATION.md
