FileLock — Rust Native

Cài đặt: chạy FileLock-Setup.exe (Rust Native, ngoại tuyến, không cần Python/Rust/PowerShell). Chọn thư mục FileLock, tùy chọn shortcut Desktop và mở ứng dụng. Cập nhật tại thư mục đã đăng ký sau khi thoát FileLock. Gỡ cài đặt từ Windows Settings; giữ mọi dữ liệu cá nhân, mật khẩu và tệp .lock. Bản portable: giải nén FileLock.zip và chạy FileLock.exe.

Sử dụng: chọn thư mục, nhập mật khẩu tối thiểu 8 ký tự và xác nhận khóa. Mở khóa bằng cách chọn thư mục hoặc .lock, nhập mật khẩu rồi chọn MỞ KHÓA. Kiểm tra .lock để xác thực hoặc chọn phục hồi riêng khi có xung đột. ACL được xử lý tự động; ACL tùy chỉnh ban đầu không được lưu. Giữ bản sao độc lập. Anti-Delete không chống được mọi quản trị viên.

Định dạng .lock khi khóa mới: Rust revision 03, Argon2id 2 GiB, AES-256-GCM xác thực từng khối, HKDF-SHA256, TAR tối đa 1 TiB. Không tạo revision 01 nữa; giữ trình đọc revision 01 chỉ để phục hồi archive đã tạo bằng bản Rust trước đó. Revision 02 không hỗ trợ. Không phát triển tương thích Python hoặc nhập cấu hình/ACL Python. Xem FORMAT.md. Mở khóa sử dụng tối đa 16 worker ghi tệp nhỏ; vẫn xác thực archive, kiểm tra SHA-256 và đồng bộ dữ liệu trước khi xóa archive. Nếu tiến trình đã có quyền flush volume NTFS cục bộ, gom đồng bộ theo volume; nếu không có quyền hoặc flush volume lỗi, dùng flush từng tệp. Không tự yêu cầu quyền quản trị. Nhật ký hiển thị chế độ thực tế.

Build: cargo build --release --target x86_64-pc-windows-msvc. CI đóng gói FileLock.zip. Bản mặc định bật khóa/mở khóa thật; --no-default-features chỉ sao lưu/khôi phục bản sao. Chưa nghiệm thu đầy đủ Windows.

Lần khóa đầu: nhập mật khẩu và xác nhận lại. Những lần khóa sau: để trống ô mật khẩu, FileLock tự dùng mật khẩu đã lưu bằng DPAPI. Mở khóa và KIỂM TRA .lock vẫn xác thực mật khẩu của tệp. Nếu quên, chọn đúng đường dẫn gốc, bấm Quên mật khẩu dưới HIỆN và xác minh Windows Hello. FileLock điền bản lưu ở dạng ẩn trong 60 giây hoặc đến khi bạn chỉnh sửa. Bấm MỞ KHÓA FILELOCK để mở. Không tự mở hoặc đổi mật khẩu. Tính năng này cần bản lưu DPAPI còn đọc được của tài khoản Windows hiện tại. Nếu đã mất bản lưu, cần mật khẩu gốc. Không chia sẻ PIN Windows với người khác.

Dữ liệu ứng dụng nằm tại %LOCALAPPDATA%\FileLock\Vault. Đóng các bản cũ trước lần chạy đầu. Kho FileLock-Rust-passwords được di chuyển nguyên thư mục, giữ mật khẩu, hồ sơ ACL và cài đặt. FileLock không nhập settings.json của Python. Nếu có cả hai kho, ứng dụng không trộn hoặc ghi đè. Hãy sao lưu cả hai và kiểm tra trước khi tiếp tục. Sau khi khôi phục thành công, lưu mật khẩu đã xác thực cho đúng thư mục khôi phục. ĐỔI MẬT KHẨU khi đã mở khóa; XÓA ĐÃ LƯU để thiết lập lại lần khóa sau. DPAPI không chống được mã độc chạy dưới cùng tài khoản Windows. Không dùng lại archive 02 trong app mới.

Anti-Delete bổ sung chặn ghi thuộc tính/EA của archive. Nếu thư mục cha có DELETE_CHILD, app cảnh báo có thể bị vượt qua khi đóng app; không tự sửa ACL thư mục cha. Giữ bản sao dự phòng.

Anti-Delete: chống xóa nhầm trực tiếp tệp .lock và ghi sửa thông thường. Không xử lý xóa thư mục cha, Administrator hay API cố tình bỏ readonly. Không chỉnh ACL thư mục cha. Tự giữ lại handle của archive đã bảo vệ khi khởi động, chọn đường dẫn hoặc làm mới, nếu hồ sơ ACL khớp. Giữ bản sao độc lập.

Giao diện: DUYỆT mở hộp thoại kết hợp tại This PC với hai hành động Chọn thư mục và Chọn tệp .lock như bản Python. Không có popup hỏi loại đường dẫn. Trạng thái mật khẩu hiển thị sự tồn tại của hồ sơ DPAPI, không xác thực mật khẩu; lúc khóa app vẫn kiểm tra bản ghi. Nhật ký có thời gian địa phương.

Hộp thoại xác nhận sử dụng màu FileLock, mặc định Không/Hủy cho thao tác thay đổi dữ liệu; nếu không khởi tạo được sẽ dùng hộp thoại Windows. Không tự xác nhận thao tác xóa dữ liệu chính.

KIỂM TRA .lock vẫn có thể mở qua nhấp chuột phải nút LÀM MỚI TRẠNG THÁI để giữ bố cục chính như bản Python.

Lần đầu khóa hiện hộp thoại tạo mật khẩu; lần khóa sau tự dùng mật khẩu lưu. Mở khóa có thể nhập ở ô chính hoặc cửa sổ mật khẩu. Đổi mật khẩu sử dụng hộp thoại ba ô như bản Python. Chỉ đổi khi thư mục đã mở và không còn giao dịch chưa hoàn thành.

Khi CẦN KIỂM TRA, thao tác thường bị vô hiệu; các thao tác khôi phục giao dịch Rust nằm trong menu chuột phải LÀM MỚI TRẠNG THÁI. Không xóa dữ liệu xung đột.

Khóa thư mục: Chrome chạy ở hồ sơ không liên quan không tự động chặn thao tác. Nếu tệp nguồn bị sử dụng, FileLock kiểm tra xung đột, cho phép yêu cầu Chrome liên quan đóng bình thường sau khi xác nhận hoặc chọn THỬ LẠI; không cưỡng chế tắt tiến trình. Nếu đã có archive/journal hoặc xác minh thất bại, giữ nguyên dữ liệu để phục hồi. Dọn cache vẫn yêu cầu đóng Chrome trong bản này.

PHỤC HỒI GIAO DỊCH: Khi CẦN KIỂM TRA, chọn tệp .lock gốc và bấm KHÔI PHỤC GIAO DỊCH để giải mã sang thư mục riêng, giữ archive, .lock-recovery, nguồn và journal. TIẾP TỤC KHÓA chỉ hoàn tất xóa phần recovery khi journal finalize-lock khớp, đường dẫn gốc không tồn tại, archive xác thực và toàn bộ dữ liệu còn lại khớp SHA-256. Nếu thiếu journal, có dữ liệu mới hoặc không xác minh được, giữ mọi bản và phục hồi riêng. Không tự dọn khi khởi động.

Nếu còn thư mục gốc và journal nhưng không còn archive/recovery: THỬ LẠI KHÓA (engine kiểm tra journal sao lưu); XỬ LÝ JOURNAL lưu journal finalize-unlock hợp lệ sang lịch sử, không xóa dữ liệu. Kiểm tra và sao lưu dữ liệu độc lập trước khi xác nhận vì không thể đối chiếu với archive đã mất.

Nếu hoàn tất mở khóa thất bại sau gỡ ACL, FileLock thử khôi phục ACL chống xóa theo hồ sơ cũ và đúng nhận dạng archive. Nếu không thể, báo cảnh báo; giữ archive, thư mục và journal. Không sửa ACL của tệp thay thế. Không bảo đảm rollback khi mất điện đột ngột.

Kiểm thử Windows bổ sung dừng cưỡng chế tiến trình con tại checkpoint thật khi khóa/mở khóa, trên dữ liệu mẫu riêng. Kiểm tra khả năng tiếp tục giao dịch; không mô phỏng mất điện ổ đĩa và không bảo đảm rollback ACL khi tiến trình bị dừng đột ngột.
