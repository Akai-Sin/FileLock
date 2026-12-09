FILELOCK — BẢN THỬ NGHIỆM NATIVE RUST
====================================

ĐÂY LÀ BẢN CHUYỂN ĐỔI MỘT PHẦN, CHƯA PHẢI FILELOCK HOÀN CHỈNH.
Chỉ thử bằng dữ liệu mẫu. Tạo bản mã hóa và khôi phục bản sao KHÔNG xóa nguồn.
Chưa thay thế được quy trình khóa/mở khóa đầy đủ của bản Python.
Bản mã mới chưa nghiệm thu Windows. Không có EXE dựng sẵn.
Bản gốc được giữ nguyên trong legacy\FileLock-legacy.zip, bao gồm Tkinter và
WinUI thử nghiệm. Giải nén bản cũ vào thư mục riêng nếu cần tiếp tục sử dụng.

1. KIẾN TRÚC
- src/window.rs: cửa sổ Win32 qua windows-sys (windows-rs), 5 bảng bố cục,
  nền xanh đen, biểu tượng ICO gốc, nút owner-draw và trường nhập native,
  mật khẩu ẩn/hiện, nhật ký, 75 điểm sáng chuyển động, thanh cuộn.
- src/renderer.rs: Direct2D DC render target kết xuất gradient và thẻ nền;
  GDI vẽ chữ, icon và điểm sáng, fallback nếu Direct2D lỗi. Không triển khai
  Windows.UI.Composition, Direct3D/DXGI swap chain hoặc DirectWrite riêng.
  Không cam kết tăng tốc GPU trên mọi driver/Remote Desktop.
- src/layout.rs: tọa độ 1060x930, tỷ lệ hai cột, kích thước và bảng màu lấy
  từ App.layout của FileLock.py. Native control/font/icon có thể khác pixel;
  gradient chia dải, điểm sáng và hover chưa giống nguyên bản hoàn toàn.
- src/crypto.rs: mã hóa/kiểm tra luồng TAR, AES-256-GCM với OpenSSL vendored,
  scrypt N=131072 r=8 p=1, key 32 byte, salt 16 byte, nonce 12 byte, tag 16
  byte, AAD=header đầy đủ, giới hạn 60 GiB. RAM đệm theo khối 4 MiB; không
  ghi plaintext trong chức năng xác thực. Chưa xác nhận bằng Rust compiler.
  src/folder.rs tạo TAR streaming từ thư mục, xác thực archive trước khi
  publish; khôi phục bản sao hai lượt GCM vào thư mục DACL riêng. Không xóa
  nguồn hoặc archive; giữ bản tạm và journal nếu có lỗi. Anti-delete chỉ trong phiên.
  src/win_fs.rs kiểm tra reparse/EFS/offline, hardlink, ADS, giữ handle cha,
  tạo vùng khôi phục với DACL user+SYSTEM và rename theo handle.
  src/dpapi.rs và password_store.rs quản lý mật khẩu mã hóa DPAPI, lưu riêng
  trong %LOCALAPPDATA%\FileLock-Rust-passwords. Không ghi settings Python.
  src/chrome.rs mở Chrome Profile hiện hữu sau xác minh WinVerifyTrust.
  src/archive_guard.rs giữ handle chống ghi/xóa trong phiên ứng dụng.
  src/journal.rs ghi marker thao tác trước khi tạo bản tạm.
- Không tự đóng Chrome, không chỉnh ACL nguồn, không xóa nguồn hoặc archive,
  không dọn cache, không auto-launch, chưa phục hồi giao dịch tự động. Nút
  chưa hoàn thiện bị vô hiệu hóa. Bản Rust không gọi Python/C# lúc chạy.

2. BUILD TRÊN WINDOWS 10/11 x64
Cài Rust stable x64 MSVC: https://rustup.rs/
Cài Visual Studio Build Tools, workload Desktop development with C++ và
Windows SDK: https://visualstudio.microsoft.com/downloads/
Cài Perl và NASM cho OpenSSL vendored:
https://strawberryperl.com/ và https://www.nasm.us/
Đảm bảo các chương trình có trong PATH. Target x86_64-pc-windows-msvc.
Rust phải đủ mới để đáp ứng toàn bộ dependency đã resolve.

Giải nén cả ZIP vào thư mục mới; nhấp đúp Build_EXE.bat. Script thử phát
hiện Visual Studio và nạp VsDevCmd. Nếu thất bại, chạy từ x64 Native Tools
Command Prompt. Lần đầu cần mạng, tạo Cargo.lock với sự chấp thuận của bạn.
Chưa cung cấp Cargo.lock vì môi trường tạo gói không có cargo và không truy
cập được crates.io. Các dependency trực tiếp được pin phiên bản; cần kiểm
tra dependency gián tiếp, license, checksum và advisory trước lần build sau.
Chạy lại Build_EXE.bat sau khi review Cargo.lock. Script chạy cargo test
--locked (tuần tự để hạn chế RAM scrypt) và cargo build --release --locked.
Chỉ copy EXE khi cả hai lệnh thành công; không ghi đè dist\FileLock.exe cũ.
Nếu có lỗi compile, bản chưa build được; không bỏ qua lỗi test.

3. KIỂM TRA GIAO DIỆN
Chạy dist\FileLock.exe: khung Windows gốc, màu tối nếu hỗ trợ, animation
hệ thống giữ nguyên. Native dark caption trên Windows 10 phụ thuộc build.
Chạy Preview_Frameless.bat: thử vùng client mở rộng vào title bar thông qua
DWM, giữ WS_OVERLAPPEDWINDOW, không tự sửa alpha hoặc tắt animation DWM.
Khung này chưa nghiệm thu; nếu nhấp nháy hoặc caption không hiển thị, trở
về chạy EXE thông thường. Preview_GDI.bat ép dùng fallback GDI.
Kiểm tra mở app, minimize/restore, maximize/restore, DPI 100/125/150%,
scroll, kéo resize, đa màn hình và Chrome Remote Desktop. Không giả định
chuyển sang Rust sẽ tự động hết lỗi nhấp nháy/giật ngang.

4. KIỂM TRA VÀ KHÔI PHỤC TỆP .lock MẪU
Chọn DUYỆT -> Không (chọn tệp .lock) -> tests\fixtures\python-v1.lock.
Mật khẩu mẫu công khai: Fixture-mật-khẩu-2026
Nhấn KIỂM TRA TỆP .lock, không ghi plaintext, không sửa archive. Kết quả
mong đợi: xác thực 10240 byte TAR, SHA-256 ghi trong fixtures\fixture.json.
Thử mật khẩu sai. Các tệp mẫu không chứa dữ liệu riêng.

- TẠO BẢN MÃ HÓA: chọn thư mục mẫu, nhập mật khẩu >=8 ký tự hai lần,
  mỗi lần nhấn nút. Kết quả dự kiến là thư mục gốc vẫn tồn tại và xuất hiện
  tệp .lock ở cùng thư mục cha. Không ghi đè tệp đã tồn tại.
- KHÔI PHỤC BẢN SAO: chọn tệp .lock, nhập mật khẩu. Chỉ khi thư mục đích
  chưa tồn tại; giữ nguyên archive. Không tạo TAR plaintext trên đĩa.
  Vùng khôi phục DACL riêng; nếu lỗi giữa chừng có thể còn .lock-restore-*
  chứa plaintext, cần kiểm tra thủ công. Không tự xóa thư mục tạm.
- Không dùng hai nút mới cho dữ liệu quan trọng khi chưa nghiệm thu Windows.
- Mật khẩu lưu: sau khi tạo hoặc khôi phục bản mã thành công, app thử lưu DPAPI.
  Nếu lưu thất bại, nhật ký phân biệt với kết quả mã hóa/khôi phục. Với thư mục
  đã có mật khẩu lưu, để trống ô mật khẩu khi tạo bản mã hóa; vẫn phải nhập
  mật khẩu khi xác thực hoặc khôi phục. Đổi mật khẩu lưu: chọn thư mục đã mở
  và không có .lock/.lock-recovery/.lock-journal, nhập lần lượt mật khẩu cũ,
  mới và xác nhận, nhấn ĐỔI MẬT KHẨU mỗi bước. Xóa mục lưu không đổi mật khẩu
  của archive; xác nhận trước khi xóa. DPAPI không chống chương trình chạy
  bằng cùng tài khoản. Đường dẫn alias/khác chữ hoa thường có thể là mục riêng.
- Mở Chrome: chọn root có Local State hoặc profile có Preferences thuộc root
  có Local State. Nhập chrome.exe tuyệt đối hoặc để trống để tự tìm. Từ chối
  signer không phải Google LLC, link/junction, profile có archive hoặc journal.
  Vì bản hiện tại giữ .lock sau khôi phục, cần xử lý xung đột thủ công trước
  khi mở Chrome. Chưa hỗ trợ dọn cache, tự đóng tiến trình hay auto-launch.
- Tệp .lock được giữ handle sau thao tác thành công. Chỉ bảo vệ chống ghi/xóa
  thông thường đến khi thoát FileLock; không bảo đảm chống admin, không đặt ACL
  bền vững. Không xóa bất kỳ bản dữ liệu nào trong khi còn chưa kiểm tra được.
- Journal folder.lock-journal ghi trước khi tạo bản tạm. Nếu lỗi hay mất điện,
  đọc marker bằng trình soạn thảo văn bản để tìm stage/archive. Không tự xóa
  hoặc làm theo đường dẫn nếu marker không đáng tin. Giữ nguyên mọi dữ liệu,
  xác thực bản mã, so sánh nội dung và sao lưu độc lập trước khi xử lý marker.
  Bản hiện tại không tự phục hồi; journal còn tồn tại sẽ chặn thao tác mới.

5. TÌNH TRẠNG KIỂM THỬ
- Đã tạo fixture bằng EncryptedWriter của bản FileLock.py không sửa và đọc
  lại đúng TAR bằng EncryptedReader gốc; SHA-256 khớp.
- Đã kiểm tra định dạng ZIP, SHA-256 bản fallback, cấu hình TOML và fixture.
- Đã bổ sung 6 test Windows sao lưu/khôi phục (Unicode, dữ liệu >4 MiB,
  đích trùng, mật khẩu sai, fixture Python, hardlink, ADS, traversal, PAX
  quá lớn) và 3 test DPAPI. Chưa chạy các test Rust mới.
- Bộ test Python legacy chạy trên Linux: 65 đạt, 1 NTFS bỏ qua.
- CI 48187821935 (10f2f4f) thành công. CI 48190677965 (879094f): compile
  Windows thành công, 22 ca đạt, 1 ca ADS lỗi tạo fixture (chưa thử từ chối ADS).
  Đã sửa fixture và thêm 8 ca Rust cho store, Chrome, handle và journal; mã mới
  chưa có kết quả CI. Chưa kiểm thử giao diện thực tế/animation, benchmark,
  chống mất điện, ACL tài khoản khác, xác minh Chrome thật. Không bỏ test.
- Xem MIGRATION.md để biết phần cần triển khai tiếp. Xem GitHub Actions để xác nhận kết quả build mới nhất. Không thay đổi
  Google Drive hay settings hệ thống.

Tài liệu tham chiếu:
https://learn.microsoft.com/en-us/windows/win32/dwm/customframe
https://github.com/microsoft/windows-rs
https://docs.rs/openssl/latest/openssl/symm/struct.Crypter.html

6. TẠO BỘ CÀI EXE (TÙY CHỌN, KHÔNG CẦN INNO SETUP)
Sau khi Build_EXE.bat chạy test và build thành công, chọn Y để tạo bộ cài.
Hoặc chạy Build_Installer.bat khi đã có dist\FileLock.exe từ build thành công.
Bộ cài tự chứa được biên dịch bằng rustc và Windows SDK/MSVC đã dùng để build
app; không thêm dependency Cargo, Inno Setup, NSIS hay công cụ đóng gói khác.
Kết quả: dist\FileLock-Setup.exe (tên không chứa phiên bản).
Khi chạy, bộ cài gọi Windows PowerShell 5.1 và Windows Forms có sẵn trên
Windows 10/11 desktop. Không thay đổi execution policy hoặc yêu cầu admin.
Máy bị chặn PowerShell/COM bằng policy có thể không chạy được bộ cài.
Chọn thư mục cha trên ổ đĩa cục bộ; bộ cài tạo thư mục FileLock-Preview mới
bên trong, ví dụ D:\Apps\FileLock-Preview. Không ghi đè thư mục có sẵn.
Mặc định hộp chọn ở LocalAppData\Programs nếu tồn tại. Có xác nhận đích,
shortcut Start Menu, Desktop tùy chọn và đăng ký gỡ cài đặt cho user hiện tại.
Gỡ cài đặt chỉ xóa EXE/shortcut khớp hash đã lưu, không xóa thư mục hoặc dữ liệu.
Để cài lại cùng vị trí sau khi gỡ, tự kiểm tra và đổi tên/xóa thư mục rỗng
cũ hoặc chọn thư mục cha khác. Không cài vào thư mục dữ liệu/backup.
Bộ cài chỉ chứa EXE Rust thử nghiệm. Không có EXE dựng sẵn trong ZIP.
Không cần Rust/MSVC/Perl/NASM trên máy chỉ chạy EXE đã build; máy build từ
mã nguồn vẫn cần những công cụ ở mục 2 và lần đầu cần tải dependency.
Chưa biên dịch hoặc kiểm thử bộ cài trên Windows, chưa ký số. Không bỏ qua
cảnh báo bảo mật hoặc policy quản trị. Giữ bản Python để sử dụng dữ liệu thật.

7. CÀI TỪ GITHUB (KHÔNG CẦN TOOLCHAIN TRÊN MÁY CÀI)
Repo cố định: https://github.com/Akai-Sin/FileLock
Đưa nội dung thư mục FileLock (bao gồm .github/workflows/build-preview.yml)
lên root repo main. Không công khai repo, không lưu token trong mã nguồn.
Trong Actions > FileLock Windows preview > Run workflow:
- Lần đầu bỏ chọn publish. CI tự build và test trên Windows x64; nếu thành
  công, tải artifact FileLock-Windows-preview, kiểm tra Cargo.lock, audit
  dependency và commit Cargo.lock đã duyệt vào main.
- Chạy lại trên main với publish được chọn. CI chỉ phát hành nếu Cargo.lock
  đã có và test/build thành công. Tag preview riêng cho mỗi lần chạy;
  không ghi đè release cũ, không đánh dấu là bản ổn định/latest.
- Vào Releases, tải FileLock-Setup.exe (online) bằng trình duyệt đăng nhập
  GitHub. EXE nhúng tag và SHA-256 của FileLock.exe của chính release đó.
  Khi chạy, tải đúng bản đã biên dịch từ GitHub, xác thực hash trước khi
  chuyển cho trình cài chọn thư mục. Không tải source để build trên máy.
- Repo private: nếu GitHub trả 401/403/404, Setup yêu cầu fine-grained PAT
  chỉ có Contents: read cho repo Akai-Sin/FileLock. Token chỉ dùng trong
  RAM, không ghi file/registry/log/command line, không chuyển tới CDN.
  Có thể hủy; không cần gửi token cho người khác. Không cần PAT nếu tải
  FileLock-Offline-Setup.exe bằng trình duyệt đã đăng nhập; bản đó nhúng
  app, cài không cần mạng. Không cần đổi repo thành public.
- Các file phát hành: FileLock.exe, FileLock-Setup.exe,
  FileLock-Offline-Setup.exe, SHA256SUMS.txt, Cargo.lock.
  FileLock-Setup.exe trong quy trình build LOCAL mục 6 vẫn là bản offline;
  chỉ workflow GitHub tạo FileLock-Setup.exe online. Tên file không phiên bản.
- Windows PowerShell 5.1/Windows Forms và kết nối TLS 1.2 là thành phần hệ
  thống cần cho bộ cài online. Không cần Rust, Git, Python, MSVC, Perl, NASM,
  .NET SDK hoặc Inno Setup trên máy cài. Policy doanh nghiệp có thể chặn.
- Đây không phải auto-update: mỗi online Setup chỉ tin đúng release/hash
  đã nhúng. Muốn bản mới, tải Setup mới từ release tương ứng. Không cài đè.
- GitHub Actions có thể tính vào quota/phí của repository private.
- Chưa chạy workflow, chưa tạo release/EXE, chưa ký Authenticode, chưa test
  PowerShell/installer trên Windows. Hash ghim không thay thế chữ ký số
  hay audit chuỗi cung ứng. Bản Rust vẫn chỉ là preview không khóa folder.

9. KIỂM THỬ TƯƠNG THÍCH BỔ SUNG
CI Windows chạy thêm hai ca test giao tiếp với EncryptedReader/Writer gốc
trong ZIP legacy, dùng Python và cryptography chỉ trong môi trường kiểm thử.
Ứng dụng và bộ cài EXE không cần Python. Có thêm bộ kiểm tra tên TAR ở
src/archive_path.rs; chưa được nối vào thao tác giải nén. Chưa có kết quả
biên dịch Rust tại môi trường tạo mã nguồn. Không phát hành chính thức khi
các điều kiện trong MIGRATION.md chưa hoàn thành.


CURRENT BUILD BEHAVIOR: The default Rust build now enables full lock/unlock, including verified source/archive removal. Use `cargo build --release --no-default-features` for copy-only mode. This supersedes older preview-only descriptions in this file. Windows acceptance is deferred, not represented as passed. Keep independent backups.

Anti-delete uses file-level NTFS ACL + readonly and DPAPI-bound restoration records; not administrator-proof and does not modify parent ACLs. Folder status and Chrome auto-launch preference are saved. Development EXEs are uploaded before acceptance tests; check the run result before trusting important data. The online setup requires a published matching release; use the offline installer for standalone evaluation.
