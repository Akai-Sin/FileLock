FILELOCK — HƯỚNG DẪN SỬ DỤNG

Yêu cầu: Windows 10/11, Python 3.10 trở lên có Tkinter; không cần quyền Administrator.

1. Chạy mã nguồn (mở CMD/PowerShell trong thư mục FileLock):
   python -m pip install -r requirements.txt
   python FileLock.py

2. Build EXE (không cần nhập lệnh CMD):
   - Giải nén ZIP. Nhấp đúp Build_EXE.py bằng Python 3.10+ có Tkinter trên Windows.
     Nếu .py chưa được liên kết với Python, chọn Open with > Python.
   - Lần đầu, cửa sổ build tự tải wheel từ PyPI và hiển thị danh sách phiên bản/hash.
     Đối chiếu độc lập nguồn gốc, cảnh báo bảo mật và SHA-256; chỉ nhấn
     "Đã kiểm tra — Phê duyệt và build" sau khi kiểm tra. Hash tự tính không chứng
     minh thư viện an toàn. Hủy sẽ không cài hoặc build; các wheel đã tải được giữ lại.
     Script tự tạo requirements-build.lock.txt sau khi phê duyệt, không cần copy.
   - Những lần sau, nhấp đúp Build_EXE.py; tự kiểm tra lock/wheelhouse rồi build.
     Nếu lock/hash không khớp hoặc bộ wheelhouse chưa hoàn chỉnh, dừng và báo lỗi.
     Khi cần đổi phiên bản Python/kiến trúc hoặc cập nhật thư viện, di chuyển
     build-wheelhouse, requirements-build.candidate.txt và requirements-build.lock.txt
     (nếu có) sang nơi khác rồi mở lại Build_EXE.py. Không tự ghi đè lock đã duyệt.
   - Build dùng venv mới, pip --require-hashes, --no-index, pip check và PyInstaller.
     Kết quả: dist\FileLock.exe và dist\FileLock.build.json (hash, danh sách thư viện).
     Cửa sổ hiển thị nhật ký và nút mở thư mục dist khi thành công.
   - Giữ FileLock.ico và FileLock_header.png cùng Build_EXE.py và FileLock.py.
     EXE là một tệp độc lập, không cần Python trên máy đích. Internet cần khi tải wheel.
   - CLI tùy chọn cho phát triển: python Build_EXE.py --prepare hoặc --build-only.
     Chưa kiểm thử trực tiếp toàn bộ quy trình build trên Windows.

3. Sử dụng:
   - Chọn thư mục, nhập mật khẩu tối thiểu 8 ký tự (nên dùng 16 ký tự trở lên) và xác nhận.
   - Chọn KHÓA THƯ MỤC. Sau khi có mật khẩu hợp lệ, quá trình khóa bắt đầu ngay,
     không hỏi xác nhận chung. Nếu quyền NTFS không tương đương chính sách riêng tư,
     FileLock tự chấp thuận thay đổi ACL cho mọi thư mục, gồm cả Chrome Profile
     và thư mục thông thường; chỉ ghi thông báo vào nhật ký, không hiện popup.
     Khi mở khóa, quyền riêng của tài khoản hiện tại và SYSTEM được áp dụng;
     không bảo toàn ACL tùy chỉnh hoặc quyền chia sẻ cũ của tệp/thư mục.
     Các kiểm tra ACL và xử lý lỗi vẫn giữ nguyên. FileLock tạo tệp cạnh thư mục
     với đuôi .lock.
   - Nút DUYỆT mở trực tiếp hộp thoại Windows tại This PC, không có cửa sổ trung gian.
     Chọn tệp .lock rồi nhấn Chọn tệp .lock (hoặc nhấp đúp). Để chọn thư mục,
     đánh dấu thư mục hoặc đi vào thư mục đó rồi nhấn nút Chọn thư mục trong
     cùng hộp thoại. Có thể nhập đường dẫn trực tiếp trên giao diện chính.
     Khi mở khóa, chọn tệp .lock và nhập mật khẩu.
   - Lần khóa tiếp theo tại cùng đường dẫn dùng lại mật khẩu đã lưu hợp lệ.
     Mật khẩu cũ ngắn vẫn mở được archive cũ, nhưng phải đổi trước khi khóa lại.
   - Nút ĐỔI MẬT KHẨU khả dụng khi đường dẫn có mật khẩu đã lưu và trạng thái mở/khóa hợp lệ.
     Nếu đang khóa, ứng dụng yêu cầu mở khóa trước; không mã hóa lại tệp .lock trực tiếp.
     Sau khi mở khóa, nhấn ĐỔI MẬT KHẨU, nhập mật khẩu hiện tại, mật khẩu mới
     (tối thiểu 8 ký tự) và xác nhận. Mật khẩu mới được lưu bằng DPAPI và dùng
     cho lần khóa tiếp theo. Bản sao lưu cũ vẫn dùng mật khẩu cũ.
   - Để mở Chrome Profile, chọn thư mục Chrome Profile hoặc thư mục profile con có
     Preferences và thư mục cha có Local State. Có thể để trống đường dẫn chrome.exe.
   - Đóng Chrome (kể cả tiến trình nền) và mọi ứng dụng đang truy cập thư mục trước khi khóa.

4. Bảo mật và giới hạn:
   - AES-256-GCM, scrypt (N=131072, r=8, p=1), salt và nonce ngẫu nhiên cho mỗi lần khóa.
   - Xác thực bản mã hóa và so sánh băm dữ liệu trước khi loại bỏ thư mục gốc.
   - Windows DPAPI bảo vệ mật khẩu trong %LOCALAPPDATA%\FileLock\settings.json.
     Người/chương trình chạy dưới cùng tài khoản Windows có thể giải mã mật khẩu đã lưu;
     đây không phải cơ chế chống người có toàn quyền truy cập tài khoản Windows.
   - Nếu đổi tài khoản Windows hoặc mất cấu hình, vẫn có thể mở bằng mật khẩu chính xác.
   - Không có mật khẩu dự phòng hoặc cửa hậu. Luôn giữ mật khẩu và bản sao lưu độc lập.
   - Không phải mã hóa tại chỗ kiểu BitLocker, không xóa an toàn dữ liệu trên SSD/HDD.
     Các bản sao, backup, snapshot, pagefile và dữ liệu cũ có thể còn tồn tại.
   - Tối đa 60 GiB dữ liệu archive (kể cả overhead); không nén. Cần dung lượng trống
     ít nhất xấp xỉ dung lượng thư mục trong cả quá trình khóa/mở khóa.
   - Hỗ trợ nội dung file, cây thư mục, thời gian sửa đổi cơ bản; không bảo toàn đầy đủ
     ACL/owner, thuộc tính NTFS, timestamp tạo file hoặc thông tin hệ thống đặc biệt.
     Không khóa junction, symlink, hardlink, EFS, offline file hoặc alternate data streams.
   - Không sử dụng trên thư mục hệ thống, thư mục ứng dụng đang chạy, hoặc thư mục đồng bộ
     đang thay đổi. Không có snapshot filesystem; mọi ứng dụng ghi dữ liệu cần đóng trước.

5. Nếu bị ngắt điện hoặc lỗi:
   - Không xóa bất kỳ bản nào nếu đồng thời có thư mục gốc và .lock hoặc .lock-recovery.
   - .lock-recovery là bản rõ được tạm đổi tên khi dọn dữ liệu sau xác thực. Có thể
     còn đầy đủ hoặc một phần; giữ cả bản mã hóa và bản phục hồi, kiểm tra trên bản sao.
   - .lock-restore-* là thư mục tạm khi mở khóa. Có thể chứa dữ liệu rõ nếu bị dừng đột ngột.
   - Khi cả thư mục và bản mã hóa cùng tồn tại, app báo CẦN KIỂM TRA và không tự ghi đè.
   - Sau khi đổi tên vùng giải mã, FileLock kiểm tra tên và định danh thư mục đích
     trước khi xóa tệp .lock. Nếu không xác minh được, giữ tệp .lock, dữ liệu
     phục hồi và nhật ký giao dịch; kiểm tra cả các thư mục cùng cấp.
   - Nếu cần phục hồi, sao lưu tệp .lock vào thư mục khác trước và dùng FileLock mở
     bản sao ở vị trí không có thư mục trùng tên. So sánh dữ liệu trước khi dọn bản cũ.

Kiểm thử: kiểm tra cú pháp Python, GUI Tk ở kích thước mặc định/tối thiểu trên Linux,
round-trip dữ liệu, thư mục rỗng, mật khẩu sai, sửa bản mã hóa, lỗi lưu mật khẩu mô phỏng,
symlink và xung đột bản phục hồi. Chưa chạy DPAPI, Chrome và build EXE trên Windows thực tế.

Kiểm thử cập nhật: popup yêu cầu mở khóa trên Tk/Linux, tệp khóa không bị thay đổi,
đổi mật khẩu khi thư mục mở (DPAPI mô phỏng), từ chối mật khẩu cũ sai, hủy thao tác,
khóa lại và khôi phục dữ liệu bằng mật khẩu mới.

6. Tối ưu hiệu năng thích ứng (tự động, không thêm tùy chọn giao diện):
   - Quét và tính SHA-256 mới cho từng tệp, theo nhóm 32 tệp. Tự điều chỉnh số luồng
     theo thông lượng của các nhóm thực tế có kích thước trung bình tương đương;
     tối đa 32 luồng trên SSD (tùy CPU), tối đa 8 nếu chưa nhận diện loại ổ,
     1 luồng trên HDD nhận diện được. Không chạy đọc bổ sung để benchmark.
   - Dùng os.scandir, lstat mới và kiểm tra reparse/hardlink/EFS/offline.
     Khi băm tệp, thử kiểm tra alternate data streams bằng GetFileInformationByHandleEx
     trên handle đang mở. Nếu API không hỗ trợ hoặc bộ đệm không đủ, dùng lại đầy đủ
     FindFirstStreamW/FindNextStreamW. Thư mục vẫn được kiểm tra bằng API cũ.
   - Bộ đệm I/O 4 MiB cho HDD/ổ không rõ loại, 8 MiB cho SSD và 16 MiB cho SSD khi
     xử lý dữ liệu từ 512 MiB. Đây là lựa chọn theo đặc tính thiết bị/kích thước,
     không phải benchmark tự động từng kích thước bộ đệm. Bộ đệm TAR đọc 16 KiB.
     Khi mở khóa, SSD dùng khối 8 MiB hoặc 32 MiB nếu bản mã hóa từ 2 GiB;
     HDD và ổ chưa xác định dùng 4 MiB.
   - Pipeline giới hạn: đọc/TAR, mã hóa, ghi tuần tự ở các luồng riêng khi ổ cho phép
     nhiều luồng; mỗi hàng đợi có 3 bộ đệm tái sử dụng. Prefetch tối đa 2 khối cho
     tệp lớn. AES dùng update_into và bộ đệm cấp phát sẵn để giảm sao chép (không
     phải zero-copy hoàn toàn). Không tạo thêm tệp cache bản rõ trên đĩa.
   - Adaptive Parallel Restore: tối đa 32 luồng trên SSD, tối đa 16 trên ổ chưa
     xác định, 1 trên HDD; điều chỉnh số tác vụ đồng thời theo thông lượng quan sát.
     Nhóm tối đa 8 tệp hoặc 16 MiB (tệp đơn tối đa 32 MiB); dữ liệu chờ ghi giới hạn
     256 MiB, chưa gồm bộ đệm giải mã, TAR và overhead Python. Tệp lớn hơn 32 MiB
     vẫn ghi theo luồng để giới hạn RAM. Pipeline đọc/giải mã/băm riêng chạy trước
     luồng TAR và các luồng ghi, dùng 3 khối RAM tái sử dụng. Không lưu cache bản rõ
     bổ sung trên đĩa. Giảm truy vấn tạo lại thư mục trong vùng khôi phục.
     Mọi tệp đều flush và fsync; chờ hết luồng và kiểm tra GCM + digest lần hai
     trước khi công bố thư mục. Lỗi ghi giữ bản mã hóa.
   - Scrypt giữ nguyên tham số; chỉ dùng lại khóa dẫn xuất cho cùng salt trong một
     thao tác khóa/mở khóa. Không lưu khóa dẫn xuất vào cấu hình hoặc cache lâu dài.
     Python không bảo đảm xóa vật lý toàn bộ bản sao dữ liệu/khóa trong RAM/pagefile.
   - Giữ nguyên các lượt SHA-256, AES-256-GCM, định dạng .lock và xác thực bản mã hóa
     trước khi xóa dữ liệu gốc. Xác thực trước khi giải nén, xác thực lại khi đọc và
     so sánh digest của hai lượt giải mã trước khi công bố thư mục.
   - 16 nhóm kiểm thử trên Linux đã đạt: tương thích hai chiều với bản ngay trước,
     khóa/mở khóa tuần tự và song song, mật khẩu sai, tệp sửa, lỗi pipeline/ghi/fsync,
     lỗi lưu mật khẩu, thay đổi dữ liệu nguồn, đổi tệp giữa hai lần đọc, kiểm tra
     snapshot/symlink, parser ADS, dọn luồng, tái sử dụng khóa và bộ đệm 16 MiB.
   - Benchmark Linux (2 lần mỗi bản, trung vị, 1600 tệp 1500 byte + tệp 64 MiB):
     khóa 1,660 -> 1,144 giây; mở khóa 2,286 -> 1,121 giây. Đây chỉ là một phép đo
     nhỏ, không cam kết tăng tốc trên Windows. Chưa kiểm tra Windows API theo handle,
     nhận diện ổ, DPAPI hoặc build EXE thực tế. Luôn thử trên bản sao trước.

7. Bảo vệ chống xóa (tự động, không thay đổi giao diện):
   - Sau khi xác thực bản mã hóa và trước khi xóa thư mục gốc, FileLock giữ handle
     đọc trên tệp .lock bằng CreateFileW (chỉ FILE_SHARE_READ), chặn mở handle ghi/xóa
     không tương thích. Tệp được giữ kể cả khi chọn đường dẫn khác trong ứng dụng.
   - Trên NTFS, đặt thuộc tính Read-only và thêm ACE từ chối DELETE, WRITE_DATA,
     APPEND_DATA, WRITE_EA, WRITE_ATTRIBUTES cho Everyone vào DACL của riêng tệp .lock.
     Giữ các ACE gốc, bảo vệ DACL khỏi kế thừa mới, không thay chủ sở hữu, không sửa
     ACL thư mục cha hay các tệp khác. Kiểm tra quyền đọc và WRITE_DAC của tài khoản
     hiện tại trước khi xóa thư mục gốc. Thông thường không cần chạy Administrator;
     nếu quyền không đủ, dừng trước khi xóa nguồn và thông báo lỗi.
   - Lưu ACL gốc, trạng thái kế thừa, thuộc tính chỉ đọc và nhận dạng tệp trong
     %LOCALAPPDATA%\FileLock\archive_protection.json (không chứa mật khẩu). Không xóa
     tệp cấu hình này. Khi mở app, tái giữ handle cho các tệp NTFS đã ghi nhận nếu
     nhận dạng còn khớp. Tệp .lock cũ chỉ được giữ handle khi chọn/mở khóa; để áp dụng
     ACL tự động, hãy mở khóa rồi khóa lại. Ổ không hỗ trợ NTFS chỉ dùng handle trong
     phiên chạy, có thông báo trong nhật ký; không có bảo vệ ACL bền vững trên ổ đó.
   - Mật khẩu sai hoặc lỗi xác thực không gỡ bảo vệ. Chỉ sau khi xác thực đủ hai
     lượt và thư mục đã được khôi phục, app phục hồi ACL gốc, bỏ Read-only nếu cần,
     nhả handle và dùng DELETE handle có kiểm tra nhận dạng để xóa tệp đã giải mã.
     Nếu không xóa được, cố khôi phục ACL/Read-only và giữ handle. Nếu cả hai bản
     tồn tại, giữ lại cả hai và kiểm tra; nếu ACL bị sửa ngoài app thì không tự ghi
     đè. Lỗi thiết lập ACL NTFS giữ cả thư mục nguồn và bản mã hóa đã xác thực.
   - Giới hạn: ACL không phải bảo vệ chống xóa tuyệt đối. Chủ sở hữu, Administrator
     và phần mềm chạy dưới cùng tài khoản có thể đổi ACL; quyền DELETE_CHILD của thư
     mục cha cũng có thể cho phép xóa dù tệp bị deny DELETE. Read-only bổ sung bảo vệ
     khỏi xóa nhầm nhưng không tuyệt đối. Handle chỉ có hiệu lực khi FileLock đang
     chạy; có thể bị mất nếu app bị đóng/kill hoặc Windows khởi động lại. ACL/Read-only
     vẫn tồn tại trên NTFS khi đóng app, trừ khi bị thay đổi hoặc tệp bị xóa bằng quyền
     khác. Không bảo vệ khỏi format, hỏng ổ đĩa, truy cập ngoại tuyến hoặc admin.
   - Nếu mất hồ sơ ACL hay chuyển sang tài khoản/máy khác, mật khẩu vẫn giải mã được
     dữ liệu nếu có quyền đọc; việc xóa tệp cũ có thể cần chủ sở hữu/admin xử lý.
     Cách khôi phục an toàn: sao chép tệp .lock sang thư mục riêng có quyền ghi, mở
     bản sao bằng mật khẩu đúng, kiểm tra đầy đủ dữ liệu; giữ bản gốc cho đến khi xác
     nhận xong. Không tự reset quyền của thư mục cha hoặc toàn bộ ổ đĩa.
   - Kiểm thử cập nhật: 11 bài kiểm tra Linux (round-trip, tương thích bản trước,
     lỗi ACL/xóa mô phỏng, mật khẩu sai, dữ liệu sửa, cấu trúc ACL) và 7 bài kiểm tra
     logic bảo vệ với Windows API mô phỏng đã đạt. Chưa thực thi CreateFileW,
     Get/SetSecurityInfo, FileBasicInfo, FileDispositionInfo hay build EXE trên Windows.
     Trước khi dùng dữ liệu thật, hãy khóa thư mục thử trên NTFS, thử xóa/đổi tên/ghi
     đè bằng Explorer, thử đóng app và mở lại, nhập sai mật khẩu rồi nhập đúng,
     kiểm tra nội dung khôi phục. Luôn giữ bản sao lưu độc lập.

On-Demand Smart Process Management (Windows)
   - Chỉ kiểm tra một nhóm nhỏ tệp đặc trưng của Chrome Profile trước khi khóa
     và trước khi công bố bản mã hóa; không quét toàn bộ tiến trình thường trực.
   - Khi gặp lỗi truy cập nguồn, thử lại ngắn hạn, sau đó dùng Windows Restart
     Manager để nhận diện tiến trình giữ tệp nếu có thể. Không tự coi lỗi NTFS
     là lỗi Chrome. Nếu xác nhận được Chrome trong cùng phiên đăng nhập, hỏi
     người dùng trước khi yêu cầu Windows đóng bình thường (không force).
     Chỉ đăng ký PID và thời gian tạo đã xác nhận cho thao tác đóng; không
     đăng ký tên tệp trong phiên đóng. Cửa sổ dùng chung tiến trình có thể đóng.
   - Với ứng dụng khác, quyền không đủ, hoặc không xác định được tiến trình:
     thoát ứng dụng thủ công, kiểm tra quyền truy cập rồi chọn THỬ LẠI.
     Nếu Chrome không thoát (kể cả chạy ngầm), chọn Exit/Thoát từ menu Chrome
     hoặc khay hệ thống. Không ép dừng, không đổi cài đặt Chrome, không restart.
   - Không bỏ qua tệp lỗi. Tối đa ba lượt xử lý xung đột trong bước dò nhanh;
     nếu gặp lỗi nguồn trong quá trình khóa, có thể bắt đầu lại từ bước quét
     đầy đủ một lần, nhưng chỉ nếu chưa công bố .lock hoặc tạo .lock-recovery.
     Nếu không giải phóng được tệp thì dừng. Không tự sửa trạng thái phục hồi.
   - Các kiểm tra nhanh không bảo đảm phát hiện mọi tiến trình hoặc ngăn tệp
     được mở lại; giữ nguyên toàn bộ lượt kiểm tra SHA-256, xác thực AES-GCM,
     fsync và quy trình chống xóa. Không thêm thư viện hoặc tiến trình nền.
   - Kiểm thử: 17 bài kiểm tra Linux/mô phỏng logic xung đột, 2 chiều tương thích
     .lock với bản trước đã đạt. Chưa kiểm thử API Restart Manager, Chrome
     thực tế, popup Tkinter hoặc EXE trên Windows. Hãy thử trên một bản sao.

Adaptive Parallel Restore — kiểm thử bổ sung
   - Cú pháp Python, tương thích .lock hai chiều, đối chiếu hash nội dung khôi phục
     (1.800 tệp nhỏ, tệp 2/18/35 MiB, thư mục rỗng), mật khẩu sai, sửa bản mã hóa,
     sửa tag sau xác thực đầu, lỗi fsync, lỗi worker và dọn luồng, chế độ HDD,
     khối 32 MiB, lỗi xóa sau giải mã (giữ cả hai bản): đã kiểm tra trên Linux.
   - Benchmark Linux, trung vị 2 lượt mỗi bản, 3.200 tệp nhỏ, giả lập nhận diện SSD
     và CPU 16 luồng logic: không thêm độ trễ fsync: 1,413 -> 1,493 giây;
     thêm 2 ms độ trễ mỗi lần fsync (vẫn gọi fsync thật): 2,101 -> 1,779 giây.
     Đây là mô phỏng, không phải benchmark Windows/Chrome Profile; có thể chậm hơn
     nếu hệ thống tệp đã nhanh hoặc không hưởng lợi từ ghi song song.
   - Không thay đổi thuật toán, định dạng, giao diện hoặc cơ chế chống xóa/xử lý
     xung đột. Chưa kiểm thử Windows API, GUI, hiệu năng NTFS và EXE trên Windows.
     Hãy kiểm tra khóa/mở khóa trên bản sao dữ liệu trước khi dùng với dữ liệu chính.

DỌN CACHE CHROME (thủ công)
   - Nút DỌN CACHE ở góc phải mục CHROME PROFILE, bên dưới tùy chọn tự mở Chrome.
     Sử dụng đường dẫn Chrome Profile, không sử dụng ô Đường dẫn thư mục FileLock.
   - Chọn thư mục gốc có Local State: dọn các profile Default, Profile <số>,
     Guest Profile, System Profile có Preferences hợp lệ và cache đồ họa chung.
     Chọn profile riêng lẻ có Preferences và Local State ở thư mục cha: chỉ dọn
     cache của profile đó. Không tìm kiếm đệ quy những tên thư mục chứa 'cache'.
   - Danh sách cho phép: Cache, Code Cache, GPUCache, Media Cache,
     DawnGraphiteCache, DawnWebGPUCache; ở thư mục gốc: ShaderCache,
     GrShaderCache, GraphiteDawnCache và các cache GPU được nêu trong mã nguồn.
     Giữ nguyên Cookies, Login Data, History, Bookmarks, Preferences, Extensions,
     Local/Session Storage, IndexedDB và toàn bộ Service Worker (kể cả CacheStorage
     và ScriptCache), dữ liệu offline/PWA và các thư mục không nằm trong danh sách.
   - Chỉ yêu cầu thoát Chrome sử dụng cùng thư mục User Data (kể cả chạy nền).
     Chrome đang dùng một User Data độc lập được phép tiếp tục chạy nếu xác minh
     được tiến trình, tài khoản, đường dẫn và quan hệ tiến trình cha/con. Các
     profile Default/Profile N nằm cùng User Data không được coi là độc lập.
     Nếu có chính sách UserDataDir/DiskCacheDir, thiếu quyền đọc tiến trình,
     tham số không rõ hoặc thư mục không xác minh được, dừng an toàn và yêu cầu
     thoát thủ công. Dò thêm tệp đặc trưng trước khi xóa; kiểm tra tiến trình
     trước và trong khi dọn. Chỉ yêu cầu Windows đóng Chrome đã xác minh qua
     Restart Manager khi người dùng đồng ý; không ép dừng, không đóng tiến trình
     không liên quan. Nếu Chrome không thoát, phải đóng thủ công. Không tự chạy
     khi khóa. Xác nhận thủ công trước khi xóa; không dùng Recycle Bin.
     Không dọn khi có .lock/.lock-recovery cạnh thư mục hoặc thư mục cha. Không đi
     qua symlink/junction/reparse point; báo các cache không dọn được, không ép xóa.
     Không mở lại Chrome hoặc thay đổi thư mục bằng chương trình khác khi đang dọn:
     kiểm tra tiến trình và đường dẫn chỉ là biện pháp phòng ngừa, không khóa độc
     quyền toàn bộ cây thư mục. Cache có thể được tạo lại và lần tải đầu chậm hơn.
   - Nhật ký và popup hiển thị số tệp, dung lượng logic đã xóa (không nhất thiết
     bằng dung lượng thực tế giải phóng trên ổ đĩa) và cảnh báo nếu dọn một phần.

   - Kiểm thử cập nhật: 24 bài kiểm thử logic nhận diện tiến trình và dọn cache
     trên Linux (mô phỏng thông tin Windows), khóa/mở khóa round-trip đạt. Chưa
     kiểm thử trực tiếp truy vấn tiến trình, Restart Manager hay Chrome trên Windows.
     Truy vấn command line dùng Windows API có thể bị từ chối; khi đó FileLock
     không giả định tiến trình độc lập. Thử trên bản sao dữ liệu trước.

   - Khôi phục phạm vi dọn cache ban đầu: chỉ dọn các đường dẫn trong danh sách
     cho phép nêu trên, không dọn toàn bộ GPUPersistentCache hoặc cache WebView.
     Giữ bản sửa lỗi định danh Windows: lấy lstat mới thay vì DirEntry.stat
     khi lập kế hoạch dọn, không bỏ qua các kiểm tra an toàn.


8. Gia cố bảo mật theo kiểm thử Test Lab (FL-01 đến FL-07):
   - FL-01: Xác thực toàn bộ tệp .lock cuối cùng qua handle đang giữ trên Windows,
     so digest bản rõ đã đóng gói trước khi đổi tên/xóa nguồn. Giữ nguồn nếu thất bại.
   - FL-02: Tạo mật khẩu mới luôn xác nhận và tối thiểu 8 ký tự; lõi kiểm tra cả
     mật khẩu lưu cũ trước khi khóa. Không áp độ dài mới cho thao tác mở archive cũ.
   - FL-03: Windows giữ handle thư mục và từng tệp nguồn, không chia sẻ ghi/xóa;
     kiểm tra luồng phụ NTFS, băm dữ liệu từ handle ổn định theo nhóm đa luồng,
     xóa đúng đối tượng qua handle, xóa thư mục chỉ khi rỗng. Không xóa đệ quy
     thư mục nguồn. Dữ liệu mới ngoài danh sách không bị xóa bởi FileLock.
     Nếu xung đột, thiếu quyền, tệp chỉ đọc hoặc API không hỗ trợ, dừng và giữ
     .lock cùng .lock-recovery. Recovery có thể chỉ còn phần chưa dọn; không
     ghi đè hoặc xóa bất kỳ bản nào khi chưa đối chiếu. Nhiều handle hơn khi khóa.
     Không phải snapshot hệ thống tệp, không bảo vệ tuyệt đối trước admin/malware.
   - FL-04: Vùng giải mã Windows được tạo với DACL tường minh, bảo vệ kế thừa,
     owner là người dùng hiện tại, chỉ cấp quyền cho người dùng hiện tại và SYSTEM.
     Kiểm tra DACL/owner trước khi ghi bản rõ; giữ handle vùng tạm đến khi công bố.
     Không bảo toàn ACL/owner riêng từng tệp; tự chấp thuận chính sách riêng khi ACL
     nguồn khác đối với mọi thư mục, không hiện popup. Lỗi kiểm tra ACL vẫn dừng xử lý.
     Có thể không hỗ trợ ổ không có ACL NTFS; không ghi bản rõ nếu
     không xác nhận được quyền. Administrator có thể vượt qua ranh giới này.
   - FL-05: Nhật ký tại %LOCALAPPDATA%\FileLock\transactions được tạo trước vùng
     tạm; nếu bị ngắt, giao diện báo CẦN KIỂM TRA, chỉ rõ journal/vùng tạm.
     Thư mục tạm cũ cùng thư mục cha không được tự quy thuộc/xóa. Khi thấy cảnh báo,
     giữ archive và mọi bản rõ, sao lưu riêng, mở bản sao archive tại vị trí khác
     không có vùng tạm/journal; đối chiếu dữ liệu và kiểm tra quyền rồi mới xử lý
     thủ công vùng tạm/journal tương ứng. Không xóa theo tiền tố tên đơn thuần.
     Nếu journal sót nhưng vùng tạm không còn, vẫn kiểm tra trạng thái giao dịch
     trước khi bỏ journal. Nhật ký không lưu mật khẩu hoặc nội dung bản rõ.
   - FL-06: Không tìm chrome.exe qua PATH. Chỉ chạy đường dẫn cài đặt/được chọn
     khi Windows xác nhận chữ ký Authenticode hợp lệ và signer Google LLC;
     giữ handle thực thi khi kiểm tra và khởi chạy. Chrome portable không có chữ
     ký phù hợp sẽ bị từ chối. Xác minh chạy nền riêng, không nằm trong giải mã.
   - FL-07: Build mới từ wheelhouse đã duyệt hash, venv mới, pip check và manifest
     thành phần/SHA-256. Khâu duyệt phụ thuộc và EXE Windows vẫn phải thực hiện.
   - Phạm vi dọn cache Chrome, thuật toán AES-256-GCM/scrypt và định dạng .lock
     giữ nguyên. Không thay đổi giao diện bố cục, không có số phiên bản.
   - DPAPI cùng tài khoản, xóa vật lý trên SSD và bảo vệ trước Administrator
     vẫn có giới hạn như mục 4; không coi đây là bản chống malware tuyệt đối.

9. Kiểm thử bản gia cố:
   python -m unittest -v test_security_hardening (Linux, dữ liệu giả)
   python -m unittest -v test_windows_ntfs (Windows/NTFS, dữ liệu giả)
   Kiểm thử Linux đã đạt 14/14; tương thích hai chiều với bản trước, kể cả mở
   archive cũ mật khẩu ngắn. Windows NTFS smoke test được cung cấp nhưng chưa chạy.
   Chưa nghiệm thu DACL hai tài khoản, ADS/handle Windows, mất điện, chữ ký Chrome
   thực tế, DPAPI, dependency lock thực tế và EXE. Cần thử trên dữ liệu giả và sao
   lưu độc lập trước khi sử dụng dữ liệu chính. Không cam kết mức tăng thời gian
   khóa/mở khóa trên Windows khi chưa benchmark thực tế.
