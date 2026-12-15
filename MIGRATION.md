# Bảng chuyển đổi FileLock Python → Native Rust

Nguồn chuẩn: `legacy/FileLock-legacy.zip` (bản Tkinter + WinUI đang có). Không được coi những chức năng chưa port là đã tương thích. Đích là EXE native Rust, không gọi tiến trình Python, nhưng bản này chưa đạt tương đương chức năng.

| Thành phần gốc | Rust hiện tại | Điều kiện nghiệm thu tiếp |
|---|---|---|
| App.build / App.layout / COL | Win32 native controls + 5 panels + layout.rs | So sánh ảnh từng DPI, tab focus, dialog, hover, typography, chuyển động; không giật, không lóe khung |
| apply_native_window_theme | DWM caption tối theo hỗ trợ; native mặc định; extended frame tùy chọn | Windows 10/11, DWM, RDP, Snap, caption hit-test, DPI, max work area |
| EncryptedWriter, EncryptedReader, key_for | crypto.rs `encode_tar`, `authenticate`, streaming OpenSSL | CI đã thêm hai test dùng EncryptedReader/Writer Python gốc, phải chạy thành công cả hai chiều; thử >4 MiB, file lớn, Unicode, scrypt, tamper và lỗi I/O |
| snapshot, validate_stat, reject_streams, safe_member | `archive_path::safe_member`, parser TAR/PAX và `win_fs` guard handle/ADS/hardlink/reparse, chưa nghiệm thu NTFS | Kiểm tra danh tính NTFS file, hardlink, ADS, reparse/junction, tên reserved, case collisions, hash mọi tệp |
| lock_folder, remove_verified_source, move_new | `folder::backup` tạo archive có xác thực, giữ nguồn; chưa khóa thực sự | Giữ nguồn cho đến khi archive cuối cùng đã xác thực bằng handle, journal và kiểm tra danh tính trước khi xóa; không overwrite |
| unlock_folder, private_stage, verify_published_directory | `folder::restore_copy` xác thực hai lượt, giải nén giới hạn TAR/PAX vào vùng DACL riêng, đối chiếu SHA-256; giữ archive | Stage ACL chỉ user + SYSTEM, xác thực GCM trước publish, chống traversal, rename giữ đúng Unicode, journal, đối chiếu SHA-256, giữ archive đến khi xác thực hoàn tất |
| WinArchiveProtection, acl_with_protection, source_acl_warning | Chưa port | Windows API RAII handles, quyền deny và gỡ chính xác ACE do app thêm, không ghi đè ACL tùy chỉnh; kiểm thử NTFS tài khoản khác; không tuyên bố chống admin tuyệt đối |
| dpapi, settings, OperationKeys | `dpapi.rs` primitive native, chưa tích hợp settings/đổi mật khẩu | Đọc cấu hình cũ an toàn, DPAPI, save atomic, không log password, giới hạn lifetime của key, instance lock tương thích |
| RestartSession, resolve_conflict, verified_chrome | Chưa port | Restart Manager, PID + creation time + signer identity, consent đóng Chrome, không force kill, kiểm thử xung đột |
| trusted_chrome, chrome_args | Chưa port | WinVerifyTrust, Google LLC, giữ handle chống thay executable, argv Unicode, đúng profile scope |
| cache_scope, cache_targets, prepare_cache_processes, clean_chrome_cache | Chưa port | Allowlist cache gốc, không xóa cookies/sessions, xác minh Chrome đã đóng đúng profile, reject junction/ADS/hardlink, không mở rộng phạm vi |
| AdaptiveScan, PrefetchReader, RestoreQueue, DecryptionPipeline | Chưa port | Benchmark HDD/SSD, thread count, giới hạn RAM, ordered streaming, hủy/đóng an toàn |
| Windows.UI.Composition, DirectWrite, Direct3D11 | Chưa triển khai | Prototype compositor thực tế rồi đo frame timing; không đánh đổi khả năng đọc/khôi phục dữ liệu |

## Gate bắt buộc trước khi bật thao tác phá hủy

1. Build đúng target Windows, khóa dependency, audit và test toàn bộ. Không bỏ qua lỗi build/test.
2. Port engine quét TAR và các guard NTFS, journal/rollback, ACL/DPAPI; test dữ liệu giả, fault injection, mất điện mô phỏng và cạnh tranh file handle.
3. Test chéo archive Python và Rust ở cả hai hướng, so sánh tree và hash, long path, Unicode, ADS/reparse/hardlink, quyền truy cập tài khoản khác.
4. Kiểm chứng an toàn xóa nguồn sau xác thực archive cuối; ngược lại chỉ xóa archive sau khi publish và xác thực thư mục đích. Dừng và giữ mọi bản còn lại khi có lỗi.
5. Nghiệm thu UI trên Windows 10/11 thực tế và môi trường Remote Desktop. Thử native và custom frame riêng; ưu tiên fallback ổn định.
6. Chỉ sau khi qua các gate trên mới thay thế bản Python trong sử dụng thực tế. Không tuyên bố hoàn chỉnh chỉ vì giao diện đã hiển thị.

## Tiến độ kiểm tra bổ sung

- `src/archive_path.rs`: kiểm tra tên thành phần tương đương `safe_member`, chặn thêm bí danh console và tên thiết bị có dấu cách trước phần mở rộng. Chưa phải bộ khôi phục TAR an toàn.
- `tests/legacy_interop.py` và `tests/python_interop.rs`: dùng module Python gốc trong ZIP để kiểm tra archive tạo mới theo hai chiều, dữ liệu mẫu công khai. Python chỉ được dùng khi test trên CI, không được phân phối trong EXE.
- Kiểm thử bridge Python tại môi trường Linux: TAR từ fixture cũ và TAR từ writer gốc khớp byte; tag bị sửa bị từ chối. Rust chưa biên dịch ở đây.
- Không bỏ gate prerelease/lockfile; chưa đủ điều kiện phát hành chính thức.
- GitHub Actions run 48186335122 báo lỗi E0425 ở BROWSEINFOW/SHBrowseForFolderW/SHGetPathFromIDListW và E0308 ở các hằng SB_*. Đã thêm Win32_UI_Shell_Common và chuyển mã cuộn về i32; cần build lại để xác minh.

## Bước chuyển đổi mới (chưa nghiệm thu)

- `folder.rs`: tạo bản sao mã hóa và khôi phục không xóa nguồn, TAR/PAX với metadata giới hạn 128 KiB, không tạo TAR plaintext trên đĩa, đối chiếu nội dung SHA-256; giữ bản tạm nếu lỗi.
- `win_fs.rs`: guard handle, ACL riêng (current user + SYSTEM), kiểm tra ADS/hardlink/reparse và publish không thay thế bằng FILE_RENAME_INFO. Chưa có kiểm thử tài khoản khác, crash/power loss hoặc stress cạnh tranh.
- `dpapi.rs`: port nguyên primitive CryptProtectData/CryptUnprotectData, không tích hợp file settings.
- UI: tạo bản mã hóa, xác nhận mật khẩu hai lần, kiểm tra `.lock`, khôi phục bản sao trên worker. Chưa bật đổi mật khẩu, cache, launch, auto-open.
- `tests/folder_copy.rs` và DPAPI unit tests: Windows CI phải chạy. Không có Rust compiler/Windows SDK tại môi trường sửa mã.
- Bộ kiểm thử legacy trên Linux chạy 66 test, 65 đạt và 1 NTFS bỏ qua. Đây không phải kết quả kiểm thử Rust.
- Các gate chính thức giữ nguyên: chưa xóa dữ liệu nguồn, chưa có journal/Anti-Delete, chưa có quản lý Chrome và settings đầy đủ; chưa có bản chính thức.

## Tiến độ quản lý mật khẩu, Chrome và journal (mã chưa nghiệm thu)

- CI run 48187821935 (commit 10f2f4f) đã build thành công và qua kiểm thử chéo Python/Rust. CI run 48190677965 (commit 879094f) biên dịch thành công: 22 ca đạt, 1 ca ADS thất bại lúc chuẩn bị fixture do `Path::join("a:extra")` được hiểu là đường dẫn ổ A. Đã đổi fixture sang nối chuỗi `:extra` vào đường dẫn đầy đủ; không bỏ test.
- `password_store.rs`: lưu DPAPI theo khóa đường dẫn và xác minh binding khi đọc, thư mục DACL riêng trong LOCALAPPDATA/FileLock-Rust-passwords, không nhập hoặc ghi đè settings Python; guard chống nhiều writer, ghi tệp tạm và flush trước rename. UI nối tự lưu sau thành công, dùng lại mật khẩu khi tạo bản mã hóa, đổi mật khẩu lưu khi thư mục mở và không còn archive/journal, xóa mục lưu có xác nhận. Chưa kiểm thử cài đặt, mất điện, ACL tài khoản khác và các alias đường dẫn; không bảo vệ trước mã chạy cùng tài khoản.
- `chrome.rs`: mở profile hiện hữu, tự tìm Chrome, giữ handle executable/cha, WinVerifyTrust với kiểm tra thu hồi chứng chỉ và signer Google LLC; từ chối profile có archive/recovery/journal. Chưa nghiệm thu Chrome thật, không tự đóng tiến trình, không dọn cache, chưa bật auto-launch.
- `archive_guard.rs`: giữ handle không chia sẻ write/delete sau thao tác thành công, chỉ khi app đang chạy. Không đặt ACL bền vững hoặc khôi phục bảo vệ khi mở lại.
- `journal.rs`: marker `folder.lock-journal` tạo mới và flush trước khi tạo bản mã hóa hoặc stage khôi phục; chỉ xóa đúng handle marker sau thành công. Nếu lỗi thì giữ marker cùng mọi bản dữ liệu và chặn thao tác kế tiếp. Marker chỉ để chẩn đoán, không chứa mật khẩu, không thực thi hoặc tin cậy đường dẫn trong marker. Cần kiểm tra thủ công; chưa có tự phục hồi và chưa có xóa nguồn.
- Thêm 8 ca Rust: 3 store, 3 Chrome, 1 archive handle, 1 journal; sửa fixture ADS và bổ sung assert journal vào test folder. Chưa chạy bản mới trên Windows, không đánh dấu là chính thức.
- Các việc còn thiếu: xóa nguồn đã xác minh, xóa archive sau restore, ACL bền vững, phục hồi giao dịch tự động, đồng bộ tiến trình Chrome và cache allowlist, auto-launch, lưu đường dẫn UI, nhập settings cũ, đa luồng adaptive, Windows Composition, nghiệm thu giao diện và release.

## Dọn cache Chrome chọn lọc (chưa nghiệm thu Windows)

- Port allowlist cache từ Python, hỗ trợ hồ sơ riêng và user-data root; không xóa thư mục, cookie, session, Service Worker hoặc dữ liệu extension.
- Chặn khi còn chrome.exe trong snapshot hệ thống, không kill tiến trình; xác minh lại phạm vi giữa các target. Mỗi target được kiểm tra trước bằng handle độc quyền, từ chối ADS/hardlink/reparse, giới hạn số handle, xóa từng tệp qua handle. Snapshot không đảm bảo Chrome không khởi động lại; cần đóng Chrome hoàn toàn và không mở lại trong lúc dọn.
- Thêm nút DỌN CACHE có xác nhận và worker, báo kết quả từng phần. Thêm test phạm vi, bảo toàn dữ liệu ngoài allowlist, handle độc quyền và hardlink. Chưa chạy trên Windows tại môi trường sửa mã.
- Chưa bật xóa nguồn hoặc archive, ACL bền vững, tự khôi phục journal, tự mở Chrome sau unlock. Không phải bản chính thức.

- Sắp xếp phạm vi cache cố định trước khi đối chiếu lại. Nút kiểm tra .lock dùng cùng một handle để xác thực toàn bộ AES-GCM và giữ bảo vệ sau xác thực, tránh khoảng trống giữa đóng tệp đã kiểm tra và mở lại tệp khác. Thêm test mật khẩu sai, tag sai và bảo vệ handle; chưa xác minh CI.

## Sửa lỗi CI Windows

- Run 48193409431 thất bại tại compile: FILE_DISPOSITION_INFO.DeleteFile yêu cầu bool; WTHelperProvDataFromStateData và WTHelperGetProvSignerFromChain yêu cầu feature Cryptography_Catalog và Cryptography_Sip. Đã sửa đúng kiểu và bổ sung feature, không tắt xác minh chữ ký hay bỏ test. Cần kiểm tra CI mới.

## Đối chiếu journal hoàn tất (chưa nghiệm thu Windows)

- Khi người dùng chọn Kiểm tra .lock, nếu có journal và cả hai bản cuối tồn tại, xác thực AES-GCM, phân tích TAR bằng cùng parser an toàn ở chế độ chỉ đọc và so sánh tên + SHA-256 từng tệp với thư mục thực tế. Quét thư mục hai lượt để nhận biết thay đổi. Chỉ dọn marker qua handle độc quyền nếu khớp. Không tin đường dẫn stage trong marker; không xóa hoặc di chuyển dữ liệu, không ghi TAR plaintext.
- Chỉ đối chiếu giao dịch backup-copy/restore-copy đã hoàn tất, không phục hồi stage dở dang và không xác nhận toàn bộ metadata NTFS. Thêm kiểm thử mật khẩu sai, dữ liệu bị đổi, marker không tin cậy và trường hợp thành công. Chưa chạy CI mới.

- Giữ handle archive xuyên suốt khôi phục/đối chiếu đến khi publish hoặc hoàn tất journal; xác thực lại toàn bộ archive trên handle bảo vệ sau thao tác thay vì chỉ đọc magic. Bổ sung test journal thiếu thư mục và đối chiếu archive Python sau restore-copy. Chưa có kết quả build/test.

## Thử lại khôi phục bị gián đoạn

- Nếu thư mục đích chưa tồn tại và .lock đã xác thực đúng mật khẩu, cho phép retry journal restore-copy hợp lệ bằng cách đổi tên marker qua handle sang lịch sử ngẫu nhiên không ghi đè. Tạo stage mới; giữ toàn bộ stage cũ và archive. Không dùng đường dẫn stage trong journal. Từ chối journal backup-copy/sai định dạng, mật khẩu sai, đích đã tồn tại.
- Thêm kiểm thử retry thành công, bảo toàn lịch sử/stage, mật khẩu sai, journal giả và journal sai loại. Chưa nghiệm thu Windows. Không tự xóa plaintext cũ; người dùng phải kiểm tra stage trước khi dọn.

## Engine hoàn tất khóa thử nghiệm (chưa nối UI)

- `finalize_lock_verified` xác thực archive, phân tích manifest, giữ handle nguồn độc quyền, kiểm tra từng SHA-256 và tên, từ chối dữ liệu ngoài archive, ADS/hardlink/reparse, file chỉ đọc và cây quá 8192 mục. Tạo journal trước khi xóa, chỉ xóa mục đã kiểm tra qua handle, thư mục từ sâu đến nông; luôn giữ archive. Không ép quyền/xóa đệ quy, không bảo đảm secure erase hoặc toàn bộ metadata NTFS.
- Thêm test khóa rồi restore trên dữ liệu mẫu; sai mật khẩu, dữ liệu thay đổi, mục mới, file đang mở phải không làm mất nguồn. Chưa nghiệm thu CI/NTFS thật. UI giữ backup/restore-copy; chưa bật finalize cho dữ liệu người dùng. Cần phục hồi sang đích khác khi finalize bị gián đoạn, xác minh metadata và stress/fault injection trước khi bật.

- Thêm restore_recovery_copy, tạo thư mục FileLock-recovered-* cùng thư mục cha, không ghi đè nguồn còn sót hoặc journal cũ. UI hỏi xác nhận khi đích thông thường đã tồn tại. Test giữ source, archive và marker finalize bị gián đoạn. Không tự dọn bất kỳ bản phục hồi nào. Chưa nghiệm thu CI.

- Thêm `finalize_unlock_verified` (chưa nối UI): archive giữ handle read/delete độc quyền, xác thực toàn bộ, đối chiếu từng mục nguồn đã khôi phục và giữ handle nguồn đến khi chỉ archive được xóa. Journal tạo trước xóa, không xóa dữ liệu plaintext. Test toàn bộ backup → finalize-lock → restore → finalize-unlock, mật khẩu sai, thay đổi dữ liệu, archive đang mở. UI có lựa chọn phục hồi riêng khi journal còn mà thư mục đích chưa tồn tại. Cần nghiệm thu Windows trước khi bật hai finalizer.

- CI 48195136696 xác nhận lỗi WinTrust và disposition đã qua biên dịch thư viện; binary UI còn thiếu dấu đóng ngoặc trong thông báo lỗi mật khẩu. Đã sửa, chưa có CI xanh.

## CI 48196631883

- Windows đã biên dịch và chạy 18 unit test, 17 đạt, `password_store::tests::store_roundtrip` lỗi sharing violation (32) khi ghi record lần đầu. Thư mục store nay được mở với READ_CONTROL + FILE_READ_ATTRIBUTES, không yêu cầu DELETE/WRITE_ATTRIBUTES như staging directory, vẫn giữ deny-delete sharing và kiểm tra DACL. Thêm ngữ cảnh lỗi publish, xóa record qua handle. Đây là sửa theo nguyên nhân nghi ngờ; cần CI xác nhận, chưa bỏ test.

## Lưu cấu hình đường dẫn

- Lưu/đọc ba trường đường dẫn thư mục, Chrome Profile và chrome.exe bằng DPAPI record riêng, giới hạn độ dài, kiểm tra Unicode và ghi atomic qua store.guard. Không ghi password từ UI, nhật ký hoặc lệnh thực thi; không tự mở chương trình khi load. Lưu lúc đóng bình thường; không đảm bảo lưu khi ứng dụng bị kill. Thêm unit test encode/decode và roundtrip store. Chưa nghiệm thu CI.

## Tích hợp finalizer có cổng kiểm thử

- Feature Cargo `experimental-finalize` (mặc định tắt): đổi nút khóa/mở khóa, xác nhận rõ chỉ dữ liệu mẫu; lưu DPAPI thành công trước finalization, chỉ xóa qua engine đã xác minh, giữ archive/nguồn khi lỗi trước xóa; phục hồi riêng luôn không phá hủy. Giải phóng handle archive của phiên trước khi finalize-unlock; alias còn giữ handle sẽ thất bại an toàn.
- Tự mở Chrome chỉ khi mở khóa thật thành công, checkbox bật và profile nằm trong thư mục vừa khôi phục; vẫn qua WinTrust và kiểm tra xung đột. Không tự mở ở chế độ backup/restore-copy, không tự động đóng Chrome. Test phạm vi path component. CI kiểm tra compile feature nhưng không phân phối EXE experimental. Chưa nghiệm thu Windows; không bật mặc định, không phát hành chính thức.

- Đối chiếu Python `paths`: bổ sung chặn thư mục hệ thống (SystemRoot, Program Files, ProgramData), thư mục executable, cấu hình FileLock và toàn bộ user profile/cha. Canonicalize đường dẫn, đối chiếu component không phân biệt hoa/thường; áp dụng backup, restore, finalizer và cache. Đây là bảo vệ tránh thao tác nhầm, không phải ranh giới quyền trước tác nhân có quyền sửa môi trường. Thêm unit test trên Windows; chưa chạy CI.

## Thay đổi hướng triển khai theo yêu cầu người dùng

- Bật luồng khóa/mở khóa mặc định, không chờ nghiệm thu từng tính năng. Copy-only vẫn build được với --no-default-features. Giữ toàn bộ kiểm tra xác thực và đối chiếu dữ liệu, xác nhận trước thao tác xóa; không coi CI chưa chạy là đã đạt. Tiếp tục hoàn thiện ACL và các chức năng khác.

## Anti-Delete bền vững NTFS

- Port cơ chế file-level: nhận dạng volume/file index/creation time, lưu hồ sơ DACL gốc và trạng thái readonly bằng DPAPI trước thay đổi; ACE deny Everyone DELETE/WRITE_DATA/APPEND_DATA, readonly, DACL protected, giữ các ACE cũ. Không thay đổi owner, thư mục cha hay quyền hệ thống. Xác nhận ACL đã áp dụng, rollback nếu lỗi. Áp dụng trước xóa nguồn; gỡ đúng ACL theo hồ sơ chỉ sau khi đối chiếu bản restore, xác thực lại identity và archive khi mở handle xóa. Non-NTFS chỉ bảo vệ phiên. Owner/admin và quyền DELETE_CHILD có thể vượt qua; không chống xóa tuyệt đối. Hồ sơ giữ lại khi gián đoạn, chưa có GC. Chưa nghiệm thu Windows và có thể từ chối ACL Windows tự chuẩn hóa hoặc ACL cũ từ Python. Nếu bỏ bảo vệ thành công nhưng mở handle xóa thất bại, archive còn nguyên nhưng có thể không còn ACL bảo vệ; journal giữ lại. Cần kiểm tra dữ liệu và ACL thủ công. 

- UI nhận đường dẫn thư mục hoặc archive tương ứng, nhận biết locked/unlocked/journal/có cả hai bản; cập nhật lựa chọn sau khi thao tác. Lưu checkbox Chrome bằng DPAPI riêng; không tự mở lúc khởi động. Giữ cả handle cha của archive trong phiên. Đối chiếu SHA-256 ở finalizer bằng tối đa 8 worker, tất cả file được giữ handle xuyên suốt; không xóa trong worker. Không có benchmark thực tế; scan/restore vẫn chưa tối ưu ngang Python.

- Khóa/mở khóa đã bật mặc định theo yêu cầu; không chờ nghiệm thu để tiếp tục. Mở khóa finalizer yêu cầu handle đọc độc quyền trước khi sửa ACL/journal, giảm xung đột; cleanup hồ sơ ACL sau khi xóa thành công (best effort). Thêm test ACL tồn tại khi đóng handle. Workflow build và upload artifact trước acceptance tests, vẫn báo thất bại nếu test lỗi; publish chính thức không bị bỏ qua gate. Không có EXE mới xác nhận ở thời điểm commit.

## Tiếp tục giao dịch khóa/mở khóa

- Journal nhận dạng finalize-lock/finalize-unlock, giữ handle độc quyền marker khi tiếp tục. Resume lock chỉ chấp nhận các mục nguồn còn lại thuộc manifest đã xác thực và khớp SHA-256, từ chối mục mới hoặc bị sửa. Resume unlock luôn yêu cầu toàn bộ bản plaintext khớp archive. Không dùng đường dẫn stage từ journal. Khi source đã biến mất và có finalize-lock journal hợp lệ, xác thực archive rồi hoàn tất bảo vệ và marker. UI hỏi rõ giữa tiếp tục finalizer hoặc khôi phục riêng, không ghi đè. Thêm ca kiểm thử partial lock và dữ liệu ngoài archive. Chưa nghiệm thu Windows.

- Resume backup khi chưa publish archive: giữ nguyên stage mã hóa và đổi tên journal cũ vào lịch sử. Khi hai bản tồn tại với journal backup/restore, chỉ chuyển sang finalizer sau khi kiểm tra đầy đủ; partial lock chỉ tiếp tục từ journal finalize-lock. Unlock từ journal finalize-lock yêu cầu toàn bộ nguồn khớp, không cho phép subset. Bỏ handle bảo vệ của đường dẫn alias khi mở khóa. Cập nhật cảnh báo bộ cài theo chức năng hiện tại. Chưa xác minh runtime Windows.

- Khôi phục hành vi Chrome Profile: nhận diện giao nhau bằng component đường dẫn, yêu cầu đóng toàn bộ Chrome trước backup và trước finalizer, không kill. Xác nhận ACL riêng được tự chấp thuận riêng cho Chrome Profile (không hiện cảnh báo ACL bổ sung); thao tác khóa vẫn có xác nhận chính. Với thư mục khác, thông báo rõ không bảo toàn ACL tùy chỉnh/quyền chia sẻ/toàn bộ metadata NTFS. Đây không phải cơ chế khóa tiến trình Chrome trong suốt giao dịch; tiến trình có thể khởi động lại, các handle vẫn phải kiểm tra xung đột.

## Chính sách ACL mới nhất

- Theo yêu cầu, tự động chấp thuận ACL cho mọi file/thư mục thuộc giao dịch FileLock, không riêng Chrome Profile. Bỏ phần xác nhận/cảnh báo ACL bổ sung ở popup; chuyển thông tin ACL vào nhật ký và tài liệu. Giữ xác nhận khóa/mở khóa chính, kiểm tra quyền và toàn vẹn. Không tự nâng quyền, không thay đổi ACL của file ngoài phạm vi giao dịch. Chrome vẫn có kiểm tra tiến trình riêng. Chính sách này thay thế ngoại lệ Chrome ở các mục trước.

- Nâng ngân sách handle finalizer từ 8.192 lên 65.536 mục kể cả root, không bỏ giữ handle an toàn. Backup_for_lock kiểm tra số mục trước khi tạo archive/journal; partial resume kiểm tra số mục thực tế còn lại. Tăng SHA-256 worker tối đa 16 theo CPU khả dụng. Thêm unit test biên giới hạn; chưa stress test 65k mục hoặc benchmark. Có thể thất bại an toàn nếu OS hết handle trước giới hạn.

- CI 48201982543: 22/22 unit test, 9/9 compatibility; folder_copy 11/13, hai lỗi kiểm tra ACL sau SetSecurityInfo. Sửa nguyên nhân nghi ngờ: chuyển ACE inherited thành explicit khi bảo vệ DACL và chỉ cho phép khác INHERITED_ACE bit khi so sánh DACL protected. Giữ nguyên SID, mask, thứ tự ACE và readonly. Cho phép retry trạng thái giữa bước DACL/readonly nếu ACL vẫn khớp một trong hai hồ sơ. Bổ sung thông tin protected/readonly/số ACE khi sai; không log SID. Tham chiếu https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setsecurityinfo và https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-inheritance . Chưa xác nhận sửa đúng lỗi CI.

- Tối ưu EncryptSink: gom TAR writes nhỏ vào buffer 1 MiB zeroizing, bypass khi write lớn, giảm số lệnh EVP/GCM và ghi ổ đĩa; giữ nguyên scrypt, AES-GCM, SHA-256, định dạng Python và giới hạn 60 GiB. Lỗi ghi làm stream poisoned, không tạo tag thành công. Test write kích thước hỗn hợp, flush, lỗi I/O. Chưa benchmark/CI.

- Giao diện hiển thị trạng thái đang xử lý, màu trạng thái khóa/mở khóa/phục hồi và lưu ý ACL thay cho popup riêng. CI đóng gói FileLock.zip đúng tên gồm app, hai setup, SHA256SUMS, README; tải lên artifact trước acceptance. Chưa xác nhận artifact của commit mới; online setup cần release khớp, offline setup dùng độc lập.

- Reserve .lock suffix for encrypted archive: reject source folders named *.lock before new backup and reject ambiguous repeated suffix in password_store. Prevent DPAPI key collision between directory foo.lock and archive foo.lock. Keep existing archive intact if rejected; explicit recovery copy remains available for legacy archives. Added integration test; not yet run.

## Independent Rust .lock wire format

- Replace monolithic Python-compatible AES-GCM stream with RustCrypto Argon2id and per-frame AES-256-GCM. New magic byte 02, fixed header, AAD with full header and index/length, mandatory authenticated EOF marker; reject v1 explicitly without mutation. Keep standard TAR/PAX inside rather than inventing another filesystem serialization. Increase payload cap to 1 TiB (filesystem limits still apply), 4 MiB bounded frame buffers, zeroize plaintext and key buffer. OpenSSL remains for RNG/SHA-256 and other code. Fixed Argon2id 64 MiB/3/4; no attacker-controlled cost. Remove Python interop CI and tests; keep legacy source and public fixture for old format rejection, reuse only TAR data for native tests. See FORMAT.md. New format not audited/benchmarked or Windows-tested yet.

- Rà soát định dạng native: sửa binding Hasher mutable, test bỏ hằng BATCH cũ, cập nhật thông báo giới hạn TAR; thêm test không xuất plaintext khi frame đầu bị sửa và không tạo journal/destination nếu gặp archive v1. Chưa xác nhận build/test thành công.

- High-security wire 03: RFC 9106 first recommended KDF 2 GiB/t1/p4, fallible allocation and wipe, independent 256-bit DEK wrapped under KEK, HKDF-SHA256 epoch keys every 256 frames, dedicated zeroized VirtualLock key allocations. Frame AAD binds entire header. Old revisions rejected; password rewrap not yet implemented. Full tests now require >=2 GiB available RAM per KDF and will be slower. No claim of independent audit or performance measurement.

- Mặc định không lưu mật khẩu: checkbox Lưu mật khẩu (DPAPI) tắt khi mở app/chuyển đường dẫn, chỉ load/remember khi bật; không xóa hồ sơ cũ tự động. Giữ chức năng quản lý mật khẩu lưu và DPAPI ACL. Dùng VirtualAlloc riêng từng key trên Windows để tránh nhiều key dùng chung trang VirtualLock; xóa trước unlock/free. Chưa nghiệm thu.

## Chính sách mật khẩu mới nhất

- Theo yêu cầu, quay lại trải nghiệm bản cũ: thiết lập và xác nhận mật khẩu lần đầu, lưu DPAPI theo đường dẫn, tự lấy mật khẩu khi khóa tiếp theo; bắt buộc nhập mật khẩu khi mở khóa/kiểm tra. Bỏ checkbox opt-in. Lưu mật khẩu sau khôi phục đã xác thực cho đúng thư mục thực tế, không ghi đè hồ sơ đường dẫn gốc khi phục hồi riêng. Lỗi lưu trước finalization giữ nguyên các bản dữ liệu. Giữ nguyên crypto revision 03, Argon2id 2 GiB, DEK/HKDF và ACL. Lưu DPAPI tăng rủi ro trước mã độc cùng user. Chưa chạy nghiệm thu Windows cho thay đổi này.

- Transaction-scoped ArchiveSession: derive/unwrap DEK once per backup, restore, reconcile or finalizer, reuse only after comparing exact header and reauthenticating every frame; no global cache. Reopened archive after ACL removal still checks identity, exact header, full authentication and digest. Secret ownership may move between scoped threads (unique locked allocation, no Sync). Format 03 and KDF unchanged. Added regression test for same session and header substitution. No measured speedup yet.

- CI 48204199982: 26/27 unit test; failure std::fs::remove_file on readonly archive with parent DELETE_CHILD. Microsoft documents parent right including readonly children, Rust remove_file can use disposition API. Strengthen new file DENY to include WRITE_EA/WRITE_ATTRIBUTES, support old DPAPI ACL records, use separate DACL/attribute handles and restore exact recorded ACL before attribute access on unlock. Probe parent DELETE_CHILD using current token, show explicit warning; do not alter parent permissions. Test Win32 DeleteFileW + write/attribute denial, assert Rust remove_file fails only where current token lacks parent DELETE_CHILD; record limitation rather than claim universal persistence. This does NOT fix parent bypass itself. References: https://learn.microsoft.com/en-us/windows/win32/fileio/file-access-rights-constants and https://doc.rust-lang.org/std/fs/fn.remove_file.html. Pending Windows CI.

## Anti-Delete scope (latest)

Theo yêu cầu, chống xóa nhầm trực tiếp .lock bằng thao tác bình thường; bỏ yêu cầu chống xóa thư mục cha, Administrator và API cố tình bỏ readonly/DELETE_CHILD. Giữ readonly và ACE deny DELETE/WRITE_DATA/APPEND_DATA/WRITE_EA/WRITE_ATTRIBUTES, xác minh ACL chính xác, rollback và lưu hồ sơ DPAPI. Không thay đổi ACL thư mục cha. Bỏ probe/cảnh báo DELETE_CHILD lặp lại trong GUI. Test DeleteFileW và quyền ghi/thuộc tính, xác minh hồ sơ đúng sau khi đóng/mở handle và đã gỡ khi unlock. Reattach session handle khi startup/browse/refresh cho archive được chọn có hồ sơ ACL đúng và magic hợp lệ; không giải mã, không xác thực mật khẩu, không tự sửa ACL. Chưa kiểm thử Explorer Delete/Shift+Delete thực tế; không đảm bảo mọi shell/API xóa file. Ref: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-deletefilew .

- Guard handoff: return the exact already-authenticated file and ancestor handles from successful lock finalization to the UI. Removes one redundant Argon2id 2 GiB derivation and full archive scan per successful full lock. Existing finalize_lock_verified API wraps the guarded variant for compatibility with tests. On worker failure/disconnect, refresh and reattach only recorded protection; no passwordless unlock or ACL mutation. Added integration test for guard continuity, blocked removal/overwrite, and authenticated unlock after guard drop. Pending Windows CI.

- CI: validate all six ZIP entries against the build outputs/docs by SHA-256; run release-mode test binaries with --no-fail-fast, raise job timeout for production Argon2id cost, add explicit benchmark workflow input for 0/64/256 MiB synthetic streams. No lower-cost test KDF or suppressed failure. Benchmark includes KDF, uses RAM rather than disk, and is not a whole-folder speed result. New workflow not yet verified.

- UI parity: restore timestamped activity log and bounded Unicode-safe footer/path; display selected path, saved DPAPI record presence (metadata-only, not password verification), original locked/open/error colors, state-aware action buttons including interrupted recovery. Debounce typed path refresh 250 ms, clear password edit undo buffer and re-mask after reading. Replace folder/file confirmation popup with two direct browse actions (DUYỆT and TỆP .lock); modern This PC picker follows separately. Existing crypto and actual preflight checks unchanged. Windows visual acceptance pending.

- Replace legacy SHBrowseForFolder/GetOpenFileName with typed IFileOpenDialog from Windows 0.62.2, start at ComputerFolder, no recent-file history or cwd changes, validate selection type, distinguish user cancel and COM error. Folder and archive are separate direct buttons (intentional deviation from original single customized dialog; avoids preliminary modal). Disable Open/Show during workers. No path operation or encryption validation relaxed. Pending Windows compile/visual check.

- UI polish: rounded native owner-drawn buttons with hover/pressed/disabled styles, keyboard focus retained, short horizontal title gradient, persistent compatible paint surface instead of allocation each frame, wheel delta accumulation for high-resolution mice, dispose old DPI fonts/surfaces on transition, compute min track width including frame/scrollbar. Native resize and keyboard behavior retained. Not yet visually tested on Windows.

- Themed modal confirmations: standard native dialog manager, FileLock dark palette and rounded buttons, scrollable message text, safe default No/Cancel, Escape/title-bar close cancel, explicit affirmative button notification required. Retain original decision branches, backup warnings and operation confirmations; if dialog initialization fails use original native MessageBoxW with safe default flags. This does not change crypto/ACL policy. Windows keyboard, accessibility and visual validation pending.

- Fix Windows compiler E0317 in EN_CHANGE callback by discarding InvalidateRect BOOL result; closure now returns (). Prevent parent close during themed modal/reentrant RefCell borrow, retain safe cancel if dialog partially initializes and fails. Reset password visibility/undo on folder selection or edits. No crypto/ACL changes. New CI required.

- CI 48210459066 also identified E0425 (SS_LEFT unavailable in imported windows-sys modules). Use documented default STATIC style 0, retaining left alignment. Pending new CI.

- Python UI parity pass: restore original square horizontal-gradient CanvasButton palette, header three-stop gradient, card borders and top gradient strips, separators, full-width unlock control, original wording/label coordinates, Consolas log and original footer length. Verification remains available through right-click on refresh; no extra visible verify button. Combined This PC picker follows. Native rendering still requires visual comparison on Windows.

- Restore original single DUYỆT action. Use IFileDialogCustomize AddPushButton + typed IFileDialogEvents and IFileDialogControlEvents; folder action selects highlighted directory or current directory; archive uses .lock filter; dialog starts at This PC; validate selected filesystem path and detach events. API signatures checked against windows 0.62.2 docs, Windows build and desktop smoke test pending.

- Restore reference password dialogs for first-use password setup, empty unlock password, and changing saved password. 456px two-field/one-field dialog and 480px three-field change dialog with original Vietnamese text, show/hide toggle, gradients and inline validation. Native edit inputs, zeroizing Rust buffers, clear undo after use; saved password remains automatic on lock; no passwordless unlock. Keep explicit transaction confirmations and conflict recovery. Windows compile and actual visual validation pending.

- Windows build 48350886643 failed in combined picker COM implementation, not crypto: macro-generated ::windows_core was not a direct dependency (E0433/E0277), and wildcard imports exposed raw and typed Shell enum names (E0659/E0053). Pin windows-core 0.62.2 (exactly the already-resolved dependency from runner logs); use explicit typed Shell imports and limited raw Win32 imports. No removal of combined picker or visual changes. New Windows build required.

- Python normal state machine, original status/detail wording, no extra normal lock/unlock confirmation, archive path selected after lock, Enter unlock, async change, worker completion/error dialogs, persist completed selection, keep footer on clear, cancel-safe exit. Exceptional recovery remains accessible in refresh context menu. Engine unchanged; Windows validation pending.

- Port original ThemedMessageDialog visual geometry: 470 logical px, measured body height, double border, tone circle, original title and action labels, orange confirmation gradient, safe cancel, scroll only when message exceeds screen. Align password dialog fields, buttons and validation wording more closely with original. Three-choice Rust recovery retains explicit Yes/No/Cancel. Windows desktop comparison pending.

- Restore original 75-particle seed sequence and Gaussian masks with quarter-pixel phases, frame-time cap and 250ms animation pause after movement; composite onto a reusable 32-bit DIB. Use original embedded 56x56 PNG header instead of scaled ICO; add pinned png decoder (no end-user runtime). Set actual client area to 1060x930, remove visible main scrollbar and route wheel to canvas except log. Native controls still differ from Tk; manual comparison pending.

- Restore Python checkbox colors/geometry and a separate thumb-only 15px log scrollbar, retaining native EDIT text selection and scroll. Persist checkbox state using existing DPAPI settings; mouse drag/wheel updates the log. Add scrollbar geometry tests. Native Windows edit text metrics still require desktop comparison.

- Center native single-line EDIT text vertically in all four main-window input boxes and password-dialog fields. Preserve outer geometry, horizontal alignment, border, native IME/caret/selection/password controls; calculate padding from actual font height and recompute on DPI/font/size change. Add pure inset geometry regression test. Multiline log and message text unchanged. Windows build and actual rendering pending.

- Fix screenshot regression from native WS_BORDER + WM_NCCALCSIZE centering (double horizontal/white border). Remove the nonclient subclass completely. Draw the original Python flat #0D1726 outer field and single #25354D highlight border (#68A7FF on focus) on the canvas, with a borderless native EDIT centered inside by measured font height, retaining left alignment and native selection, IME, password masking, and keyboard behavior. Clicks in outer padding focus the edit; shared geometry for four main fields and password dialogs; DPI recomputes placement/margins. Add geometry regression tests. No engine changes; real Windows appearance requires confirmation.

- Fix reported white EDIT backgrounds (video/screenshot): color callbacks must return a valid dark brush even when the App RefCell is already mutably borrowed during synchronous native messages. Separate paint resources from App, explicitly handle both editable and disabled/read-only control colors, use dark erase for native flat edits and preserve one canvas border; handle password dialog colors without borrowing mutable state. Add Windows regression test forcing reentrant color callbacks. Precompose first frame while hidden, reuse last completed frame on reentrant paint, invalidate parent only for animation and throttle log metrics to 100ms; one GdiGradientFill per button instead of 128 brush allocations; remove duplicate startup refresh. No cryptographic changes. Windows interactive video/screenshot and CI pending.

- Restore Python lock conflict flow: no global Chrome process-name gate during folder lock. Probe known profile files (up to 33 profile roots), retry transient sharing failures, diagnose actual blockers using Restart Manager. Show user-confirmed ĐÓNG CHROME only for verified Chrome PID+creation time in same session; register approved process identities only, no forced shutdown. Otherwise show THỬ LẠI, no automatic process closure. Bounded retry and one fresh source scan before any journal/backup is created; recheck sampled files before archive publication; do not retry or close processes during destructive finalization. Rust journal and verification safety remain. Cache cleaning still uses global Chrome check, to be ported separately. CI and real Windows Chrome tests pending.

- Python lock-engine validation branch: restore revision 01 scrypt and whole-stream AES-GCM for new folder archives, read both 01/03, retain verified handles and journal; stage the normal source as `.lock-recovery` after authenticating the archive. Original Python ACL/settings migration is not included. Windows tests must pass before integration. No claim of 30-second operation until benchmark on the same data.

- Native fast-engine validation: normal full lock uses a metadata-only preflight, hashes the exact source bytes during streaming TAR encryption, checks metadata again and independently hashes every held source object before deletion. Copy-only paths keep their original full snapshot checks. Restore uses a persistent bounded writer pool (up to eight workers, 64 queued small files), retains per-file sync_all, private staging, pre-authentication, independent read-back, journal and final archive authentication. Worker assignment is dynamic; no SSD/HDD detection is claimed. New folder archives remain Python-compatible revision 01 with identical scrypt/AES-GCM parameters; revision 03 decoding is unchanged. Synthetic full-folder benchmark measures phases, including DPAPI save and ACL finalization, without asserting a hardware-specific 30-second deadline.

- Native-only development direction: CI #68 passed with the prior revision 01 writer (4100 files, 383.97 MiB, 4 logical CPUs: lock 6.922 s; unlock 35.142 s). New locks now use Rust revision 03 and its unchanged 2 GiB Argon2id and authenticated frame format. Remove revision 01 encoder; retain a recovery-only reader to avoid stranding earlier Rust-produced archives (same header as Python). Increase bounded small-file write concurrency to 16 maximum, retain flush and integrity checks, and rerun the identical synthetic benchmark. No claim of meeting 30 s until the native benchmark reports results; real hardware timings may differ.

- Password mask: explicitly use the same `*` glyph in the main edit and all password dialogs, including initialization, DPI changes, hide/show and reset; preserve selection and repaint the entire editor. Native password-edit regression test uses synthetic text only.
- Native fast unlock: for a fresh normal revision 03 transaction with no prior journal, authenticate the wrapped key before creating private staging, authenticate every frame before release, require the final authenticated empty frame and EOF before publishing, flush every restored file, independently rehash the restored tree, and reauthenticate the exact archive before deletion. This eliminates one whole-archive prepass; late corruption may leave authenticated partial plaintext in the user+SYSTEM private recovery stage and the original ciphertext/journal are preserved. Revision 01, copy-only and interrupted restore retain full preverification. Restore workers group up to eight small writes before per-file sync_all; no durability flush is removed. Activity log and benchmark report the key verification, writing, and readback timings separately. Main remains unchanged pending Windows CI and user testing.

- Follow-up to CI #76 real-device log (unlock ~57s, extraction/writes 40.42s, stage readback 2.43s): add bounded optional fixed-NTFS volume flush from the pinned directory's volume GUID, using existing process privileges only, no elevation, sector reads/writes, locks or dismounts. Retain up to 8192 exact writable file handles until the volume barrier; overflow and unauthorized or unsuccessful flush use per-file synchronization. Successful volume path also flushes after publication; failure retains archive/journal. Whole-volume flush can affect unrelated I/O latency. Native finalization compares SHA-256 and length of the exact ciphertext authenticated through EOF, bound to the verified plaintext digest, after acquiring the exclusive deletion handle; legacy full verification remains. Large files use reusable 1 MiB transfer buffer. Independent restored-tree SHA-256 and final file identity checks remain mandatory. Added regression tests for ciphertext tampering and failed volume flush fallback. Windows CI and actual profile timings pending.

- Large-file performance validation: CI #93 completed three full transaction benchmarks with exact SHA-256 restoration (383.97 MiB per-file 9.909/12.726s, 767.99 MiB per-file 16.147/30.786s lock/unlock). Switch revision 03 data frames to the existing vendored OpenSSL AES-256-GCM implementation with reusable scratch buffers; keep RustCrypto header wrap, Argon2id 2 GiB, HKDF epoch keys, header, nonce, AAD, frame size and tags unchanged. Do not release decrypted frame bytes until final tag verification succeeds; clear failed plaintext. Cross-check ciphertext and tags against the former RustCrypto backend at frame/epoch boundaries. Add 5248 MiB mixed-file forced-per-file benchmark (approximately 5.5 GB). No claims of speed improvement until measurements are available. No concurrent frame pipeline yet; maintain a controlled single-backend comparison.

- CI #94 success: 94 regular tests, four full transaction benchmarks with exact restored SHA-256; 383.97 MiB forced per-file lock/unlock 8.198/11.090s, 767.99 MiB 14.252/23.902s, 5247.97 MiB 49.791/45.872s. The large case spent 36.84s encoding+sync and 22.95s in restore durability barrier. Next validation overlaps source TAR production with AES-GCM and archive output using a bounded two-block queue; all plaintext buffers are zeroizing, errors preserve source and journal. In per-file restore mode, files >=64 MiB are flushed by one dedicated worker with a bounded two-file queue, joined before publication; small files retain existing durability handling, volume path unchanged. Log encode versus archive sync separately; extraction timing now may include overlapping large-file flush, so compare total duration rather than isolated phases. Regression tests for TAR pipe boundary and injected large-flush failure. No security parameter changes, no parallel crypto frames yet. Main remains unchanged pending CI and real-device testing.

- Transaction recovery & data safety (after CI #95 success): normal 5.5 GB benchmark lock/unlock 50.463/47.349s; speed optimization stopped at user's request. Explicit resume of a named `.lock-recovery` requires a finalize-lock journal whose diagnostic stage exactly matches the independently derived sibling, absence of the original path, fully authenticated archive, and every remaining file/directory verified under held handles before deletion. If a recovery journal remains but only the original path exists, require the full source match rather than a subset. Conflicting/recreated paths and missing/mismatched journal fail closed. GUI exposes recovery directly, uses original archive password for resume, and offers an independent `FileLock-recovered-*` directory even without journal, without deleting prior copies or auto-launching Chrome. Added simulated interruption, wrong password, changed data, sharing conflict, recreated source, missing/mismatched journal and rollback regression tests. Actual abrupt power loss and interactive Windows behavior still require validation. Keep main unchanged until CI and user acceptance.

- CI #96 success: 101 regular tests and four full transaction benchmarks; all five named-recovery regression cases passed, restored SHA-256 matched (5.5 GB lock/unlock 46.205/52.703s). Next safety follow-up: expose retry for interrupted backup with original folder and no archive/recovery; actual engine still validates journal. Explicitly acknowledge an orphaned finalize-unlock journal only if original folder exists, archive and recovery are absent, paths and stage match; rename the exact marker to unique history, never delete or modify data. Warn that archive absence cannot prove integrity; user must inspect and back up before acknowledgment. Treat metadata errors as conflict, not absence. Two additional simulated-state tests. No speed optimization, no automatic cleanup or main merge. Physical power loss, ACL fault injection, and real GUI validation remain pending.

- CI #97 success: 103 regular tests, 4 full transaction benchmarks, orphaned unlock journal tests passed, SHA-256 exact (5.5 GB 50.744s lock / 45.106s unlock). Next safety follow-up: on unsuccessful final unlock ACL/deletion transition, close the archive handles, best-effort restore only the existing FileLock ACL record on the exact original archive identity, verify restored protection, retain all remaining data and journal, and report rollback failure explicitly. Recheck absence of .lock-recovery immediately before removal. Regression injects failure immediately before archive removal, checks identical ciphertext/source, journal and restored NTFS protection, rejects a different file identity, then verifies retry. No crypto or speed changes. Simulated failure is not a physical power-loss test; actual machine and abrupt termination remain unverified. No main merge until user acceptance.

- CI #98 success: 104 regular tests, four complete transaction benchmarks, exact restored SHA-256 (5.5 GB lock/unlock 46.800/43.827s). Injected archive deletion failure restored recorded ACL and allowed retry; identity-mismatch test passed. Next validation adds actual Windows child process termination at two real transaction checkpoints: after source rename and full verification before deletion; and after successful ACL removal before archive deletion. Parent verifies both surviving data states and explicit retry to completion. Synthetic fixture only, bounded child wait, no production engine or speed changes. A forcibly terminated process cannot execute ACL rollback; these tests validate recovery, not automatic ACL protection during the interruption or physical power-loss durability. Main stays unchanged pending user acceptance.


## Windows acceptance gate — CI #99

- CI [#99](https://github.com/Akai-Sin/FileLock/actions/runs/49627012361), tested commit `d10b4ef5f3f9d47e47ca0465ca0083f55950295f`: Windows preview build succeeded; 107 regular tests (including 3 native installer tests), four complete filesystem benchmarks, exact restored SHA-256. Both actual child-process termination regressions passed. 5247.97 MiB / 4100 files, forced per-file flush: lock 48.793s, unlock 43.381s. Production crypto benchmark and publish job were skipped by configuration, not counted as passing.
- [Preview artifact](https://github.com/Akai-Sin/FileLock/actions/runs/49627012361/artifacts/16922711975): FileLock.zip, native installer and SHA-256 checksums, plus generated Cargo.lock. Verify checksums before use. This is not an official release.

### Manual acceptance (pending, disposable data only)

- [ ] On Windows, install the preview in a dedicated app directory; use a separate disposable test folder and keep an independent copy. Test normal lock/unlock twice, compare all filenames and SHA-256 hashes, including Unicode names and empty directories.
- [ ] Keep a benign test application or file handle open inside a disposable target folder, attempt lock, and verify that a refusal or interrupted state does not lose any data. Close the application before using explicit recovery or retry. Never use the only copy of real data for this test.
- [ ] Exercise CẦN KIỂM TRA, KHÔI PHỤC GIAO DỊCH, TIẾP TỤC KHÓA and THỬ LẠI KHÓA when their corresponding interrupted state exists. Verify separate recovery does not overwrite or delete any surviving copy; verify incorrect passwords and unexpected files block destructive finalization.
- [ ] Test Explorer Delete/Shift+Delete on a disposable locked archive after closing FileLock, and normal authenticated unlock afterwards. Document parent DELETE_CHILD and administrator bypass limitations; do not claim absolute deletion prevention.
- [ ] Test password masking, saved-password reuse, manual unlock password, dialogs, DPI and ordinary window interactions on the actual Windows desktop. Verify Chrome profile/cache behavior only against a disposable profile.
- [ ] Review the generated Cargo.lock and dependency/security checks before publication. Do not bypass the lockfile gate. Record exact tested executable hash and any deviations.

No additional performance optimization or production engine modifications are planned in this acceptance step. Abrupt process termination is not physical power-loss testing. Keep main and publication unchanged until manual acceptance and remaining release gates are satisfied.

## Canvas button acceptance — CI #100

- CI [#100](https://github.com/Akai-Sin/FileLock/actions/runs/49643704456), commit `5456fd746c8535c739692ab426ee21de8bdc72ba`, passed 109 regular tests (including installer tests) and four full filesystem benchmarks. Both new Canvas button state and focus-text regression tests passed. These are logic tests, not screenshot comparisons or manual visual acceptance.
- Rust owner-drawn push buttons retain native child controls for input, keyboard access and dialog safety; the supplied legacy Python CanvasButton instead draws image and text items directly on a shared Tk canvas. Rust now buffers the flat gradient and centered text, suppresses background erasure and native focus rectangle, and shares the renderer across push-button dialogs. The first-character keyboard-focus underline is a Rust accessibility addition, not present in the legacy CanvasButton. Do not claim pixel-perfect or architectural parity before manual comparison.
- Preview [artifact](https://github.com/Akai-Sin/FileLock/actions/runs/49643704456/artifacts/16929768421) downloaded and SHA-256 of both EXEs and standalone ZIP independently checked against SHA256SUMS.txt; inner portable EXE matches the standalone EXE. Actual Windows hover, focus, disabled, startup, refresh and DPI visual acceptance pending.
- Synthetic 5247.97 MiB benchmark: lock 60.658s, unlock 60.225s; all restored hashes matched. CI #99 was faster; these are separate runner measurements, not proof of a regression attributable to UI changes. Speed optimization remains out of scope.
- No engine changes or main merge. Publish and production-crypto benchmark not requested. Hold further visual changes pending preview feedback and keep remaining release gates in place.
