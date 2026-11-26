# FileLock

## Cài đặt

Yêu cầu: Windows 10/11, Python 3.10 trở lên (có Tkinter). Không cần quyền Administrator.

Tải mã nguồn và giải nén, mở CMD hoặc PowerShell trong thư mục FileLock:

```powershell
python -m pip install -r requirements.txt
python FileLock.py
```

Để tạo file EXE độc lập, chạy:

```powershell
python Build_EXE.py
```

Mở `dist/FileLock.exe` sau khi build hoàn tất.

## Hướng dẫn sử dụng

1. Nhấn **DUYỆT** để chọn thư mục cần bảo vệ.
2. Nhấn **KHÓA THƯ MỤC**, nhập và xác nhận mật khẩu (tối thiểu 8 ký tự). Ứng dụng tạo tệp `.lock` và loại bỏ thư mục gốc sau khi xác thực thành công.
3. Để mở khóa, chọn tệp `.lock`, nhập mật khẩu và nhấn **MỞ KHÓA THƯ MỤC**.
4. Để đổi mật khẩu, mở khóa thư mục trước rồi nhấn **ĐỔI MẬT KHẨU**.

**Lưu ý:** Đóng các ứng dụng đang sử dụng thư mục trước khi khóa. Giữ mật khẩu và bản sao lưu độc lập; không có mật khẩu khôi phục. Nếu xảy ra lỗi, không xóa các bản dữ liệu còn lại.
