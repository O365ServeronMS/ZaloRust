# Nghiên cứu Zalo desktop bằng REA

Mục tiêu:
- Hiểu cách app Zalo desktop chính thức làm một tính năng, để làm phiên bản **của riêng mình** trên Zalo Web.

Đây là nghiên cứu để tự viết lại, không phải sao chép.

## Công cụ đã cài trên máy

- Server MCP `rea` đã đăng ký ở cấp người dùng: gọi tool MCP của REA thay vì tự viết script giải nén
  `app.asar` hay tự gọi Ghidra. Không thấy tool `rea` thì khởi động lại Claude Code; vẫn không có thì dùng
  lệnh `rea` trong terminal (cùng chức năng).
- Nạp skill `reverse-engineer-anything` trước khi bắt đầu một phiên nghiên cứu.

| Công cụ | Vị trí / cách gọi |
| --- | --- |
| REA (`rea-agents` 6.9.0) | Lệnh `rea`; MCP server `rea` đã đăng ký cho Claude Code. Cập nhật: `rea update`. |
| Ghidra 12.2 | `D:\Tools\ghidra_12.2_PUBLIC` (biến `GHIDRA_INSTALL_DIR`), chạy trên JDK 26 (`C:\Program Files\Java\jdk-26.0.1`). |
| Frida 17.23.2 | Đi kèm REA, dùng cho phân tích lúc chạy. |

Kiểm tra sức khoẻ: `rea setup --client claude_code --dry-run` (phần `doctor` phải có `availableProviders: ghidra`).

## Mục tiêu phân tích

- App Zalo desktop chính thức (Electron): `%LOCALAPPDATA%\Programs\Zalo\Zalo-<phiên bản>\`
  - JS: `resources\app.asar` (~180 MB). Phân tích tĩnh, không cần Ghidra:
    `rea analyze-javascript-application "<đường dẫn app.asar>" --json`
  - Native: `resources\app.asar.unpacked\` (module `.node`, `.dll`) và các `.exe` → dùng Ghidra qua REA.
- Luôn ghi rõ **phiên bản Zalo** đã phân tích (tên thư mục `Zalo-26.11.12`…), vì kết luận thay đổi theo bản.

## Cách làm

1. Bắt đầu bằng phân tích tĩnh JS (nhanh, rẻ). Chỉ chuyển sang Ghidra khi logic nằm trong file native.
2. Chỉ dùng Frida khi phân tích tĩnh không trả lời được, và **hỏi người dùng trước** khi gắn Frida vào
   tiến trình Zalo đang đăng nhập.
3. Mỗi kết luận phải kèm **bằng chứng**: file, module/hàm, đoạn trích ngắn, hoặc output REA. Phân biệt rõ
   "đã thấy trong code" với "suy luận". Ghi cả những gì chưa xác định được.
4. Lưu kết quả vào `docs/research/zalo-desktop/<chủ-đề>.md` (tiếng Việt). Mẫu gợi ý:
   phiên bản Zalo → câu hỏi → kết luận → bằng chứng → điều chưa rõ → gợi ý áp dụng cho ZaloRust.
5. Đầu ra thô lớn (JSON của REA, file decompile) để trong `output/` (đã gitignore), không commit.

## Giới hạn bắt buộc

- Chỉ phân tích **bản cài trên máy này**, tại chỗ. Không tải Zalo từ nguồn không chính thức.
- **Không commit** mã nguồn, asset, file đã giải nén hay decompile của Zalo vào repo. Trong tài liệu chỉ trích
  đoạn ngắn đủ làm bằng chứng.
- Không đọc, lưu hay gửi đi dữ liệu thật của người dùng (tin nhắn, danh bạ, cookie, token, khoá DB).
  Tài liệu nghiên cứu chỉ mô tả **cách** dẫn xuất khoá hay định dạng dữ liệu, không bao giờ ghi **giá trị** khoá
  hay nội dung tin nhắn thật; ví dụ phải dùng dữ liệu giả hoặc đã che.
- Không gửi request tự động tới máy chủ Zalo, không làm ZaloRust tự gọi API riêng của Zalo. ZaloRust vẫn chỉ nạp
  `chat.zalo.me`.
- Tính năng làm cho ZaloRust phải được viết lại từ đầu dựa trên hiểu biết, không chép code của Zalo.
