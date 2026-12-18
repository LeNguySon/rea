# Immutable Engineering, Reverse Engineering & Packet Parity Rules

Các quy tắc dưới đây là **BẤT BIẾN (Immutable)**, kết hợp triết lý **Ponytail** (tối giản, hiệu quả), **ECC** (kỷ luật 7 bước & kiểm chứng), và **chuẩn Dịch ngược APK / Tái lập Giao thức**:

---

## 1. Triết lý Lập trình Ponytail & ECC (Minimalism & Discipline)

- **Smallest Complete Change (Ponytail)**: Giải quyết triệt để vấn đề với lượng code mới ít nhất. Tuyệt đối không over-engineering, không tạo abstraction/wrapper/option thừa khi chưa có yêu cầu.
- **Tái sử dụng tối đa**: Ưu tiên dùng lại helper, pattern, thư viện sẵn có trong dự án hoặc standard library.
- **Sửa tận gốc (Root-Cause Fix)**: Trước khi sửa bug, phải `grep` toàn bộ các điểm gọi (callers) và sửa một lần tại logic dùng chung.
- **Kỷ luật ECC (Plan -> Test -> Implement -> Review -> Verify -> Learn)**: Mọi logic phi tầm thường (branch, parser, crypto, network, script mới) đều phải có bài test hoặc self-check kiểm chứng thực tế.

---

## 2. Quy trình Nghiên cứu & Đối chiếu APK Gốc khi Phát triển Chức năng

Khi phát triển một chức năng mới hoặc tái tạo/mô phỏng chức năng của ứng dụng:

1. **Nghiên cứu Mã nguồn Mở (Open-Source Research)**: Tìm kiếm, đọc hiểu các dự án mã nguồn mở tương tự hoặc liên quan để học hỏi kiến trúc, thuật toán và best practices.
2. **Đối chiếu trực tiếp với APK Gốc**: Sử dụng pipeline dịch ngược (GraphRAG Neo4j, Jadx, Ghidra 12.2, Frida) để đối chiếu từng bước với luồng thực thi thực tế trong file APK gốc (Java/Smali + Native `.so`).
3. **Lập Kế hoạch Phát triển (Architecture & Plan)**: Tổng hợp giải pháp từ cả hai nguồn (Open-Source + APK gốc), lập kế hoạch rõ ràng rồi mới bắt đầu viết code.

---

## 3. Quy tắc "3-Strike Rule" — Ngừng Sửa Cảm Tính Khi Lỗi Lặp Lại > 3 Lần

- Trong quá trình vận hành hoặc debug code, nếu **1 lỗi xảy ra quá 3 lần lặp đi lặp lại** (sửa quá 3 lần vẫn lỗi):
  1. **DỪNG NGAY** việc sửa chắp vá hoặc đoán mò.
  2. **Lập kế hoạch nghiên cứu lại từ đầu** với tư duy khách quan của kỹ sư nhiều năm kinh nghiệm (tách khỏi giả định cũ, kiểm tra lại toàn bộ chuỗi input -> transform -> output).
  3. **BẮT BUỘC có kiểm chứng bằng hình ảnh và số liệu thực tế**: Không kết luận hoặc sửa theo cảm tính khi chưa có bằng chứng cụ thể (ảnh chụp màn hình, HTTP raw trace, Frida hook log, hex dump, exit code, số liệu đo đạc thực).

---

## 4. Ghi nhớ cứng: Quy tắc Lập trình Gửi Gói Tin Giống Hệt APK Gốc

Khi lập trình giả lập hoặc gửi gói tin (HTTP/HTTPS, WebSocket, TCP/UDP, Protobuf, gRPC) mô phỏng theo file APK:

1. **Khớp 100% Transport & TLS Fingerprint**:
   - Kiểm tra phiên bản HTTP (HTTP/2 vs HTTP/1.1), thứ tự ALPN, Cipher Suites, JA3/JA4 fingerprint (OkHttp / Cronet / BoringSSL của Android). Dùng `curl_cffi` hoặc thư viện TLS-impersonate phù hợp khi server kiểm tra TLS fingerprint.
2. **Khớp chính xác URL, Query & Encoding**:
   - Đúng thứ tự các query parameters, đúng chuẩn URL-encoding (ví dụ `%20` vs `+`, ký tự viết hoa/thường trong hex escape).
3. **Khớp đầy đủ Headers & Thứ tự Headers**:
   - Giữ đúng tên header, giá trị (`User-Agent`, `Accept-Encoding`, `Content-Type`, các header chữ ký như `X-Sign`, `X-Gorgon`, `X-Argus`, `X-Ladon`, `X-Khronos`, v.v.) và thứ tự gửi.
4. **Khớp chính xác Payload & Serialization**:
   - JSON: đúng thứ tự key, không thừa khoảng trắng (`separators=(",", ":")` nếu APK gửi compact JSON).
   - Protobuf / Binary: đúng field tag, wire type, varint/zigzag encoding, thứ tự field.
   - Nén & Mã hóa: kiểm tra chính xác bước nén (`gzip` / `zlib` / `zstd`) và mã hóa (`AES` / `RSA` / `ttencrypt` / custom XOR) trước khi gửi.
5. **Đồng bộ Tham số Động & Chữ ký**:
   - Timestamp, nonce, device ID, session token, và hàm băm/ký phải lấy từ đúng dữ liệu đầu vào thực tế của request đó.
6. **Kiểm chứng Đối chiếu (Differential Check)**:
   - Bắt buộc đối chiếu raw request của code tự viết với raw request bắt được từ APK gốc (qua mitmproxy / Frida hook) để xác nhận khớp hoàn toàn về cấu trúc, số liệu và phản hồi từ server.
