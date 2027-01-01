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

---

## 5. Luật Thép Chữ Ký Động, Phiên Bản APK `48.4.2`, Đối Chiếu Thiết Bị Thực & Sạch Dấu Vết Ảo Hóa (`LAW-020` & `LAW-022`)

1. **Phân Tách Bất Biến APK & Cấm Hardcode Tham Số Động (`ApkVersionSignatureSpec` — Chuẩn Mục Tiêu `48.4.2`):**
   - **Cấm** hardcode cố định dữ liệu phụ thuộc thiết bị, phiên, thời gian hoặc môi trường (`"Pixel 7"` fallback, `DEFAULT_MS_SETTINGS_ANDROID`, `coldStartSec`, `uptimeSec`, `header_count`, `sign_seq`, `f20..f36`, `WifiInfo.getBSSID="02:00:00:00:00:00"`, nhiệt độ/điện áp pin tĩnh, CPU ticks bất biến, `cpuHardware="SM8650"` cho mọi SoC, `AndroidResolver(23)` cố định, hay `warmupSigns()` cứng host/UA).
   - **Chuẩn phiên bản APK ký mặc định (`LAW-022`):** Toàn bộ chuỗi ký di động (`TictokUpPhone`, `REaTictok`, `unidbg-signer`, `TictokCloudServer`) chuyển sang chuẩn mục tiêu **TikTok Android `48.4.2`** (`version_code=2024804020`, `short_version_code="480402"`, `sdk_version_str="v05.03.05-ov-android"`, `sdk_version_code=84084000`, `app_register_sdk_ver="v05.03.05-alpha.2"`, `native/48.4.2/libmetasec_ov.so`, `release_build="f0b4bac_20261223"`, `okhttp_version="4.2.243.68-tiktok"`, `cronet_version="61c46069_2026-11-11"`, `quic_version="11b0c8c6 2026-10-27"`, `bdturing_sdk_version="2.4.4.i18n"`).
   - Các hằng số mật mã/chứng chỉ thuộc về nhị phân APK (`DEFAULT_SIGN_KEY`, `GORGON_TABLE_V52`, `license_id`, `METASEC_LICENSE`, `CERT_MUSICAL_LY_907B_HEX`) bắt buộc khóa khớp **1:1** theo từng bản APK trong `ApkVersionSignatureSpec` (`appVersion ↔ versionCode ↔ sdkVersionStr ↔ libmetasec_ov.so ↔ apkSignatureHex`), tuyệt đối không trộn lẫn thông số `36.5.4`/`40.1.4` vào request `48.4.2` hoặc fallback ngầm xuống bản cũ. Chỉ giữ `36.5.4`/`40.1.4` cho tương thích ngược tường minh khi request khai báo rõ `apk_version`.
   - Cơ chế chưa hoàn tất dịch ngược trên đường `fast`/WASM (`mode_tag=0x50000`, `0005` `pre[12:16]`, `tc\x05\x10\x00\x00`) không được giả mạo sai lệch mà phải định tuyến qua Unidbg `native` cho tới khi RE/parity đạt chuẩn.
2. **Đối Chiếu Thiết Bị Thực 2 Tầng (`Real-Device Differential Gate`)**:
   - Mọi chỉnh sửa signer (`unidbg-signer`, `src/signer.py`, `src/ttencrypt.py`, `crates/mobile-crypto`) bắt buộc đối chiếu với thiết bị Android thực (`POCO F5`) hoặc capture sạch: **(a)** tái bơm `nonce`/`rb` để verify bit-exact ở các lớp hỗ trợ, và **(b)** giải mã protobuf/payload để diff từng field nghiệp vụ thay vì so chuỗi Base64 ngẫu nhiên.
3. **Sạch Dấu Vết Ảo Hóa Chữ Ký (`Zero Virtualization & Anti-Unidbg Leaks`)**:
   - Đồng bộ nhất quán PID/TID/UID giữa Linux syscall (`getpid`, `getppid`, `gettid`, `getuid`, `geteuid`), Java JNI (`Process.myPid()`), và `/proc/self/status` + `/proc/self/stat`.
   - Phản chiếu địa chỉ bộ nhớ `[stack]`, `libc.so`, `linker64`, `libEncryptor.so` thật đang map trong Unidbg vào `/proc/self/maps` để triệt tiêu lỗi `stack memory ... can't not read` và `linker sym not found`.
   - Hỗ trợ đầy đủ `readlinkat` & VFS cho `/proc/self/exe` (`-> /system/bin/app_process64`), `/proc/self/fd/*`, `/data/*`, và `base.apk` (`sourceDir`) khớp DER; kiểm soát `0` lỗi `[main]E/METASEC` và `0` `[IO-MISS]` trọng yếu qua `tests/test_unidbg_anti_virtualization.py` và full-suite `pytest tests/`.

## 6. Luật Thép Chống Dịch Ngược & Toàn Vẹn Đóng Gói (`LAW-021`)

1. **Zero Plaintext-Bytecode cho Module Lõi CLI (`tup-core-cli-win64`)**:
   - Toàn bộ 9 module nhạy cảm (`sdk`, `client`, `device_register`, `transport_pipeline`, `cookie_bridge`, `oem_catalog`, `hardware_dna`, `signer_cloud`, `ttencrypt_cloud`) khi đóng gói bản phát hành Cloud-Thin bắt buộc biên dịch sang `.pyd` C/MSVC qua `nuitka --mode=module` và xóa `.py` nguồn khỏi staging; `PYZ` audit trong `D:\TictokUpPhone\packaging\build_runtime_packs.ps1` bắt buộc fail-closed nếu còn `.pyc` thô của các module này hoặc còn module/marker ký local.
2. **Toàn Vẹn Nhị Phân & Server-Side Attestation**:
   - `tup-cli-bridge` xác thực `SHA-256` của `tiktok-re-cli.exe` trước khi spawn; `anti_tamper.rs` gửi `ClientAttestationPayload` lên `D:\TictokCloudServer` (`/v1/auth/activate`, `/v1/auth/heartbeat`) để ghi `audit_events` và thu hồi phiên tự động khi phát hiện giả mạo/bypass.
