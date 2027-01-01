# LUẬT THÉP BẮT BUỘC (IRONCLAD RULES): KIẾN TRÚC SDK & LUỒNG GIAO VẬN GÓI TIN TIKTOK ANDROID (`LAW-020` & `LAW-022` — APK `48.4.2`)

Mọi AI Agent tham gia lập trình, bảo trì, mở rộng hoặc kiểm thử trong dự án `D:\REaTictok\tiktok-re-project` **BẮT BUỘC TUÂN THỦ 100%** các quy chuẩn kiến trúc và bất biến giao vận gói tin dưới đây.

## 1. Luồng Xử Lý & Giao Vận Gói Tin 7 Bước Bất Biến (`TTNetInterceptorPipeline`)

Mọi request gửi tới TikTok qua `TikTokSDK` **BẮT BUỘC** đi qua đúng 7 trạm xử lý theo thứ tự bất biến trong `src/transport_pipeline.py`:

1. **`1_temporal_anchor_and_coherence_guard`**: Khóa chặt 6 mốc thời gian (`_rticket`, `x-ss-req-ticket`, `ts`, `X-Khronos`, `TicketGuard/DeviceGuard timestamp`, và `ttreq` cookie) vào duy nhất 1 `TemporalAnchor(epoch_ms)` ($\Delta t = 0\text{ ms}$).
2. **`2_payload_obfuscation_and_ttencrypt`**: Mã hóa RSA PKCS#1 v1.5 cho `password`, XOR-5 (`xor5_hex_encode`) cho `mobile`/`email`/`code`, và Gzip + Native Unidbg `libEncryptor.so` (`tc\x05\x10\x00\x00`, $\le 100\text{ KB}$) cho body `ttEncrypt`.
3. **`3_base_ss_canonical_query_params`**: Đặt `tt_data=a` ở đầu query nếu `encrypt=True`, nối 47 tham số chung (`common_params`) theo đúng thứ tự bytecode `X.drh.LIZIZ`.
4. **`4_ss_interceptor_stub_and_cookie_ttreq`**: Tính `X-SS-STUB` là **MD5 uppercase của body SAU KHI ĐÃ MÃ HÓA `ttEncrypt`**, kết hợp `TikTokPersistentCookieJar` (RFC 6265) và chuỗi đơn điệu `ttreq` (`>IQI` struct).
5. **`5_native_metasec_and_ecdsa_ticket_guard`**: Ký qua Unidbg `libmetasec_ov.so` (`127.0.0.1:5099/sign`) lấy `X-Argus` ($\ge 700$ chars), `X-Gorgon`, `X-Ladon`, `X-Khronos`. Ghim cố định khóa riêng 32-byte SECP256R1 (`ecdsa_private_key_hex`) trong SQLite `DeviceStore` cho từng thiết bị để ký `tt-ticket-guard-client-data` (v3) và `tt-device-guard-client-data` (v1).
6. **`6_cronet_network_telemetry_and_ja4hb_order`**: Tiêm `x-net-info`, `x-tt-network-quality`, `x-tt-store-region`, `x-tt-store-region-src: did`, `x-bd-client-key`, `x-bd-kmsv`, `x-metasec-pns-event-id`, `x-tt-trace-id`, cùng các khóa đã thu hoạch (`x-tt-token`, `x-tt-cmpl-token`, `x-tt-passport-csrf-token`, `x-vc-bdturing-verify-ticket`), và **bắt buộc sắp xếp thứ tự header qua `serialize_canonical_headers()` (`CRONET_CANONICAL_HEADER_ORDER`)** để khớp `JA4H_b`.
7. **`7_resilient_wire_dispatch_ready`**: Giao vận qua `PrimpBoringSSLTransport` (`chrome_146` Android), tự động nâng `socks5://` lên `socks5h://`, tự động ký lại URL mới khi failover sang cụm host khác (`ResilientExecutionRunner`), và tự động thu hoạch toàn bộ khóa phản hồi (`_harvest_response_security_keys`) lưu vào SQLite `DeviceStore`.

## 2. Luật Thép Kiểm Định Phần Cứng (`100/100`) & Sức Khỏe Hệ Thống (`Doctor 100/100`)

- Hồ sơ phần cứng phải bao gồm đủ 10 nhóm (`build_10group_collector_payload`), IMEI/ICCID chuẩn Luhn, MAC chuẩn IEEE OUI, vector trọng trường cầm tay nghiêng tự nhiên 6-DoF ($\|g\| \approx 9.80665\text{ m/s}^2$, $|a_y| \ge 1.0\text{ m/s}^2$), và đạt **`100/100` (`A+ DEVICE_INTEGRITY_CERTIFIED`)** qua `HardwareAuditEngine`.
- Trước khi hoàn tất bất kỳ thay đổi nào, bắt buộc chạy PASS 100%:
  - `python -m unittest discover -s tests -v`
  - `python -m src.sdk --region VN audit-hardware` (`100/100`)
  - `python -m src.sdk --region VN doctor` (`100/100`)
  - `python -m graphify update .` (cập nhật đồ thị AST `graphify-out/graph.json` sau khi sửa code)

## 3. Luật Thép Chu Trình Viết Hàm Mới, Kiểm Thử & Đồ Thị Tri Thức `Graphify-Labs/graphify`

Cả 2 dự án `D:\REaTictok\tiktok-re-project\graphify-out\` (1,312 nodes, 3,275 edges) và `D:\Androiky\sdk\python\androiky_sdk\graphify-out\` (7,130 nodes, 14,976 edges) đều có sẵn đồ thị AST `graph.json` và `wiki/index.md`. Mọi AI Agent **BẮT BUỘC** tuân thủ chu trình 3 bước sau:

1. **TRƯỚC KHI VIẾT HÀM MỚI (Truy xuất Tìm kiếm & Kiểm tra Tái sử dụng qua Graphify):**
   - Bắt buộc chạy `python -m graphify query "<tên_hàm_hoặc_tính_năng>"`, `python -m graphify explain "<symbol>"`, hoặc `python -m graphify path "<A>" "<B>"` trên `graphify-out/graph.json` (của cả `tiktok-re-project` và `D:\Androiky`) để kiểm tra xem hàm đã tồn tại chưa.
   - Nếu đã có hàm tương đương trong dự án, **BẮT BUỘC tái sử dụng** hoặc mở rộng đúng nơi sở hữu, tuyệt đối không viết hàm trùng lặp hoặc bỏ sót thông tin.
2. **KHI CODE XONG (Bắt buộc Viết Test & Chạy Test):**
   - Mọi hàm/tính năng mới viết xong **BẮT BUỘC phải viết unit test và chạy kiểm thử thực tế** (`python -m unittest discover -s tests -v`, `audit-hardware`, `doctor`) đạt 100% PASS.
3. **SAU KHI CODE & TEST XONG (Bắt buộc Cập nhật Graphify):**
   - Bắt buộc chạy `python -m graphify update .` tại thư mục dự án vừa sửa để cập nhật ngay các hàm/class mới vào đồ thị AST `graphify-out/graph.json`.

## 4. Luật Thép Chữ Ký Động, Phiên Bản APK `48.4.2`, Đối Chiếu Thiết Bị Thực & Chống Phát Hiện Ảo Hóa (`LAW-020` & `LAW-022`)

- **Chuẩn phiên bản APK ký mục tiêu (`48.4.2` — `LAW-022`):** Toàn bộ chuỗi ký di động (`TictokUpPhone`, `REaTictok`, `unidbg-signer`, `TictokCloudServer`) chuyển sang lấy **TikTok Android `48.4.2`** làm bản ký mặc định (`version_code=2024804020`, `short_version_code="480402"`, `sdk_version_str="v05.03.05-ov-android"`, `sdk_version_code=84084000`, `app_register_sdk_ver="v05.03.05-alpha.2"`, `native/48.4.2/libmetasec_ov.so`, `release_build="f0b4bac_20261223"`, `okhttp_version="4.2.243.68-tiktok"`, `cronet_version="61c46069_2026-11-11"`, `quic_version="11b0c8c6 2026-10-27"`, `bdturing_sdk_version="2.4.4.i18n"`). Cấm hạ ngầm xuống `36.5.4`/`40.1.4` hoặc trộn hằng số/header/`.so` giữa các phiên bản; chỉ giữ `36.5.4`/`40.1.4` cho tương thích ngược tường minh khi request khai báo rõ `apk_version`.
- **Không hardcode dữ liệu động & không trộn phiên bản APK:** Mọi tham số theo thiết bị/phiên/môi trường (`ms_settings_android`, `coldStartSec`, `uptimeSec`, `sign_seq`, `header_count`, `f20..f36`, VFS `/proc/*`, `BSSID`, cảm biến/pin, `cpuHardware`, `warmupSigns`) phải dẫn xuất từ `DeviceProfile` (`stableSeed`) hoặc truyền từ runtime; các hằng số nhị phân/mật mã APK khóa khớp **1:1** theo `ApkVersionSignatureSpec` (`appVersion ↔ versionCode ↔ sdkVersionStr ↔ libmetasec_ov.so ↔ apkSignatureHex`), cấm fallback im lặng `"Pixel 7"` khi đã có profile.
- **Đối chiếu thiết bị thực 2 tầng:** Mọi chỉnh sửa signer (`unidbg-signer`, `src/signer.py`, `src/ttencrypt.py`, `mobile-crypto`) bắt buộc chạy đối chiếu với mẫu thực (`POCO F5` / capture sạch): tái bơm `nonce`/`rb` kiểm tra bit-exact và giải mã diff từng field nghiệp vụ trước khi nâng cấp đường `fast` hay `native`.
- **Sạch dấu vết ảo hóa Unidbg:** Bắt buộc khớp PID/TID/UID giữa Linux syscall (`getpid`/`getppid`/`gettid`/`getuid`/`geteuid`), JNI (`Process.myPid()`), và `/proc/self/status`; đồng bộ `/proc/self/maps` với dải `[stack]` & thư viện ELF thật trong Unidbg (`NpthDlVirtualModule` + `linker64`) để không phát sinh `stack memory ... can't not read` hay `linker sym not found`; cấp `readlinkat`/VFS hợp lệ cho `/proc/self/exe` (`/system/bin/app_process64`), `/proc/self/fd/*`, cây `/data/*`, và `base.apk` khớp chữ ký DER; kiểm chứng qua `tests/test_unidbg_anti_virtualization.py` và full-suite `pytest tests/`.
