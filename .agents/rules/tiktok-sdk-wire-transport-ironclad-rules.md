# LUẬT THÉP BẮT BUỘC (IRONCLAD RULES): KIẾN TRÚC SDK & LUỒNG GIAO VẬN GÓI TIN TIKTOK v36.5.4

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
