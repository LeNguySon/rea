# Tích hợp AI Agent (Antigravity & ReVa) trong Dịch ngược APK dựa trên GraphRAG

Tài liệu này mô tả quy trình và kiến trúc hệ thống kết hợp các dự án mã nguồn mở để xây dựng một pipeline dịch ngược APK thông minh. Mục tiêu là cho phép một AI Agent (như **Antigravity**) kết hợp cùng **ReVa** (Reverse Engineering Assistant) hiểu được các mối quan hệ phức tạp (Data Flow, Control Flow, Call Graph) trong mã Bytecode (Smali/Java) và Native C/C++ thông qua **Đồ thị Tri thức (Knowledge Graph)**.

---

## 1. Kiến trúc Tổng thể (Architecture)

Hệ thống được chia thành 4 lớp (Layers) chính, giao tiếp với nhau để biến dữ liệu nhị phân thô thành ngữ cảnh mà LLM có thể suy luận được.

```mermaid
graph TD
    A[APK File] -->|Unpack| B(Lớp 1: Trích xuất & Phân tích Tĩnh)
    B -->|Jadx/Androguard| C[Smali/Java AST & CFG]
    B -->|Ghidra + BinExport| D[Native .so CFG & XREFs]

    C -->|Graphify| E(Lớp 2: Code Knowledge Graph)
    D -->|Graphify| E
    E -->|Cypher Queries| F[(Neo4j Graph Database)]

    F <-->|GraphRAG (Truy xuất Sub-graph)| G(Lớp 3: Context & MCP)
    G <-->|Model Context Protocol| H[ReVa - RE Tools]

    H <-->|Cung cấp Công cụ| I(Lớp 4: Tầng Suy luận - AI Agent)
    I[Antigravity Agent] -->|Phân tích/Report| J[Kết quả Dịch ngược]

    I <-->|Cần tham số động?| K(Unidbg / Frida)
    K -->|Hooks/Traces| G
```

---

## 2. Chi tiết các Lớp Thành phần

### Lớp 1: Trích xuất & Phân tích Tĩnh (Extraction Layer)

Lớp này chịu trách nhiệm "đọc" file APK mà không cần chạy nó, chuyển đổi mã máy/bytecode thành dạng cấu trúc cây và đồ thị thô.

- **Jadx / Apktool:** Giải nén APK, dịch ngược Dalvik bytecode (DEX) về mã nguồn Java thô hoặc Smali.
- **Androguard:** Chuyên dùng để phân tích DEX, tạo ra Control Flow Graph (CFG) và Call Graph cho tầng Java một cách tự động.
- **Ghidra (chế độ Headless) + BinExport:** Phân tích các file thư viện `.so` (C/C++). Plugin BinExport xuất toàn bộ cấu trúc hàm, khối lệnh (basic blocks) và tham chiếu chéo (XREFs) dưới dạng Protocol Buffers để máy dễ đọc, bỏ qua các đoạn assembly không cần thiết.

### Lớp 2: Code Knowledge Graph (Lưu trữ Đồ thị)

Dữ liệu từ Lớp 1 quá lớn để đưa trực tiếp vào LLM (sẽ bị tràn token và ảo giác). Ta cần ánh xạ nó thành Node và Edge.

- **Neo4j:** Cơ sở dữ liệu đồ thị (Graph Database) cốt lõi để lưu trữ toàn bộ hệ sinh thái của APK.
- **Lược đồ (Schema) tiêu biểu:**
  - `(:Class {name}) -[:DECLARES]-> (:Method {name, signature})`
  - `(:Method) -[:CALLS]-> (:Method)` _(Ví dụ: `MainActivity.onCreate` gọi `System.loadLibrary`)_
  - `(:Method) -[:READS]-> (:Field)`
  - `(:Method {type: 'Java_JNI'}) -[:JNI_BRIDGE]-> (:NativeFunction {address, name})` _(Cực kỳ quan trọng để liên kết Java và C++)_

### Lớp 3: Tích hợp GraphRAG & Công cụ (Tooling & Retrieval)

Thay vì RAG dựa trên văn bản thuần túy, hệ thống này dùng GraphRAG.

- **GraphRAG:** Khi Agent cần phân tích hàm `A`, GraphRAG sẽ truy vấn Neo4j để lấy **sub-graph** (hàm `A` gọi ai, ai gọi hàm `A`, biến nào bị thay đổi) và chuyển đồ thị này thành JSON hoặc Markdown mô tả cấu trúc.
- **ReVa (Reverse Engineering Assistant) + MCP:** Đóng vai trò là các "kỹ năng" (tools) được expose qua giao thức MCP (Model Context Protocol). Các tool này cho phép Agent gọi các lệnh như:
  - `get_caller_graph(method_id)`
  - `find_jni_implementations(class_name)`
  - `decompile_native_block(address)`

### Lớp 4: Tầng Suy luận (AI Agent - Antigravity)

- **Antigravity CLI/Agent:** Đóng vai trò là bộ não điều phối (Orchestrator). Agent này duy trì mục tiêu của người dùng (ví dụ: _"Tìm thuật toán mã hóa tham số X-Sign trong APK này"_).
- **Cách hoạt động:** Nó lập kế hoạch (Plan), gọi các công cụ của ReVa (qua MCP), phân tích kết quả trả về từ đồ thị Neo4j, viết script Frida nếu cần kiểm chứng, và cuối cùng tổng hợp thành báo cáo.

---

## 3. Kịch bản Thực thi Mẫu (Workflow Example)

**Yêu cầu từ người dùng (đưa cho Antigravity):**
_"Hãy tìm hiểu xem tham số `sign` trong file APK này được tạo ra như thế nào trước khi gửi request HTTP."_

**Luồng suy luận của hệ thống:**

1.  **Khởi tạo:** Antigravity nhận lệnh, yêu cầu hệ thống Lớp 1 (Jadx/Androguard) phân tích APK và đẩy dữ liệu vào Neo4j.
2.  **Truy vấn gốc:** Antigravity gọi ReVa tool: `search_string_in_graph("sign=")` hoặc tìm các class liên quan đến `Retrofit/OkHttp`.
3.  **Duyệt đồ thị (Graph Traversal):**
    - Neo4j trả về kết quả: biến `sign` được tạo bởi hàm `com.app.api.Security.getSign()`.
    - Antigravity gọi tiếp `get_method_body("com.app.api.Security.getSign")`. Nhận thấy đây là một hàm `native`.
4.  **Vượt cầu JNI (JNI Bridge):**
    - Antigravity dùng ReVa truy vấn đồ thị: _"Tìm liên kết JNI_BRIDGE của hàm getSign"_.
    - Neo4j trả về địa chỉ hàm native tương ứng trong `libsec.so` (ví dụ: `0x1A4B0`).
5.  **Phân tích Native:**
    - Antigravity gọi tool: `get_native_cfg(0x1A4B0)`.
    - GraphRAG trích xuất cấu trúc control flow của hàm native này (từ dữ liệu Ghidra BinExport) và cung cấp cho LLM. LLM nhận thấy mã có dấu hiệu bị làm rối (O-LLVM).
6.  **Mô phỏng Động (Fall-back):**
    - Thay vì cố gắng đọc assembly rối, Antigravity tự động sinh ra một đoạn mã **Unidbg** hoặc script **Frida**, truyền các tham số giả mạo vào địa chỉ `0x1A4B0` để xem output trả về, đối chiếu với cấu trúc đồ thị để kết luận đó là thuật toán HMAC-SHA256.

## 4. Tóm tắt Lợi ích

Việc sử dụng **Code Graph (Neo4j)** kết hợp với **ReVa/Antigravity** giải quyết được vấn đề lớn nhất của LLM trong dịch ngược: **Tràn Context Window và mất liên kết logic**. AI giờ đây không phải đọc hàng chục ngàn dòng code một cách mù quáng, mà nó đang "đi dạo" trên một bản đồ (đồ thị) và chỉ xin chi tiết (sub-graph) ở những ngã rẽ mà nó thực sự cần thiết.
