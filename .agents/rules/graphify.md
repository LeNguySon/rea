---
trigger: always_on
description: Consult the graphify knowledge graph at graphify-out/ for codebase and architecture questions.
---

## graphify

This project has a graphify knowledge graph at graphify-out/.

Rules:

- **Pre-Coding Reuse Check (Bắt buộc trước khi viết hàm mới):** Trước khi viết bất kỳ hàm hay class mới nào, bắt buộc chạy `python -m graphify query "<question>"` hoặc `python -m graphify explain "<concept>"` trên `graphify-out/graph.json` để tìm kiếm và tái sử dụng hàm đã có, tránh viết trùng lặp hoặc bỏ sót thông tin.
- For codebase or architecture questions, when `graphify-out/graph.json` exists, first run `graphify query "<question>"` (CLI) or `query_graph` (MCP). Use `graphify path "<A>" "<B>"` / `shortest_path` for relationships and `graphify explain "<concept>"` / `get_node` for focused concepts. When the answer is under a Markdown heading, `graphify section "<heading>"` / `get_section` returns that section's text, so the .md need not be opened. These return a scoped subgraph, usually much smaller than `GRAPH_REPORT.md` or raw grep output.
- If graphify-out/wiki/index.md exists, navigate it instead of reading raw files
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context
- **Post-Coding Test & Graphify Update (Bắt buộc sau khi code xong):** Khi code xong bắt buộc chạy test kiểm chứng, sau đó chạy ngay `python -m graphify update .` để cập nhật đồ thị AST `graphify-out/graph.json` (AST-only, no API cost).
