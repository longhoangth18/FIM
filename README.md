# Change Request — Triển khai hệ thống FIM giám sát Webshell (FIM_VPS)

| Trường | Nội dung |
|---|---|
| Mã CR | FIM-2026-014 |
| Ngày lập | 22/07/2026 |
| Người đề xuất | Phòng An toàn thông tin |
| Hệ thống ảnh hưởng | Web server Linux (production) |
| Loại thay đổi | Standard Change — bổ sung monitoring (read-only) |
| Mức ưu tiên | Cao |
| Rủi ro thay đổi | Thấp (không ghi/sửa dữ liệu, rollback tức thời) |
| Trạng thái | Chờ phê duyệt |

---

## 1. Tóm tắt điều hành

Webshell là hình thức persistence phổ biến nhất sau khi một web server bị xâm nhập. Các giải pháp AV truyền thống phát hiện dựa trên **file extension** và **signature (hash) tĩnh** — attacker bypass dễ dàng bằng cách đổi extension và obfuscate payload.

FIM_VPS là công cụ File Integrity Monitoring real-time, phát hiện webshell theo hướng **content-based** (dựa vào nội dung file) thay vì extension, với ruleset 159 rule phủ từ cơ bản đến obfuscation nâng cao, và đẩy event sang Splunk. Công cụ chạy **read-only** (không ghi/sửa/xoá file web), đóng gói thành một binary ELF static chạy được trên mọi bản Linux.

Đề nghị phê duyệt triển khai theo phase (pilot → rollout). Rủi ro vận hành thấp, không phát sinh chi phí license, và bổ sung năng lực detection mà các control hiện tại còn thiếu.

---

## 2. Bối cảnh và vấn đề

Hệ thống hiện chưa có cơ chế phát hiện webshell real-time trên web server. Các gap chính:

- **Bypass bằng đổi extension:** shell PHP đổi đuôi thành `.longth`, `.jpg`, `.gif`… vẫn execute được nếu web config bị chỉnh, nhưng detection theo extension sẽ miss.
- **Obfuscation:** payload mã hoá base64 / nén / XOR / ASCII làm hash thay đổi, khiến signature tĩnh vô hiệu.
- **Thiếu visibility:** không có luồng event chuẩn hoá đẩy về SIEM (Splunk) để alert và điều tra.
- **Upload đồng loạt (burst):** khi nhiều file được tạo cùng lúc, cơ chế scan đơn luồng dễ miss.

Nếu không xử lý, webshell có thể tồn tại âm thầm nhiều tuần, làm bàn đạp cho privilege escalation, đánh cắp dữ liệu và deface — chỉ bị phát hiện khi đã có hậu quả.

---

## 3. Giải pháp và mô hình hoạt động

FIM_VPS nhận file event qua `inotify` (event-driven, không polling), tách khâu watch khỏi khâu scan bằng work queue và worker pool để chịu tải burst, scoring nội dung qua ruleset, và đẩy event JSONL cho Splunk. Một tiến trình reconciliation scan định kỳ đảm bảo không miss.

### 3.1. Data flow (từ khi file xuất hiện đến khi vào SIEM)

```mermaid
flowchart TD
    subgraph SRC["Nguon su kien - Web server"]
        REQ["HTTP request<br/>(upload / RCE / LFI)"]
        WR["File xuat hien trong web root"]
        CFG["Web config thay doi<br/>.htaccess / Apache / Nginx"]
        ACC["Access log"]
        REQ --> WR
    end

    WR -->|"inotify: created / modified / moved"| WATCH["Watcher (inotify observer)"]
    CFG -->|"inotify"| WATCH
    WATCH -->|"enqueue file path"| Q["Work queue"]
    SWEEP["Reconciliation scan (60s)"] -->|"bat file inotify miss"| Q

    Q --> POOL["Worker pool (x4)"]

    subgraph ENG["Detection engine - moi file"]
        direction TB
        M["1 - Doc magic-byte<br/>(bo qua file extension)"]
        CL["2 - Classify<br/>text / binary / polyglot / masquerade"]
        SC["3 - Scoring: 159 rules<br/>sink · input to sink · decoder · entropy"]
        TH{"4 - Score ≥ threshold (10)?"}
        M --> CL --> SC --> TH
    end
    POOL --> M

    TH -->|"No"| DROP["Bo qua - clean"]
    TH -->|"Yes"| SEV["Gan severity + SHA-256"]

    ACC -.->|"time correlation"| CORR["Source-IP correlation"]
    SEV --> CORR
    SEV --> OUT["JSONL event<br/>/var/log/fim/"]
    CORR --> OUT
    CFG --> CFGDIFF["Config diff<br/>+ handler-hijack detection"]
    CFGDIFF --> OUT
    OUT --> SIEM[("Splunk / SIEM<br/>dashboard · alert · investigation")]
```

### 3.2. Chú giải component

| Component | Vai trò |
|---|---|
| Watcher (inotify observer) | Nhận file event khi file trong web root / config được tạo hoặc sửa |
| Work queue + worker pool | Tách watch khỏi scan; burst upload không làm nghẽn, không miss |
| Reconciliation scan (60s) | Safety net: rà lại file thay đổi gần đây, bắt phần `inotify` có thể miss khi burst |
| Detection engine | magic-byte → classify → scoring 159 rule → so threshold |
| Source-IP correlation | Đối chiếu access log để xác định request nào tạo ra file |
| Config monitoring | Baseline config, khi thay đổi xuất diff và cờ handler-hijack |
| JSONL → Splunk | Ghi ngầm event chuẩn hoá vào `/var/log/fim/` cho SIEM ingest |

### 3.3. Các cơ chế then chốt

- **No-miss khi burst upload:** work queue + 4 worker + reconciliation scan 60s.
- **Chống overload file lớn:** file lớn hơn 16 MB chỉ check magic-header, không deep-scan.
- **Config monitoring:** baseline Apache/Nginx/`.htaccess`, khi thay đổi xuất diff nội dung và phát hiện handler-hijack (map extension lạ sang PHP handler).
- **Web root auto-detection từ config** (`root` của Nginx / `DocumentRoot` của Apache) — không hardcode path trong code.
- **Source-IP correlation** từ access log phục vụ điều tra.

---

## 4. Cơ chế detection và so sánh với AV

Khác biệt căn bản: AV truyền thống hỏi *"file này extension gì, có match signature đã biết không?"*; FIM_VPS hỏi *"nội dung file này làm gì?"* (content-based / behavior).

### 4.1. Cách một file được đánh giá

```mermaid
flowchart TD
    A["File moi (inotify event)"] --> B{"Doc magic-byte<br/>khong dua vao extension"}
    B -->|"ELF / PE / Mach-O"| X["Flag: binary trong web root"]
    B -->|"text / anh+code / masquerade"| C["Scan noi dung qua 159 rules"]
    C --> D["Cong don score moi rule match"]
    D --> E{"Score ≥ threshold (10)?"}
    E -->|"No"| F["Bo qua - clean"]
    E -->|"Yes"| G["Gan severity + xuat alert"]
    X --> G
```

Extension không tham gia quyết định; nội dung quyết định. Một shell PHP đổi extension bất kỳ vẫn bị scoring và bắt.

![Real-time detection: thả shell obfuscate đổi đuôi .longth → bắt trong 38 ms, kèm src_ip](proof_live.png)

*Ảnh: thả một shell PHP obfuscate đã đổi đuôi `.longth` vào web root — FIM_VPS bắt trong **38 ms**, chấm 65 điểm, và truy ra `src_ip` của request tạo file.*

### 4.2. Bảng so sánh

| Tiêu chí | AV truyền thống | FIM_VPS |
|---|---|---|
| Cơ sở detection | Signature / hash tĩnh + extension | Content + magic-byte + behavior (scoring) |
| Đổi extension (`.php` → `.longth`) | Miss | Vẫn bắt |
| Payload obfuscate / mã hoá | Hash đổi → miss | Bắt theo decoder pattern |
| Webshell mới, chưa có mẫu (0-day) | Chưa có signature | Bắt theo heuristic sink + input |
| Thời điểm detection | Scan định kỳ / theo lịch | Real-time (`inotify`) |
| Handler-hijack web config (`.htaccess`/`AddType`) | Không theo dõi | Theo dõi + diff |
| Source-IP correlation | Không | Có (từ access log) |
| Xuất SIEM / Splunk | Hạn chế | JSONL chuẩn hoá |
| Tài nguyên | Full-disk scan, nặng theo đợt | Chỉ file mới, gần như idle |

**Định vị:** FIM_VPS bổ sung cho AV/EDR (defense-in-depth), không thay thế. AV/EDR mạnh ở diệt malware toàn hệ thống đã biết; FIM_VPS chuyên sâu detection webshell content-based, real-time trên web server — lấp đúng gap mà detection theo extension/signature để lọt.

---

## 5. Kết quả đánh giá

Test thực tế trên máy chủ Ubuntu (lab), dùng chính binary ELF sẽ triển khai.

### 5.1. Detection

| Kịch bản test | Kết quả | Ghi chú |
|---|---|---|
| Battery 43 biến thể obfuscation (XOR/ASCII/hex/octal/base64/nén/arithmetic/dynamic string reconstruction/repeating-key XOR/deflate) | 43/43 detect | Phủ toàn bộ các họ encoding |
| Shell PHP đổi extension `.longth` / `.js` | Detect | Content-based |
| Binary ELF drop vào web root (giả extension `.php`) | Detect | Rule `EXEC_BINARY_IN_WEBROOT` |
| Inject `AddType … .longth` vào web config | Detect | Kèm config diff |

![Detection coverage: 10 loại webshell/obfuscation khác nhau, 10/10 bắt được](proof_cov.png)

*Ảnh: 10 họ webshell/obfuscation khác nhau thả vào web root — bắt 10/10, phân theo severity (đỏ = critical, vàng = high).*

Với **config hijack** (attacker map `.longth` sang PHP handler để shell đổi đuôi chạy được), FIM_VPS ghi lại sự kiện kèm **diff nội dung** và cờ `handler_hijack`:

![Config-hijack event: added_lines diff + handler_hijack=true, severity medium](proof_cfg.png)

*Ảnh: event `config_modified` — thể hiện đúng dòng bị chèn (`AddType … .longth`), `handler_hijack: true`, và SHA-256 cũ→mới.*

### 5.2. Accuracy và performance

| Chỉ số | Đo được | Đánh giá |
|---|---|---|
| False positive (bộ file PHP/JS/SVG hợp lệ) | 0 | Đạt |
| Burst — 1000 file tạo cùng lúc | 0 miss | Đạt |
| CPU khi idle | ~0,0% | Không đáng kể |
| RAM mỗi host | ~22 MB | Rất nhẹ |
| inotify watch dùng / kernel limit | 131 / 60.873 | Dư lớn |
| Portability (ELF static; `ldd` = "not a dynamic executable") | Mọi Linux | Đạt |

### 5.3. Benchmark hiệu năng (đo thực trên host test)

Môi trường: Ubuntu, 4 vCPU. Chạy chính binary `fim_vps_static` sẽ triển khai, monitor một thư mục; đo footprint qua `/proc`, latency qua chênh lệch giữa thời điểm tạo file và trường `epoch` trong event JSONL.

![Ảnh chụp phiên benchmark FIM_VPS chạy trực tiếp trên host test Ubuntu](benchmark.png)

*Ảnh: output benchmark chạy trực tiếp trên host test (Ubuntu, 4 vCPU) — số liệu bên dưới trích từ chính phiên chạy này.*

| Bài đo | Kết quả | Ghi chú |
|---|---|---|
| Startup (đến khi bắt đầu monitor) | ~510 ms | nạp 159 rule + baseline config |
| RAM idle (RSS toàn tiến trình) | ~22 MB | 15s không hoạt động |
| CPU idle | 0,0% | event-driven, không polling |
| Detection latency (file tạo → event JSONL) | median 22 ms · p95 23 ms · max 23 ms | 30 mẫu |
| Burst 500 file đồng loạt | drain 3,0s · 166 file/s · 0 miss | CPU ~0,48 nhân · RAM đỉnh 23 MB |
| Burst 1000 file đồng loạt | drain 6,0s · 168 file/s · 0 miss | CPU ~0,54 nhân · RAM đỉnh 24 MB |
| Ổn định bộ nhớ | +2,3 MB sau 1500 file | không rò rỉ (leak) |

Nhận xét:

- **Real-time thực sự:** phát hiện trong ~22 ms kể từ khi file xuất hiện — dưới ngưỡng cảm nhận của con người.
- **Chịu tải tốt:** ~160 file/s với 0 miss; burst 1000 file được drain trong ~6s. Với đợt deploy tạo hàng nghìn file, reconciliation scan là backstop đảm bảo không sót dù inotify quá tải.
- **Nhẹ và ổn định:** ~22 MB RAM, CPU chỉ ~0,5 nhân *khi đang xử lý burst* (idle ~0%; trên host 4 vCPU tương đương ~11% toàn máy), và không rò rỉ bộ nhớ sau 1500 file.

Số liệu đo bằng binary ELF thực trên host test; dùng làm baseline để đặt alert threshold cho giai đoạn pilot.

### 5.4. Ví dụ sự kiện JSONL đẩy sang Splunk

Mỗi phát hiện được ghi ngầm một dòng JSON vào `/var/log/fim/*.jsonl`, giàu ngữ cảnh cho SIEM: mức độ, điểm, host, đường dẫn/hash file, danh sách rule khớp (why), và `src_ip` truy từ access log.

![Event JSONL của một webshell bị bắt — format Splunk-ready, kèm src_ip và rule breakdown](proof_json.png)

*Ảnh: một event thật (rút gọn field để hiển thị) — `severity: critical`, `score 65`, đủ `rule_ids` + lý do từng rule, `src_ip: 203.0.113.66` với `attribution: access_log_correlation`.*

---

## 6. Phương án triển khai

### 6.1. Deployment package

Hai file đặt cùng thư mục: `fim_vps_static` (ELF static, ~7 MB) và `rules_vps.json` (159 rule), kèm `SHA256SUMS` để verify integrity. Không cần Python hay cài dependency. Lệnh chạy: `sudo ./fim_vps_static` (auto-detect web root, auto-load ruleset, auto ghi log).

### 6.2. Roadmap

| Phase | Thời lượng | Nội dung |
|---|---|---|
| 0 — PoC | Đã hoàn thành | Build ELF static + 159 rule; test detection, FP, performance, portability (kết quả tại mục 5) |
| 1 — Pilot | Tuần 1–2 | Chạy monitor-only trên 1–2 host non-critical; đấu log vào Splunk; tune threshold và xử lý FP |
| 2 — Rollout | Tuần 3–4 | Cài systemd service tự chạy khi boot cho toàn fleet; dựng dashboard và alert trên Splunk |
| 3 — Vận hành | Liên tục | Bàn giao runbook cho SOC; cập nhật ruleset định kỳ |

**Exit criteria từ Pilot sang Rollout:** FP rate ở mức chấp nhận được và không ảnh hưởng dịch vụ web.

### 6.3. Integration và phân quyền

- Event xuất ngầm dạng JSONL vào `/var/log/fim/` (thư mục `2750`, group readable) để Splunk forwarder ingest, không expose cho mọi user.
- Chạy dưới systemd, auto-restart nếu gặp lỗi.

### 6.4. Rollback plan

Stop service (`systemctl stop fim-vps`) là hoàn tất. Công cụ read-only — không ghi/sửa/di chuyển file web — nên gỡ bỏ không để lại side-effect nào lên production. Rollback window: tức thời.

---

## 7. Đánh giá rủi ro và mitigation

| Rủi ro | Mức | Mitigation |
|---|---|---|
| Chạy quyền root (để đọc web root và nhận `inotify`) | Trung bình | Read-only tuyệt đối, không ghi/sửa file web; siết bằng systemd hardening (`NoNewPrivileges`, `ProtectSystem=strict`, `ReadOnlyPaths`) |
| inotify watch limit với web root rất lớn | Trung bình | Reconciliation scan 60s bắt phần miss; nâng `fs.inotify.max_user_watches` qua sysctl khi cần |
| ReDoS — file dựng riêng gây tốn CPU cho regex | Thấp–Trung bình | Giới hạn đọc 16 MB, worker cố định → chỉ degrade cục bộ, không gây outage |
| False positive gây noise cho SOC | Thấp | FP-guard sẵn có; pilot ở monitor-only; threshold tune được; đo được 0 FP trên bộ test |
| Scope: chỉ webshell server-side Linux (không phủ client-side JS skimmer) | Đã ghi nhận | Scope có chủ đích để tránh noise; có thể mở rộng bằng ruleset riêng nếu cần |

---

## 8. Chi phí và nguồn lực

| Hạng mục | Chi tiết |
|---|---|
| License phần mềm | 0 đồng — công cụ in-house, không phụ thuộc sản phẩm thương mại |
| Tài nguyên host | ~20 MB RAM và CPU không đáng kể mỗi host |
| Hạ tầng thu thập | Tận dụng Splunk hiện có; chỉ thêm một log source |
| Effort triển khai | Pilot ~1–2 tuần; rollout tuỳ quy mô fleet (script cài đặt đã chuẩn hoá) |
| Bảo trì | Cập nhật ruleset định kỳ (chỉ thay `rules_vps.json`, không build lại ELF) |

---

## 9. Test plan và acceptance criteria

- **Detection:** giữ detection rate trên bộ battery 43 mẫu và mẫu mới — mục tiêu ≥ 95%.
- **False positive:** trên host pilot, dưới ngưỡng SOC chấp nhận trong 2 tuần theo dõi.
- **Performance:** CPU < 1%, RAM < 50 MB mỗi host; không ảnh hưởng response time của web.
- **Integration:** event chảy đúng vào Splunk, phân tách được theo host / severity / rule.
- **An toàn:** verify công cụ không ghi/sửa file trong web root (kiểm tra qua audit).

---

## 10. Khuyến nghị và phê duyệt

**Khuyến nghị:** phê duyệt triển khai theo roadmap tại mục 6, bắt đầu bằng pilot ở chế độ monitor-only. Rủi ro thấp, rollback tức thời, chi phí không đáng kể, và bổ sung đáng kể năng lực detection intrusion trên web server.

| Vai trò | Họ tên | Quyết định | Ngày / Chữ ký |
|---|---|---|---|
| Người đề xuất (ATTT) | | Đề xuất | |
| Trưởng phòng ATTT | | Approve / Reject | |
| System owner (Ops) | | Approve / Reject | |
| Cấp phê duyệt (CAB) | | Approve / Reject | |

---

*Tài liệu nội bộ — Change Request FIM-2026-014.*
