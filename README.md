# R1 IMMORTAL OTA — ViNext v14.2 MUSE-SOVEREIGN

Kho cấu hình & bot CI/CD tự cập nhật OTA cho firmware loa Phicomm R1
`r1-gemini-standalone-v2.3.0` (Tầng 1 OTA đọc `youtube-config.json` qua GitHub Raw).

- Repository: `BachDaThan/r1-gemini-ota` · nhánh `main` · Public · MIT
- Runtime: **Python 3 stdlib thuần** (`0` dependency ngoài), chạy `< 10s` ở chế độ offline

## Link dán vào loa R1

```text
https://raw.githubusercontent.com/BachDaThan/r1-gemini-ota/main/youtube-config.json
https://raw.githubusercontent.com/BachDaThan/r1-gemini-ota/main/youtube-config.json.sha3
```

## Schema `youtube-config.json`

```json
{
  "version": "YYYY.MM.DD-N",
  "updated_at": "YYYY-MM-DD",
  "clients": [
    {
      "client_name": "...",
      "client_version": "...",
      "client_num": "...",
      "user_agent": "...",
      "device_make": "...",
      "device_model": "...",
      "os_name": "...",
      "os_version": "...",
      "needs_visitor_data": false,
      "prefer_hls": false
    }
  ],
  "fallback_piped": []
}
```

### 4 Worldline tiến hóa client

| Worldline | `client_num` | Thiết bị | Đặc trưng |
|---|---|---|---|
| `VISIONOS` | `101` | `RealityDevice14,1` | `prefer_hls: true`, giả lập Apple Vision Pro |
| `IOS` | `5` | `iPhone16,2` | ứng dụng YouTube iOS mới nhất |
| `ANDROID_VR` | `28` | `Quest 3` | `needs_visitor_data: true`, Oculus Quest 3 |
| `MUTATION_EXPLORER` | `5` | `iPhone16,2` | tự tăng minor `+1` khi client bị từ chối,UA đồng bộ theo version |

Dữ liệu client lấy trực tiếp từ `yt-dlp/yt-dlp` (`yt_dlp/extractor/youtube/_base.py`)
qua GitHub API, phân tích bằng **AST** trước, dự phòng **Regex** khi cú pháp đổi,
và có bản snapshot thật (`scripts/data/ytdlp_clients_snapshot.json`) cho chế độ offline.

## 4 Phe kiểm toán

- **The Ascetics:** stdlib thuần, không dependency, offline `< 10s`.
- **The Expansionists:** cào đa mẫu từ `yt-dlp`, đột biến minor dự phòng, xuất `ota_audit_report.json`.
- **The Wardens:** Fail-Closed, sao lưu `.youtube-config.last-good.json`,
  **Conformal Risk Control Gate** (`hard_failures == 0`, `R_hat_CRC = (Σloss + 1)/(n + 1) <= 0.30`),
  mã băm **SHA3-256** (`youtube-config.json.sha3`), tự mở Issue `[OTA Auto-Triage]` khi lỗi.
- **The Synthesists:** PR cách ly → Test Gate → Auto-Merge `main` → hậu kiểm `main` → Auto-Revert nếu hỏng.

## 4 Thảm họa Thiên Nga Đen (đã test)

1. **Chặn IP datacenter:** `403`/`429`/`LOGIN_REQUIRED`/`not a bot` → `DATACENTER_IP_BLOCKED`
   (`loss = 0.0`), giữ nguyên mọi client; chỉ `CLIENT_REJECTED` (`loss = 1.0`) khi `400`/`UNPLAYABLE`/`INVALID_CLIENT`.
2. **yt-dlp đổi cú pháp:** Regex dự phòng; nếu cả AST lẫn Regex không đọc được → **exit code `2`**, config cũ nguyên vẹn.
3. **JSON corrupt / hash lệch:** tự khôi phục từ `.youtube-config.last-good.json`, ghi lại SHA3-256;
   nếu cả bản sao hỏng → fail-closed, không ghi đè.
4. **Tiêm nhiễm secret / XSS / IP nội bộ:** `Security Shield` chặn ngay, che khóa bằng `[REDACTED]`,
   không cho phép `AIza...`, `ghp_...`, `<script>`, `127.0.0.1`, `10.*`, `192.168.*` trong artifact JSON.

## Chạy thủ công

```bash
python3 -m unittest discover -s tests -v
python3 scripts/ota_immortal_engine.py            # cào live yt-dlp + probe (nếu có mạng)
python3 scripts/ota_immortal_engine.py --offline  # dùng snapshot thật, không mạng
python3 scripts/ota_immortal_engine.py --verify-only --strict
```

## CI/CD 2 tầng

| Workflow | Kích hoạt | Nhiệm vụ |
|---|---|---|
| `1-ota-sync-pr.yml` | `cron: 0 */6 * * *`, `workflow_dispatch` | Chạy test + engine; nếu `youtube-config.json` đổi → push `ota-auto-sync` (`git push -f`) và mở PR vào `main` (không đẩy thẳng `main`) |
| `2-ota-gate-and-merge.yml` | `pull_request` → `main`, `push` → `main`, `workflow_dispatch` | **Stage A:** test + schema + SHA3 + Shield → xanh thì `gh pr merge --squash`, đỏ thì đóng PR + mở Issue `[OTA Auto-Triage]`; **Stage B:** hậu kiểm `main`, lỗi thì `git revert --no-edit HEAD && git push` |

### Thiết lập quyền trên GitHub (bắt buộc 1 lần)

1. **Settings → Actions → General → Workflow permissions:** chọn *Read and write permissions*.
2. **Settings → Actions → General:** bật **Allow GitHub Actions to create and approve pull requests**.
3. **Settings → Secrets and variables → Actions:** thêm secret `GH_PAT` (classic token có quyền `repo` + `workflow`)
   để việc merge bằng PAT kích hoạt trực tiếp sự kiện `push` hậu kiểm trên `main`.
   Nếu chưa có `GH_PAT`, workflow đã cấp `actions: write` và tự dispatch `workflow_dispatch`
   chế độ `post-merge-verify` ngay sau khi merge, nên Stage B vẫn chạy tự động.
4. Tạo nhãn `ota-auto-merge` (tùy chọn, engine tự gán khi mở PR).
