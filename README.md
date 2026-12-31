# R1 IMMORTAL OTA — ViNext v14.2 MUSE-SOVEREIGN (Root-Cause HLS Immunity)

Kho cấu hình & bot CI/CD tự cập nhật OTA cho firmware loa Phicomm R1
`r1-gemini-standalone-v2.3.0` (Tầng 1 OTA đọc `youtube-config.json` qua GitHub Raw).

**Nguyên nhân gốc & miễn dịch:** Loa bị ngắt tiếng sau ~1 phút khi phát nhạc/mix YouTube dài
do YouTube bóp băng thông luồng nguyên khối `M4A / itag 140` không có `n-sig`.
Mọi client trong cấu hình nay bắt buộc `prefer_hls: true` để luôn chọn luồng HLS `.m3u8`
(`hlsManifestUrl`) ổn định cho track dài > 100 phút. Hàm bất biến `enforce_hls_invariants()`
trong `ota_immortal_engine.py` tự ép cờ và khóa thứ tự ưu tiên ở **mọi** chu kỳ đồng bộ,
không vá tay trên file JSON tĩnh.

- Repository: `BachDaThan/r1-gemini-ota` · nhánh `main` · Public · MIT
- Runtime: **Python 3 stdlib thuần** (`0` dependency ngoài), offline `< 1s`
- Lịch `cron: 0 */6 * * *` và `cron-job.org` Keep-Alive giữ nguyên

## Link dán vào loa R1 (bấm **Cập nhật YT**)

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
      "prefer_hls": true
    }
  ],
  "fallback_piped": []
}
```

### 5 Worldline theo thứ tự ưu tiên HLS (bất biến)

| # | `client_name` | `client_num` | Thiết bị | `needs_visitor_data` | `prefer_hls` | Vai trò |
|---|---|---|---|---|---|---|
| 1 | `VISIONOS` | `101` | `RealityDevice14,1` | `true` | `true` | **HLS Primary** — Apple Vision Pro, `.m3u8` cho cả mix dài |
| 2 | `WEB_SAFARI` | `1` | `Macintosh` / macOS 15.7.3 | `false` | `true` | **HLS Secondary** — Safari macOS/iOS dự phòng `.m3u8` |
| 3 | `IOS` | `5` | `iPhone16,2` | `false` | `true` | Native mobile HLS fallback |
| 4 | `ANDROID_VR` | `28` | `Quest 3` | `true` | `true` | Native mobile HLS fallback |
| 5 | `MUTATION_EXPLORER` | `5` | `iPhone16,2` | `false` | `true` | tự tăng minor `+1` khi client bị từ chối, UA đồng bộ |

`check_hls_invariants()` là cổng **Fail-Closed**: từ chối mọi cấu hình có bất kỳ
`prefer_hls != true`, thiếu client, sai thứ tự 2 vị trí đầu (`VISIONOS -> WEB_SAFARI`),
hoặc `VISIONOS.needs_visitor_data != true`.

Dữ liệu client lấy trực tiếp từ `yt-dlp/yt-dlp` (`yt_dlp/extractor/youtube/_base.py`)
qua GitHub API, phân tích bằng **AST** trước, dự phòng **Regex** khi cú pháp đổi,
và có bản snapshot thật (`scripts/data/ytdlp_clients_snapshot.json`) cho chế độ offline.

## 4 Phe kiểm toán (Red Queen)

- **The Ascetics:** stdlib thuần, không dependency, engine chạy `< 1s`.
- **The Expansionists:** cào `VISIONOS` + `WEB_SAFARI` + `IOS` + `ANDROID_VR` + `MUTATION_EXPLORER`,
  đột biến minor dự phòng, xuất `ota_audit_report.json`.
- **The Wardens:** khóa bất biến `prefer_hls=True`, Fail-Closed, `.youtube-config.last-good.json`,
  **Conformal Risk Control Gate** (`hard_failures == 0`, `R_hat_CRC = (Σloss + 1)/(n + 1) <= 0.30`),
  SHA3-256 (`youtube-config.json.sha3`), tự mở Issue `[OTA Auto-Triage]` khi lỗi.
- **The Synthesists:** tương thích 100% schema Go `r1-gemini-standalone` Tầng 1 OTA,
  PR cách ly → Test Gate → Auto-Merge `main` → hậu kiểm `main` → Auto-Revert nếu hỏng.

## 4 Thảm họa Thiên Nga Đen (đã test)

1. **Hồi quy mất cờ `prefer_hls` / đảo thứ tự khi `yt-dlp` cập nhật:**
   nguồn vào có `prefer_hls: false` hoặc thiếu trường → `enforce_hls_invariants()` ép lại
   `true` cho 100% clients, giữ `VISIONOS` (#1) → `WEB_SAFARI` (#2); cổng Fail-Closed chặn
   mọi artifact vi phạm trước khi commit.
2. **Chặn IP datacenter:** `403`/`429`/`LOGIN_REQUIRED`/`not a bot` → `DATACENTER_IP_BLOCKED`
   (`loss = 0.0`, advisory), giữ `R_hat_CRC <= 0.30` và không xóa client tốt;
   chỉ `CLIENT_REJECTED` (`loss = 1.0`) khi `400`/`UNPLAYABLE`/`INVALID_CLIENT`.
3. **yt-dlp đổi cú pháp / JSON corrupt:** Multi-pattern AST→Regex; không đọc được → exit `2`;
   JSON hỏng hoặc hash lệch → khôi phục nguyên tử từ `.youtube-config.last-good.json`.
4. **Sai lệch SHA3-256 / tiêm nhiễm XSS, SSRF, secret:** `Security Shield` chặn ngay,
   che khóa bằng `[REDACTED]`; cấm `AIza...`, `ghp_...`, `<script>`, `127.0.0.1`, `10.*`, `192.168.*`.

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
| `1-ota-sync-pr.yml` | `cron: 0 */6 * * *`, `workflow_dispatch` | Chạy test + engine; khóa HLS invariant + SHA3 + Shield; nếu `youtube-config.json` đổi → push `ota-auto-sync` (`git push -f`) và mở PR vào `main` (không đẩy thẳng `main`) |
| `2-ota-gate-and-merge.yml` | `pull_request` → `main`, `push` → `main`, `workflow_dispatch` | **Stage A:** test + `check_hls_invariants()` + SHA3 + Shield + CRC → xanh thì `gh pr merge --squash`, đỏ thì đóng PR + mở Issue `[OTA Auto-Triage]`; **Stage B:** hậu kiểm `main` (5 clients, thứ tự HLS, SHA3, JSON), lỗi thì `git revert --no-edit HEAD && git push` |

### Thiết lập quyền trên GitHub (bắt buộc 1 lần)

1. **Settings → Actions → General → Workflow permissions:** chọn *Read and write permissions*.
2. **Settings → Actions → General:** bật **Allow GitHub Actions to create and approve pull requests**.
3. **Settings → Secrets and variables → Actions:** thêm secret `GH_PAT` (classic token có quyền `repo` + `workflow`)
   để việc merge bằng PAT kích hoạt trực tiếp sự kiện `push` hậu kiểm trên `main`.
   Nếu chưa có `GH_PAT`, workflow đã cấp `actions: write` và tự dispatch `workflow_dispatch`
   chế độ `post-merge-verify` ngay sau khi merge, nên Stage B vẫn chạy tự động.
4. Tạo nhãn `ota-auto-merge` (tùy chọn, engine tự gán khi mở PR).
