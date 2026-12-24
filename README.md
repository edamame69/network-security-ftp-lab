# ftp_sessions.py

Ghép kênh điều khiển FTP với kênh dữ liệu từ file PCAP và xuất bảng phiên.

## Yêu cầu
- Python 3.8 trở lên. Không cần cài thư viện ngoài.
- File phải ở định dạng **pcap cổ điển**. Nếu là pcapng, mở bằng Wireshark rồi chọn File → Save As → pcap.

## Cách chạy
Chạy từng lệnh một (không dán cả khối), vì file `.pcap` phải ở đúng đường dẫn bạn gõ.

```bash
# Phân tích cả thư mục
python3 ftp_sessions.py ~/Desktop/ftp-pcaps/m_*.pcap

# Một file, xuất thêm CSV và JSON
python3 ftp_sessions.py ~/Desktop/ftp-pcaps/m_epsv_off_out.pcap --csv ket_qua.csv --json ket_qua.json
```

Nếu control channel không dùng cổng 21 (ví dụ 2121), thêm `--port 2121` vào cuối lệnh.
Không gõ kèm chú thích `#` trên cùng dòng lệnh, vì zsh mặc định không coi nó là chú thích.

## Script làm gì
1. Tìm control connection (mặc định cổng 21), ghép các dòng lệnh và phản hồi.
2. Lấy cổng data từ `PORT`, `EPRT`, `PASV` (227), `EPSV` (229).
3. Tìm gói SYN của data connection sau thời điểm đàm phán, rồi xem bên kia trả SYN-ACK hay RST.
4. Ghi lại lệnh truyền tệp (`LIST`, `RETR`, `STOR`...) và mã kết quả.

## Cột kết quả
| Cột | Ý nghĩa |
|---|---|
| `announced` | IP và cổng data mà lệnh ghi (với EPSV chỉ có cổng, IP lấy từ control connection) |
| `data` | Kết nối data thực tế: nguồn → đích |
| `result` | `OK` (có SYN-ACK), `REFUSED` (RST), `NO_REPLY` (không phản hồi), `NO_SYN` (client không mở kết nối) |
| `transfer` | Lệnh truyền tệp và kết quả (`OK` khi có 226/250) |

## Cờ cảnh báo
- `IP_MISMATCH`: IP trong 227 khác IP mà client đang kết nối tới. Chỉ có ý nghĩa với file bắt **phía client** (`_out`). Ở file phía server (`_in`) cờ này có thể báo nhầm hoặc không báo.
- `FALLBACK->EPRT/PORT`: passive thất bại và client chuyển sang Active.
- Dòng cuối "che mất lỗi passive": `ls` vẫn thành công nên phải chấm pass/fail theo `result` của phiên passive, không theo `transfer`.
- Nếu kênh điều khiển chuyển sang TLS (FTPS), script báo không đọc được lệnh và không ghép được data channel.

## Giới hạn
- Chỉ xử lý IPv4 và TCP, Ethernet / Linux cooked / raw IP.
- Giả định gói đến theo thứ tự (có bỏ qua gói truyền lại).
- Với FTPS Explicit, phần trước `AUTH TLS` vẫn đọc được, phần sau thì không.
