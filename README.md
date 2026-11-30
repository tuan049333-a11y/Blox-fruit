# Blox Fruit Browser

Prototype game 3D chạy trên trình duyệt, có tài khoản, chọn phe Hải tặc/Hải quân, chat theo server và farm quái tăng Level.

## Tính năng
- Đăng ký / đăng nhập / đăng xuất.
- Mật khẩu được băm bằng bcrypt; không lưu mật khẩu dạng chữ thường.
- Cookie phiên HttpOnly, SameSite=Lax; session lưu trong SQLite.
- 30 server logic, tối đa 12 người/server.
- Phe Hải tặc hoặc Hải quân được lưu vào tài khoản sau lần chọn đầu tiên.
- Multiplayer qua Socket.IO; chat và vị trí chỉ chia sẻ trong server đang chơi.
- Bản đồ 3D Three.js; WASD/arrow trên máy tính, nút cảm ứng trên điện thoại/iPad.
- Quái Slime; đánh bằng nút ĐÁNH, mỗi quái cho 45 EXP; Level được lưu SQLite.

## Chạy trên máy
Yêu cầu Node.js 20+.

```bash
npm install
# macOS/Linux:
SESSION_SECRET="$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))")" npm start
# Windows PowerShell:
$env:SESSION_SECRET = [guid]::NewGuid().ToString() + [guid]::NewGuid().ToString()
npm start
```
Mở http://localhost:3000

## Deploy Render
- Runtime: Node
- Build Command: `npm install`
- Start Command: `npm start`
- Environment:
  - `NODE_ENV=production`
  - `SESSION_SECRET` = chuỗi ngẫu nhiên dài ít nhất 32 ký tự
  - `DB_PATH=/var/data/game.db`
- Gắn Persistent Disk tại `/var/data` để tài khoản, Level và session không mất khi deploy/restart.
- Dùng một Web Service instance cho bản prototype này. 30 server ở đây là 30 phòng logic trong cùng một tiến trình, không phải 30 máy chủ Render độc lập.

## Giới hạn bản prototype
- Chưa có PvP, trái ác quỷ, nhiệm vụ, inventory, lưu vị trí hoặc hệ thống admin.
- Một tiến trình Node.js; khi mở rộng nhiều instance cần Redis adapter cho Socket.IO và hệ thống quản lý phòng dùng chung.
- Three.js tải từ CDN nên trình duyệt cần Internet.
- Đây là game lấy cảm hứng từ thể loại phiêu lưu hải tặc; không dùng tài sản/nhãn hiệu độc quyền của game khác.
