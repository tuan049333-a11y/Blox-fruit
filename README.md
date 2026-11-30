# Blox Fruit Browser - bản đã sửa

## Cài đặt
- Node.js 22
- Chạy `npm install`
- Tạo biến môi trường `SESSION_SECRET` là chuỗi bí mật ngẫu nhiên ít nhất 32 ký tự.
- Chạy `npm start`

## Render
- Build Command: `npm install`
- Start Command: `npm start`
- Environment:
  - `SESSION_SECRET`: chuỗi bí mật ngẫu nhiên >= 32 ký tự (tự tạo, không chia sẻ)
  - `NODE_ENV`: `production`

Nếu muốn dữ liệu tài khoản không mất khi Render khởi động lại, gắn Persistent Disk và đặt `DB_PATH` vào thư mục mount, ví dụ `/var/data/game.db`.

## Nội dung
- Đăng ký/đăng nhập bằng SQLite và bcrypt.
- Phiên đăng nhập dùng SQLite session store.
- Render HTTPS reverse proxy được cấu hình `trust proxy`.
- 30 server, tối đa 12 người/server.
- Chọn phe Hải tặc/Hải quân, chat, di chuyển, đánh quái, nhận EXP.
