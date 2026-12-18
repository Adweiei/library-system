# ระบบยืม-คืนหนังสือห้องสมุด

Node.js (Express) + PostgreSQL (Docker) + หน้าเว็บ HTML/CSS/JS

## วิธีรัน

```bash
# 1. เปิดฐานข้อมูลใน Docker (PostgreSQL พอร์ต 5433)
docker compose up -d

# 2. ติดตั้งแพ็กเกจ (ครั้งแรกครั้งเดียว)
npm install

# 3. เริ่มระบบ
npm start
```

เปิดเว็บที่ http://127.0.0.1:3100 (เปลี่ยนพอร์ตได้ใน `.env`)

## บัญชีเริ่มต้น

ฐานข้อมูลตั้งต้นมีเฉพาะบัญชีผู้ดูแลระบบ (`admin@library.local`) ซึ่งใช้รหัสผ่านจาก `ADMIN_PASSWORD` ใน `.env` (ไม่เก็บรหัสผ่านในโค้ดหรือไฟล์ README)

> ถ้าฐานข้อมูลว่าง (ติดตั้งใหม่) ต้องกำหนด `ADMIN_PASSWORD` ใน `.env` ก่อนเริ่มระบบ
> บัญชีบรรณารักษ์และสมาชิกให้ผู้ดูแลระบบสร้างผ่านเมนู **👥 ผู้ใช้** หลังเข้าสู่ระบบ

## สิทธิ์การใช้งาน

- **สมาชิก**: ดูหนังสือ ค้นหา ยืม/คืนหนังสือของตนเอง ดูประวัติการยืมของตนเอง ยืมค้างได้สูงสุด 5 เล่ม
- **บรรณารักษ์**: เพิ่ม/แก้ไข/ลบหนังสือ หมวดหมู่ และยืม-คืนหนังสือให้สมาชิกได้
- **ผู้ดูแลระบบ**: ทำได้ทุกอย่างของบรรณารักษ์ + จัดการผู้ใช้ เปลี่ยนบทบาท รีเซ็ตรหัสผ่าน ลบผู้ใช้

## กติกา

- ยืมได้ 1-60 วัน (ค่าเริ่มต้น 14 วัน)
- ค่าปรับหนังสือเกินกำหนด 5 บาทต่อวัน (แสดงให้เห็นในระบบ)
- หนังสือที่มีประวัติการยืมจะลบไม่ได้

## ความปลอดภัยและฐานข้อมูล

- แอปเชื่อมต่อฐานข้อมูลด้วยผู้ใช้ `library_app` (สิทธิ์เฉพาะ SELECT/INSERT/UPDATE/DELETE ไม่มีสิทธิ์แก้โครงสร้าง)
- ผู้ดูแลฐานข้อมูล `library` ใช้เฉพาะตอนเริ่มระบบผ่าน `DATABASE_ADMIN_URL`
- รหัสผ่านทั้งหมดอยู่ใน `.env` (ไม่เข้า git) ดูตัวอย่างได้ที่ `.env.example`
- ฐานข้อมูลผูกพอร์ต `127.0.0.1:5433` เท่านั้น ไม่รับการเชื่อมต่อจากภายนอกเครื่อง
- สำรองข้อมูลอัตโนมัติทุก 24 ชั่วโมง เก็บย้อนหลัง 14 ไฟล์ใน `backups/` (`.sql.gz`)
- สำรองข้อมูลเองทันที: `npm run backup`
- คืนข้อมูลจากไฟล์สำรอง: `gunzip -c backups/library-YYYYMMDDHHMMSS.sql.gz | docker exec -i library-db psql -U library -d library`
- ตั้งค่าได้ใน `.env`: `BACKUP_INTERVAL_HOURS`, `BACKUP_KEEP`, `BACKUP_DISABLED=true` (ปิดชั่วคราว)

## การตรวจจับเหตุการณ์และ HTTPS

- บันทึกเหตุการณ์ความปลอดภัยลงตาราง `security_logs` (เข้าสู่ระบบ/ล้มเหลว/ถูกล็อก, CAPTCHA ผิด, CSRF ผิด, ไม่มีสิทธิ์, ตรวจพบการโจมตี, ถูกจำกัด rate limit)
- ผู้ดูแลระบบดูได้ที่เมนู **🛡️ ความปลอดภัย** (สรุปสถิติ, การแจ้งเตือน, IP ที่น่าสงสัย, บันทึกเหตุการณ์, ปลดล็อกบัญชี)
- ตรวจจับการโจมตี SQL Injection / XSS / Path Traversal / Command Injection และระงับ IP ที่โจมตีซ้ำ 3 ครั้ง (15 นาที)
- แจ้งเตือนเหตุวิกฤตออก Webhook ได้โดยตั้งค่า `ALERT_WEBHOOK_URL` ใน `.env`
- เปิด HTTPS ใน production: ตั้ง `NODE_ENV=production`, `FORCE_HTTPS=true`, `TRUST_PROXY=true` (เมื่ออยู่หลัง reverse proxy ที่มี TLS) และ `COOKIE_SECURE=true`
- บันทึกเหตุการณ์เก็บย้อนหลัง 90 วัน (ลบอัตโนมัติ)

## โหมด Production (ความปลอดภัยสูง)

1. ตั้งค่าใน `.env`
   - `NODE_ENV=production`
   - `SESSION_SECRET` สุ่มยาวอย่างน้อย 32 ตัวอักษร (ระบบจะไม่ยอมเริ่มถ้าไม่ตั้ง)
   - เปลี่ยนรหัสผ่านเริ่มต้นทั้งหมด และเปลี่ยน `POSTGRES_PASSWORD`, `APP_DB_PASSWORD`
2. เปิด HTTPS แบบใดแบบหนึ่ง
   - **มี reverse proxy (Nginx/Caddy) ที่มี TLS**: ตั้ง `FORCE_HTTPS=true`, `TRUST_PROXY=true`, `COOKIE_SECURE=true`
   - **รัน HTTPS โดยตรง**: ระบุ `HTTPS_KEY_PATH` และ `HTTPS_CERT_PATH` (ไฟล์ PEM) ระบบจะใช้ TLS 1.2 ขึ้นไปและตั้ง Secure cookie/HSTS ให้เอง
3. ระบบมี timeout กัน slowloris (`headersTimeout` 15 วินาที, `requestTimeout` 30 วินาที), จำกัดขนาด header/body, ตั้ง `statement_timeout` ฐานข้อมูล 10 วินาที, และล้าง log/เซสชันเก่าอัตโนมัติทุก 6 ชั่วโมง
4. Audit log: การเพิ่ม/แก้/ลบหนังสือ หมวดหมู่ ผู้ใช้ และการยืม-คืน ถูกบันทึกใน `security_logs` (event `admin_action`)
5. ไฟล์สำรองข้อมูลใน `backups/` มีข้อมูลสำคัญ ควรจำกัดสิทธิ์การเข้าถึงโฟลเดอร์และเก็บสำเนาไว้นอกเครื่อง

> หมายเหตุ: ระบบยังไม่ควรถือว่าปลอดภัย 100% ควรทดสอบ penetration test และตรวจสอบ log สม่ำเสมอ

## Docker, PostgreSQL และ Firewall

- `library-db` ผูกพอร์ตเฉพาะ `127.0.0.1:5433` ไม่รับจากภายนอกเครื่อง
- `db/pg_hba.conf` อนุญาตเฉพาะ local socket ใน container และเครือข่ายส่วนตัว (Docker bridge/private IP) เท่านั้น เปลี่ยนจากค่าเดิมที่เปิด `host all all all`
- Container ตั้ง `read_only`, `no-new-privileges`, ตัด capabilities ทั้งหมดแล้วเพิ่มเฉพาะที่จำเป็น (CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID), จำกัด `pids_limit` 256, `mem_limit` 512MB และจำกัดขนาด log 10MB x 3 ไฟล์
- ก่อนปรับปรุงระบบให้สำรองข้อมูลก่อน: `npm run backup` (ไฟล์อยู่ใน `backups/`)
- ตั้งค่า Windows Firewall ให้บล็อก inbound TCP 5433 และ 3100 (ต้องรันด้วย Administrator):
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts/setup-firewall.ps1
  # ถ้าต้องเปิด HTTPS จากภายนอกผ่าน reverse proxy ให้เพิ่ม -AllowHttps
  ```
- `.env` ไม่อยู่ในโฟลเดอร์ `public/` และระบบตอบ 404/400 กับทุก path ที่เป็นไฟล์จุด (`.env`, `.git` ฯลฯ) รวมถึง `backups/`

## ไฟล์สำคัญ

- `docker-compose.yml` ฐานข้อมูล PostgreSQL
- `db/init.sql` โครงสร้างตารางและหมวดหมู่เริ่มต้น
- `src/server.js` API ทั้งหมด (login, หนังสือ, ยืม-คืน, ผู้ใช้)
- `public/` หน้าเว็บ (login และหน้าจัดการ)
