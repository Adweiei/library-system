const { Pool } = require('pg');

// pool สำหรับแอป: ใช้ผู้ใช้ฐานข้อมูลสิทธิ์จำกัด (DML เท่านั้น ไม่มีสิทธิ์แก้โครงสร้าง)
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 10,
  connectionTimeoutMillis: 5000,
  idleTimeoutMillis: 30000,
  statement_timeout: 10000,
  query_timeout: 10000,
  application_name: 'library-app',
});

// adminPool: ใช้เฉพาะตอนเริ่มระบบเพื่อสร้างตาราง/กำหนดสิทธิ์ (ไม่ใช้ใน request ของผู้ใช้)
const adminPool = new Pool({
  connectionString: process.env.DATABASE_ADMIN_URL || process.env.DATABASE_URL,
  max: 2,
  connectionTimeoutMillis: 5000,
  idleTimeoutMillis: 30000,
  statement_timeout: 30000,
  query_timeout: 30000,
  application_name: 'library-startup',
});

module.exports = { pool, adminPool };
