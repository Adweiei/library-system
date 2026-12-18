const path = require('path');
const fs = require('fs');
const zlib = require('zlib');
const { execFile } = require('child_process');

const BACKUP_DIR = path.join(__dirname, '..', 'backups');
const KEEP = Math.max(1, Number(process.env.BACKUP_KEEP) || 14);

// สำรองฐานข้อมูลด้วย pg_dump ใน Docker แล้วบีบอัดเป็น .sql.gz (เก็บย้อนหลังตาม BACKUP_KEEP)
function runBackup() {
  return new Promise((resolve, reject) => {
    try {
      fs.mkdirSync(BACKUP_DIR, { recursive: true });
    } catch (err) {
      return reject(new Error('สร้างโฟลเดอร์สำรองข้อมูลไม่สำเร็จ: ' + err.message));
    }
    const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
    const file = path.join(BACKUP_DIR, `library-${stamp}.sql.gz`);
    const container = process.env.DB_CONTAINER || 'library-db';
    const user = process.env.DB_BACKUP_USER || 'library';
    const db = process.env.DB_NAME || 'library';
    execFile(
      'docker',
      ['exec', container, 'pg_dump', '-U', user, '-d', db],
      { encoding: 'buffer', maxBuffer: 1024 * 1024 * 512 },
      (err, stdout, stderr) => {
        if (err) {
          const detail = stderr && stderr.length ? stderr.toString().slice(0, 200) : err.message;
          return reject(new Error('สำรองข้อมูลไม่สำเร็จ: ' + detail));
        }
        try {
          fs.writeFileSync(file, zlib.gzipSync(stdout));
          const files = fs
            .readdirSync(BACKUP_DIR)
            .filter((f) => /^library-\d{14}\.sql\.gz$/.test(f))
            .sort();
          while (files.length > KEEP) {
            fs.unlinkSync(path.join(BACKUP_DIR, files.shift()));
          }
          resolve(file);
        } catch (e) {
          reject(e);
        }
      }
    );
  });
}

module.exports = { runBackup, BACKUP_DIR };
