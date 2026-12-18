const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env'), override: true });
const { runBackup } = require('../src/backup');

runBackup()
  .then((file) => console.log('สำรองข้อมูลแล้ว:', file))
  .catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
