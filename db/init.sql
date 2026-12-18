CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'staff', 'member')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS categories (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS books (
  id SERIAL PRIMARY KEY,
  title TEXT NOT NULL,
  author TEXT NOT NULL,
  isbn TEXT UNIQUE,
  ddc TEXT,
  cover_url TEXT,
  category_id INT REFERENCES categories(id) ON DELETE SET NULL,
  total_copies INT NOT NULL DEFAULT 1 CHECK (total_copies >= 0),
  available_copies INT NOT NULL DEFAULT 1 CHECK (available_copies >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE books ADD COLUMN IF NOT EXISTS ddc TEXT;
ALTER TABLE books ADD COLUMN IF NOT EXISTS cover_url TEXT;
CREATE INDEX IF NOT EXISTS idx_books_ddc ON books(ddc);

CREATE TABLE IF NOT EXISTS ddc_classes (
  code TEXT PRIMARY KEY CHECK (code ~ '^[0-9]{3}$'),
  name TEXT NOT NULL,
  name_en TEXT NOT NULL
);

INSERT INTO ddc_classes (code, name, name_en) VALUES
  ('000', 'วิทยาการคอมพิวเตอร์ สารสนเทศ และงานทั่วไป (เบ็ดเตล็ด)', 'Computer science, information & general works'),
  ('100', 'ปรัชญาและจิตวิทยา', 'Philosophy & psychology'),
  ('200', 'ศาสนา', 'Religion'),
  ('300', 'สังคมศาสตร์', 'Social sciences'),
  ('400', 'ภาษา', 'Language'),
  ('500', 'วิทยาศาสตร์ (และคณิตศาสตร์)', 'Science'),
  ('600', 'เทคโนโลยี (วิทยาศาสตร์ประยุกต์)', 'Technology'),
  ('700', 'ศิลปะและนันทนาการ', 'Arts & recreation'),
  ('800', 'วรรณกรรม', 'Literature'),
  ('900', 'ประวัติศาสตร์และภูมิศาสตร์', 'History & geography')
ON CONFLICT (code) DO NOTHING;

CREATE TABLE IF NOT EXISTS loans (
  id SERIAL PRIMARY KEY,
  book_id INT NOT NULL REFERENCES books(id) ON DELETE RESTRICT,
  user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  borrowed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  due_at TIMESTAMPTZ NOT NULL,
  returned_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_loans_user ON loans(user_id);
CREATE INDEX IF NOT EXISTS idx_loans_book ON loans(book_id);
CREATE INDEX IF NOT EXISTS idx_loans_open ON loans(returned_at) WHERE returned_at IS NULL;

CREATE TABLE IF NOT EXISTS login_locks (
  email TEXT PRIMARY KEY,
  failed_count INT NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS login_logs (
  id SERIAL PRIMARY KEY,
  email TEXT,
  ip TEXT,
  success BOOLEAN NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_login_logs_ip_time ON login_logs(ip, created_at);

ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS security_logs (
  id SERIAL PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  level TEXT NOT NULL DEFAULT 'info' CHECK (level IN ('info', 'warning', 'critical')),
  event_type TEXT NOT NULL,
  user_id INT,
  email TEXT,
  ip TEXT,
  user_agent TEXT,
  path TEXT,
  method TEXT,
  details JSONB
);
CREATE INDEX IF NOT EXISTS idx_security_logs_created ON security_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_logs_type ON security_logs(event_type);

CREATE TABLE IF NOT EXISTS "session" (
  "sid" varchar NOT NULL COLLATE "default",
  "sess" json NOT NULL,
  "expire" timestamp(6) NOT NULL,
  CONSTRAINT "session_pkey" PRIMARY KEY ("sid") NOT DEFERRABLE INITIALLY IMMEDIATE
);
CREATE INDEX IF NOT EXISTS "IDX_session_expire" ON "session" ("expire");

INSERT INTO categories (name) VALUES
  ('นวนิยาย'), ('วรรณกรรม'), ('วิทยาศาสตร์'), ('คณิตศาสตร์'),
  ('ประวัติศาสตร์'), ('fantasy'), ('การ์ตูน'), ('พัฒนาตนเอง')
ON CONFLICT (name) DO NOTHING;
