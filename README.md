# AuraBoard — Vision Board & Aesthetic Planner

Full-stack web application (`index.html` + `server.py`) with user authentication (Sign Up / Log In / Log Out) and automatic database saving for every change across the Vision Board, Vision Planner, Habits, Journals, Mood Pixels, Time Capsules, and Theme.

## MongoDB Architecture (One Database, Separate Collections/Schemas)

When `MONGODB_URI` is configured, `server.py` stores everything in a single MongoDB database (`MONGODB_DB`, default `auraboard`) across three distinct collections:

1. **`users`** (Auth user schema) — `{ _id, name, email (unique), passwordHash (PBKDF2-SHA256), createdAt }`
2. **`sessions`** (Auth session schema) — `{ tokenHash (unique), userId, createdAt, expiresAt (TTL index) }`
3. **`workspaces`** (User progress schema) — `{ userId (unique), data: { boardTheme, onboardingDone, profile, boardItems, planner, pixels, journals, habits, capsules }, updatedAt }`

When `MONGODB_URI` is not set (and `REQUIRE_MONGODB` is not `true`), `server.py` falls back to local SQLite (`auraboard.db`) for local preview.

---

## Local Setup with Your MongoDB Key

1. Copy `.env.example` to `.env`:
   ```zsh
   cp .env.example .env
   ```
2. Open `.env` and paste your MongoDB Atlas connection string into `MONGODB_URI`.
3. Run the server with the project virtualenv:
   ```zsh
   ./.venv/bin/python server.py
   ```
4. Open http://127.0.0.1:8080 and check http://127.0.0.1:8080/api/health to verify `"database": "mongodb"`.

---

## Deploying Online (Full-Fledged Site with Auth + MongoDB)

### 1. MongoDB Atlas Setup (Free Tier)
1. Create a free cluster at https://www.mongodb.com/cloud/atlas.
2. Under **Database Access**, create a database user with Read/Write access.
3. Under **Network Access**, allow access from anywhere (`0.0.0.0/0`) so your cloud host can connect.
4. Click **Connect → Drivers → Python** and copy your `mongodb+srv://...` connection string.

### 2. Deploy to Render (Using `render.yaml`)
1. Push this folder to a GitHub repository (`.env` and `.venv` are already in `.gitignore`).
2. In Render, click **New → Blueprint** (or **New → Web Service**), connect your repo, and Render will detect `render.yaml`.
3. When prompted for `MONGODB_URI`, paste your MongoDB Atlas connection string.
4. Deploy! Render runs `pip install -r requirements.txt` and `python3 server.py`, using `/api/health` for health checks.

### 3. Deploy to Railway / Fly.io / Docker
- **Railway:** Connect your GitHub repo, add environment variables `MONGODB_URI`, `MONGODB_DB=auraboard`, `REQUIRE_MONGODB=true`. Railway uses `Procfile` (`web: python3 server.py`) automatically.
- **Docker / Cloud Run / Fly.io:** Build and run using the included `Dockerfile`:
  ```zsh
  docker build -t auraboard .
  docker run -p 8080:8080 -e MONGODB_URI="your-uri" auraboard
  ```
