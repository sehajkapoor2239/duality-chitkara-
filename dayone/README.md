# DAYONE — Every beginning deserves to be remembered
24-Hour Story Wall: two invited people, one shared scrapbook wall, locked by the **server** exactly 24 h after creation, then a permanent keepsake.

## Run (no installs needed)
Requires Node ≥ 22.13 (uses built-in `node:sqlite`, `crypto`, `http`).
```
cp .env.example .env     # optional
npm start                # http://localhost:3000
npm test                 # full API journey incl. locking (3-second lock window)
```
## Demo
1. Register as user A → **Create Your Story Wall** (confetti) → open the wall → **Copy invite link**.
2. Open the link in a private window, register user B → **Join the wall**.
3. Both: **Add a Memory** (drag-drop photo, caption, sticker). Posts and reactions sync every 4 s.
4. To see locking quickly: `LOCK_HOURS=0.01 npm start` (~36 s). The wall flips to the keepsake, writes return HTTP 423.
5. Keepsake: **Download PDF / Print** (browser "Save as PDF"), copy public link.

## Stack & notes
- Backend: Node http + SQLite (`dayone.db`), scrypt password hashing, HMAC-signed JWT in an HttpOnly cookie. Schema is created on boot in `server.js` (users, walls, memories, reactions with FKs, UNIQUE and CHECK constraints).
- Frontend: vanilla JS SPA in `public/index.html` (hash routing, no build step).
- Images: validated (type, magic bytes, ≤5 MB) and stored in `./uploads`.
- Locking: `lockAt = createdAt + LOCK_HOURS`; every write endpoint (memories, reactions, delete, join) checks server time and returns 423 when locked. Nothing is ever deleted.
- API: all endpoints from the brief, plus `POST /api/walls/:id/join {code}`. Keepsake is public once locked; private walls are participant-only before that.

## Not included
React/Vite/Tailwind/Prisma/Postgres, Cloudinary, QR code and a server-rendered PDF — swapped for zero-dependency equivalents so it runs offline.
