THE GULAG — All-in-One (Drag & Deploy)
=====================================
1) GitHub → New repo → name: the-gulag
2) Add file → Upload files → drag ALL files from this ZIP (not the ZIP).
3) Deploy: https://render.com/deploy?repo=https://github.com/YOURNAME/the-gulag

After LIVE:
- App:   https://<your-service>.onrender.com/
- Health:https://<your-service>.onrender.com/health → {"ok":true,"app":"THE GULAG"}

One-time setup (in browser):
- Open /admin/setup → Admin Password is pre-filled (default "changeme"). Paste your Stripe & Discord keys → Save.
  * STRIPE_SECRET_KEY  (sk_...)
  * STRIPE_WEBHOOK_SECRET (whsec_...)
  * DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET
  * DISCORD_REDIRECT_URI (https://<your-service>.onrender.com/auth/callback)

Usage:
- Login with Discord (Dashboard)
- Rewards Store (/store.html) → Redeem items (uses /api/redeem)
- Buy Points (/topup.html) → Creates Stripe Checkout (points added by webhook)
- Leaderboard shows top users by points

Admin:
- Credit points: POST /admin/credit  header X-Admin-Pass: <password>  body {"userId","amount"}
- Fulfill redeem: POST /admin/redeems/{id}/fulfill  header X-Admin-Pass

Note:
- Storage uses JSON files in /data (ephemeral on free hosts). For production, move to a database.
