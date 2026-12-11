# itrola Susu & Credit Union

Members sign up with a phone number and PIN (no Claude account). The app screens and the API run together.

## Try it on your computer
    pip install -r requirements.txt
    SECRET=any-long-string uvicorn main:app --reload
Open http://localhost:8000. The first person to sign up becomes admin.
SMS codes are printed in the terminal until you add SMS keys.

## Put it online (HTTPS)
1. Rent a small server (any Linux VPS) and point your domain's A record at it.
2. Install Docker, copy this folder to the server, then: `cp .env.example .env` and fill in DOMAIN, SECRET and the SMS keys.
3. `docker compose up -d`. Caddy gets the HTTPS certificate by itself.

## SMS codes
Create an Africa's Talking account, then put AT_USERNAME, AT_API_KEY and (optionally) a registered sender ID in `.env`.
Members tap "Forgot PIN?", get a 6-digit code (valid 10 minutes), and set a new PIN.

## Backups
Daily copy, keeping the last 30. Add this line with `crontab -e` on the server:
    0 2 * * * cd /path/to/this/folder && docker compose exec -T app python backup.py
Also copy the `backups` volume off the server now and then.

## Rules
Edit the constants at the top of main.py: loans up to 3x savings, 5% flat, 3/6/12 months, 2% late fee per overdue month.
