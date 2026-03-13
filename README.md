# EarnyTask

EarnyTask is a Flask full-stack family chore app with:
- Parent and child accounts
- Child invite codes
- Recurring chores, approvals, balance, streaks
- Stripe subscription checkout + customer portal
- Mobile-first responsive UI + installable PWA shell

## Local run

1. Create and activate a virtual environment.
2. Install dependencies:
   - `pip install -r requirements.txt`
3. Configure environment variables (see `.env.example`).
4. Start app:
   - `python app.py`

## Required environment variables

Copy `.env.example` and set values:
- `FLASK_SECRET_KEY`
- `DATABASE_URL` (SQLite default works locally)
- `APP_DOMAIN` (production URL, no trailing slash)
- `STRIPE_SECRET_KEY`
- `STRIPE_PRICE_MONTHLY`
- `STRIPE_WEBHOOK_SECRET`

## Railway deploy

1. Set all environment variables in Railway service settings.
2. Confirm start command:
   - `gunicorn app:app --bind 0.0.0.0:$PORT`
3. Verify health endpoint:
   - `https://your-domain/healthz`
4. Configure Stripe:
   - Checkout success URL: `https://your-domain/billing/success`
   - Cancel URL: `https://your-domain/billing/cancel`
   - Webhook endpoint: `https://your-domain/stripe/webhook`

## Security notes

- CSRF protection is enabled for state-changing requests.
- Session cookies are `HttpOnly` and secure in production.
- Basic security headers are enabled (CSP, HSTS, frame blocking).
- Do not deploy with default or missing `FLASK_SECRET_KEY`.

## Mobile app readiness

- Responsive UI for parent/child dashboards.
- PWA manifest and service worker included.
- Install prompt appears on supported browsers.
- For App Store/Play Store distribution, wrap this PWA with Capacitor or React Native WebView shell.
