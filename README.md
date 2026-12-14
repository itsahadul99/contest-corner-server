# Contest Corner — Server

Express + MongoDB (native driver) + JWT + Stripe backend for the **Contest Corner** contest platform. A single-file API (`index.js`) — kept intentionally as one file.

## Setup

1. Install dependencies

   ```bash
   npm install
   ```

2. Create your local env file from the template and fill in real values:

   ```bash
   cp .env.example .env
   ```

   Required variables:

   | Variable             | What it is                                                        |
   | -------------------- | ----------------------------------------------------------------- |
   | `DB_USER` / `DB_PASS`| MongoDB Atlas user/password (the connection string is built from them) |
   | `STRIPE_SK`          | Stripe secret key — use a **test** key (`sk_test_…`) for development |
   | `ACCESS_TOKEN_SECRETS` | Secret used to sign JWTs (any long random string)               |
   | `PORT`               | Optional. Port to listen on (default `5000`)                      |

3. Run it

   ```bash
   npm start        # production
   npm run dev      # dev with auto-restart
   npm run lint     # syntax check (node --check)
   ```

The server logs `Contest Corner server is running on port: 5000` once it starts and pings MongoDB on boot.

## Notes

- Every protected endpoint expects `Authorization: Bearer <token>`.
- Roles: `user`, `creator`, `admin`. Only admins may change a user's role/status, approve/reject contests, and view/delete everything. Creators manage **their own** contests; participants see only their own payments/win-history. Blocked users are refused on write endpoints.
- Entry fees are computed **server-side** from the stored contest (`POST /create-payment-intent`), and `POST /payments` verifies the Stripe PaymentIntent before recording a registration. A user can register for a contest only once (unique index on `participantEmail + contestId`). Contests with `entryFee ≤ 0` are free and skip Stripe.
- `npm run lint` only syntax-checks `index.js` (no test suite is set up).

## Newer endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/contests?page&size&value&q&fee=free\|paid&open=true&sort=newest\|popular\|prize\|deadline` | public | Filtered, sorted, paginated contest list |
| GET | `/saved/ids`, `/saved` | user | Ids of / full saved (bookmarked) contests |
| PUT, DELETE | `/saved/:contestId` | user | Save / unsave a contest |
| GET | `/stats` | user | Dashboard stats shaped by the caller's role (user, creator, admin) |
| POST | `/subscribe` | public | Newsletter signup (idempotent per email) |

## Payments

- Entry fees use Stripe PaymentIntents. The server verifies the amount, contest and payer before recording an entry.
- **Webhook** `POST /webhooks/stripe` (signature verified with `STRIPE_WEBHOOK_SECRET`) records an entry even if the browser closes after paying, and refunds payments that land after a contest closed. Locally: `stripe listen --forward-to localhost:5000/webhooks/stripe` prints the signing secret to put in `.env`. In production add the endpoint in the Stripe dashboard for `payment_intent.succeeded` and `charge.refunded`.
- `POST /contests/:id/cancel` cancels a live/closed contest and refunds every entry. `POST /payments/:id/refund` (admin) refunds one entry.
- Winners get a payout record (`/payouts`, admin). Prizes are paid outside Stripe; an admin marks them paid with a reference.

## Notifications (in-app)

`GET /notifications?limit&unread=true`, `PATCH /notifications/:id/read`, `POST /notifications/read-all`, `DELETE /notifications/:id`. Created best-effort by `notify()` on: contest approved/rejected/cancelled, review needed (admins), creator applications and decisions, new entries and first submissions (hosts), feedback and shortlisting (entrants), winner declared, payout paid, refunds. Deadline reminders (closing in 24h, time to pick a winner) are created lazily when the user next loads their notifications and fire once per contest (`key`). Notifications expire after 90 days.
