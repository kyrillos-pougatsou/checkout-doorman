# Checkout Doorman console

Static assets of the operator console and of the public landing page. There is
no build step and no dependency: the Core API reads the four files in
`public/` and serves them itself.

| File | Served at |
|---|---|
| `public/app.html` | `GET /` on the console host, `GET /console` on any host |
| `public/app.js`, `public/app.css` | `GET /console/assets/app.js`, `GET /console/assets/app.css` |
| `public/landing.html` | `GET /` on the landing hosts, `GET /landing` on any host |

The backend lives in `packages/core/src/server/console.ts`: operator sign-in,
the `/api/console/*` API, the page routes above and the edge hook
`GET /internal/verify-cname`.

## First run

```sh
npm run db:migrate
DOORMAN_ADMIN_EMAIL=owner@shop.example DOORMAN_ADMIN_PASSWORD='a long passphrase' npm run bootstrap:operator
npm run start:core
```

The bootstrap command creates the workspace, the owner account, a default
site, a server key (`dm_sk_live_...`) and a read-only MCP key
(`dm_sk_mcp_...`). It prints each secret once, when it is created; running it
again creates nothing and prints none. Then open `http://127.0.0.1:3100/console`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `DOORMAN_APP_HOSTS` | `app.checkoutdoorman.com` | Comma-separated hosts that serve the console at `/` |
| `DOORMAN_LANDING_HOSTS` | `checkoutdoorman.com,www.checkoutdoorman.com` | Hosts that serve the landing page at `/` |
| `DOORMAN_CONSOLE_INSECURE_COOKIES` | unset | Set to `1` outside production to issue the session cookie without `Secure` (as `dm_op`) for a plain-HTTP origin other than localhost |
| `DOORMAN_MASTER_KEY` | — | The session signing key is derived from it; changing it signs every operator out |
| `DOORMAN_EDGE_SECRET` | — | Authenticates the edge on `/internal/verify-cname` |

## Security model

- **Session.** `__Host-dm_op`: `HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=86400`,
  an HMAC-signed token. It stops working when the operator signs out, when the
  account is removed and when its password changes.
- **CSRF.** Every `POST`, `PATCH` and `DELETE` under `/api/console/` must carry
  `X-Doorman-CSRF: 1`, and an `Origin` header, when present, must name the
  console's own host.
- **Brute force.** Five failed sign-ins per address or per e-mail within ten
  minutes answer `429`. Password verification is also capped globally, so a
  sign-in flood cannot take CPU from the decision path.
- **Tenancy.** Every route resolves its site inside the operator's workspace;
  anything else is `404`.
- **Roles.** `viewer` reads; `analyst` also runs the investigation actions and
  the simulator; `admin` and `owner` also manage sites, rules, keys and secrets.
- **Output.** `app.js` builds every element with `createElement` and text
  nodes; it contains no HTML-parsing sink, and the page's content security
  policy allows no inline script or style. The evidence report is rendered
  server-side with every value escaped and carries a policy without
  `script-src`.

## Isolation from `/v1/decide`

Console queries run on their own pool (four connections, 2.5 s statement
timeout, 2.5 s budget per transaction). A change to sites, keys, entities,
links or poison sends `NOTIFY doorman_config_changed` and refreshes the
in-process caches before the response is returned.

## Tests

```sh
TEST_DATABASE_URL=postgres://user@localhost:5432/doorman_test npm run test:console
```

Set `DOORMAN_CONSOLE_BROWSER_BIN` to a Chromium binary to also drive the
console in a real headless browser, and `DOORMAN_CONSOLE_SCREENSHOT_DIR` to
write a screenshot of every screen.
