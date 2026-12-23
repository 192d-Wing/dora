# dora web UI

A management UI for dora, built on the management API (`docs/management-api.md`).
It needs a dora with `DORA_API_TOKEN` set.

## Run it

Node.js 22.18 or later:

```bash
npm ci
DORA_API_URL=http://127.0.0.1:3333 npm run dev
```

Open <http://localhost:5173>, go to Settings and enter the API token.

`DORA_API_URL` is where dora's management API listens; the value above is the
default. It can also be set in `.env.local`. The browser only talks to the dev
server, which passes the API requests on.

To host the UI, serve the output of `npm run build` (`dist/`) and pass `/v1`,
`/health`, `/docs` and the other paths in `vite.config.ts` to dora. Both have to
be on the same origin, because dora refuses changes that come from another one.
Use HTTPS: the API token is sent with each request.

## Good to know

- The browser keeps the API token in `localStorage`, until it is removed on the
  Settings page.
- A commit writes the config file and stops dora, which reads it at the next
  start. Something has to restart dora: Kubernetes, systemd, a container restart
  policy.
- dora doesn't show TSIG keys. Versions after 0.10.0 keep the current ones when a
  config comes back without them. With 0.10.0 or earlier, the UI refuses to stage
  such a config: change the config file instead, or enter the real keys in the
  editor on the Configuration page.

## Check it

```bash
npm test
npm run build
```
