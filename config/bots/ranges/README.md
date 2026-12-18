# Bot IP ranges

The bot gate reads each bot's published IP ranges from a JSON file here,
named by the `ranges` field in `../known-bots.json`.

The files here are bundled copies of each vendor's own list, read on
Dec 18, 2026. They are only a starting point:

- With `BOT_GATE_AUTO_REFRESH` on (the default when `NODE_ENV=production`),
  the server downloads every bot's `rangesUrl` when it starts and again every
  day, and uses the fresh list in place of the bundled one. A failed or empty
  download keeps whatever list the gate already had.
- `npm run bots:update` downloads the same lists into this folder, for a
  server that can't reach the vendors at run time.

Google, DuckDuckGo and Amazon publish very long lists, so they are not
bundled. Until the first download, Google's crawlers can still pass by reverse
DNS (`rdns` in `known-bots.json`); the others pass only once their list loads,
or with a valid agent signature.

Any JSON shape works: the loader collects every IPv4/IPv6 address or CIDR it
finds, so the vendors' `{"prefixes":[{"ipv4Prefix": ...}]}` format, Amazon's
bare addresses and a plain `["192.0.2.0/24"]` list all load. You can add your
own files the same way.
