# Changelog

## 0.2.0 - 2026-12-10

- Takeover hints. `run --takeover` follows the CNAME chain of every name and
  warns once, to the screen and your alerts, when one starts to point to a
  name that does not exist. Names that point to services such as GitHub Pages
  or Heroku are marked for a look.
- `subwatch takeover` shows every hint now.
- Webhook bodies gain a `takeover` list; `run --json` gains `takeover` per
  domain and `warnings` per alert channel.
- Files from 0.1 are upgraded when opened, and 0.1 can still read them.

## 0.1.1 - 2026-12-10

Hardening after a security review. Nothing exploitable was found.

- On Linux the data file and the folder subwatch creates for it are private
  from the moment they exist, not a moment later.
- Messages from crt.sh's unencrypted database are cleaned before they reach
  the screen or JSON.
- The Windows installer keeps entries such as `%USERPROFILE%\bin` in your PATH
  as they are, checks the release name before using it, and no longer uses
  GitHub's API, whose hourly limit could stop it.

## 0.1.0 - 2026-12-10

First release.

- `add`, `remove`, `list`, `run`, `watch`, `seen` and `scan`.
- Reads crt.sh (website, then its database) and Cert Spotter.
- Alerts to Discord, Slack, Telegram, ntfy or any webhook.
- `--resolve` and `--only-live`, with wildcard DNS detection.
- A domain no source could read is NOT CHECKED, never "nothing new".
