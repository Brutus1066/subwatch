# Changelog

## 1.0.0 - 2026-12-22

- Fixed: `run --takeover` skipped every domain whose certificate logs could not be read in that
  run, so a busy crt.sh also switched the takeover check off. The names known so far are now
  always checked.
- Fixed: "DNS did not answer" counted as "no DNS record". With `--only-live`, a name could be
  dropped from the alerts because the resolver was down on the wrong day. The two are now kept
  apart: nothing is dropped without an answer, and `run` says so and exits with `2`.
- Fixed: a name that crt.sh shows late, on a certificate from before you started watching, was
  reported as new. It is now recorded without an alert, as was already done for Cert Spotter.
- Fixed: S3 buckets with a region in their address (`b.s3.eu-west-1.amazonaws.com`) were not
  recognised.
- Takeover warnings say why. POSSIBLE TAKEOVER is now only for a service where anyone can create
  the missing name, or a domain that does not exist and may be free to register. A dead alias to
  a name under someone else's domain is called BROKEN. Both are still alerts and exit with `1`.
- Wildcard records are checked for takeovers, and 15 more services are known.
- `subwatch mute PATTERN` for sites with a certificate for every preview: such names are recorded
  and not reported. `unmute` and `mute` without a pattern go with it.
- `--json`: `muted` for each domain, `claimable` for each takeover hint, `answered` for DNS.
- Ready-made files and an installer for macOS.

Exit codes and the data file have not changed: 0.3 can still open the file, without the muting.

## 0.3.0 - 2026-12-21

- Exit codes follow the Kindware contract: `0` nothing new, `3` new names, `1` a possible
  takeover, `2` a domain or a DNS chain could not be checked or an alert was not delivered.
  0.2 exited `0` in all these cases, so a cron job could not tell a takeover from a quiet day.
- The first look asks Cert Spotter as well as crt.sh, and so does any later check where
  crt.sh answered with no names, only in part, or only through its database. crt.sh can lag
  behind the logs: it answered no names for a domain whose certificates were three days old,
  and 0.2 took that for a complete first look, so those names would later have been
  reported as new.
- crt.sh's database search stops at 500,000 names; a search that reaches that is now
  reported as partial, and Cert Spotter is asked as well, instead of counting as complete.
- `run --takeover` says when DNS did not answer for some names, and exits `2`; 0.2 left
  them out without a word, so an unfinished takeover check looked complete.
- Problems are written to standard error even when the output is not a terminal (`scan`,
  `takeover`, and a takeover check that could not start).
- An answer larger than 64 MB is an error that says so.
- Alerts are built by the code all Kindware tools share (`kindware-core`). Takeover warnings
  are now grouped by domain in chat messages; webhook bodies are unchanged.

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
