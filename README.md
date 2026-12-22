# subwatch

Get told once when a new subdomain of a domain you watch appears in Certificate Transparency logs.

![subwatch finding a new name and sending it on](https://raw.githubusercontent.com/Brutus1066/subwatch/main/docs/subwatch.png)

Every TLS certificate is written to public logs, so a new `staging.example.com` often shows up there before anyone mentions it. subwatch remembers every name it has seen, so you hear about each one once. It is one program with one local file: no server, no database to set up.

## Install

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Brutus1066/subwatch/main/install.ps1 | iex
```

On Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/Brutus1066/subwatch/main/install.sh | sh
```

Both download the newest release, check its SHA-256 against the release's list, and put `subwatch` on your PATH so it runs from any terminal: `%LOCALAPPDATA%\Programs\subwatch` on Windows, `~/.local/bin` on Linux and macOS. Run them again to update. No administrator rights needed.

Every release file has a signed build attestation; with [`gh`](https://cli.github.com) you can check one with `gh attestation verify FILE --repo Brutus1066/subwatch`.

Or download a file from [Releases](https://github.com/Brutus1066/subwatch/releases), or build it with Rust 1.89 or newer, on any system:

```sh
cargo install subwatch --locked
```

## Usage

```sh
subwatch add example.com          # records what exists now; only later names are news
subwatch run                      # check every domain once and show what is new
subwatch watch --every 6h         # keep running, if you have no cron
```

```
example.com  2 new names
  https://staging.example.com  2026-12-10 15:57, crt.sh
  https://vpn.example.com  2026-12-10 15:57, crt.sh
```

Other commands:

```sh
subwatch list                     # watched domains and how their last check went
subwatch seen --since 7d          # names recorded lately
subwatch scan example.com         # every name the logs know, without watching
subwatch takeover example.com     # takeover hints for every name, now
subwatch remove example.com
```

`run`, `list`, `seen`, `scan` and `takeover` take `--json`.

New means: a name subwatch has not recorded before, on a certificate issued since you started watching (with two days of slack). A name that shows up late on an older certificate is recorded without an alert.

## Too many names

Some sites get a certificate for every preview or pull request. Mute those:

```sh
subwatch mute '*.preview.example.com' 'pr-*.example.com'
subwatch mute                     # show the patterns
subwatch unmute 'pr-*.example.com'
```

`*` stands for anything, dots included. Muted names are still recorded, shown by `seen` and checked for takeovers; `run` says how many there were.

## Alerts

```sh
subwatch notify add discord -     # then paste the webhook address
subwatch notify add slack -
subwatch notify add telegram - CHAT_ID      # paste the bot token
subwatch notify add ntfy my-secret-topic
subwatch notify add webhook -     # any address; receives JSON
subwatch notify test
```

Giving `-` for a secret keeps it out of your shell history. Addresses and tokens are shown only by their last four characters. A name stays queued until the service accepts the message, so a failed delivery is sent again next run. Alerts never ping anyone and ask for no link previews, which would visit the very hosts you watch. Addresses must start with `https://`, except `localhost`.

## DNS

```sh
subwatch run --resolve            # add the IP addresses of new names
subwatch run --only-live          # alert only for names with a DNS record
```

Domains with wildcard DNS answer for any name, which is marked. With `--only-live`, a name without a record is held back and asked about again for 14 days, then dropped from the alerts. `subwatch seen` still shows it. When DNS does not answer, nothing is dropped and `run` exits with `2`. Looking up names sends DNS queries for them.

## Takeover hints

```sh
subwatch run --takeover           # follow every name's CNAME chain on each run
```

A subdomain often points somewhere else: `shop.example.com` is an alias (a CNAME) for `example-shop.azurewebsites.net`. If that app is deleted but the alias stays, anyone who creates an app with the same name receives your visitors. With `--takeover`, subwatch follows the chain of every name it knows, old ones included, since that is where this happens. It warns once when a name starts to point to something that does not exist:

```
example.com  nothing new
  ! shop.example.com  POSSIBLE TAKEOVER: points to example-shop.azurewebsites.net (Azure App Service), which does not exist  (new)
  ! old.example.com  BROKEN: points to web1.partner.example, which does not exist. A takeover is possible if others can create names under partner.example
  ? docs.example.com  points to example.github.io (GitHub Pages); check that it is still yours
```

- `! POSSIBLE TAKEOVER` The chain ends in a name that does not exist, at a service where anyone can create it, or under a domain that does not exist and may be free to register.
- `! BROKEN` The chain ends in a name that does not exist, under a domain that somebody else runs. Mostly that is only a dead alias to clean up, but it may be a hosting service that is not on the list.

  Both kinds of warning go to your alerts before the new names, and again only if the name is fixed and breaks again, or points somewhere else.
- `?` The name points to a service such as GitHub Pages, S3 or Heroku, where DNS keeps answering after the site is gone. DNS cannot tell; open it and look. `run` shows these for new names only; `subwatch takeover` shows them all.

Wildcard records (`*.example.com`) are checked too, and so are domains whose certificate logs could not be read in that run.

It only asks DNS, through your system's resolver. It never visits the hosts. A lookup that fails changes nothing, so a bad resolver cannot repeat a warning or hide one that stands. The list of services comes from [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz).

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | nothing new |
| 3 | new names |
| 1 | a possible takeover or a broken alias: a name points to something that does not exist (`run --takeover`, `takeover`) |
| 2 | a domain could not be checked (or only in part), DNS did not answer for some names, an alert was not delivered, or subwatch could not run |

A takeover warning wins over everything else, and is `1` on every run until it is fixed, while the alert about it is sent once. Then `2`, because news from an incomplete check may not be all the news. `scan` exits with `0`, or `2` when no source answered in full; a source that failed is always written to standard error, also when the output goes to a file. These are the codes every Kindware tool uses.

## Scheduling

With cron, every six hours:

```cron
0 */6 * * * $HOME/.local/bin/subwatch run --takeover
```

Cron mails you what a job prints. A monitoring system or a script can go by the exit code instead.

On Windows, use Task Scheduler with `subwatch.exe run`, or keep `subwatch watch` open.

## Where names come from

| Source | Notes |
|---|---|
| [crt.sh](https://crt.sh) | Full history. Often slow or busy. |
| crt.sh's public database | Used when the website fails. It has no TLS, so the data (public) is not encrypted in transit. Turn it off with `--no-database`. |
| [Cert Spotter](https://sslmate.com/certspotter/) | Fast, unexpired certificates only. Asked on the first look, when crt.sh fails or answers with nothing (crt.sh can lag behind the logs), or always with a free key in `SUBWATCH_CERTSPOTTER_KEY` or with `--certspotter`. |

If no source can answer for a domain it is reported **NOT CHECKED**, never as "nothing new".

Someone on the network path to the crt.sh database could add or hide names in its answer. They can only be valid names under your domain, and the website or Cert Spotter would contradict them later. If you rely on the alerts, use `--no-database`.

## What it cannot do

- It sees names that got a certificate. Internal names without one are missed.
- Logs lag, from minutes to hours.
- A wildcard certificate hides the names under it.
- Takeover hints come from DNS alone. A subdomain handed to name servers that no longer answer for it is reported as "DNS did not answer", not as a takeover. A `?` needs a look, and some takeovers (for example of a deleted S3 bucket) show no sign in DNS at all.
- crt.sh and Cert Spotter are free services run by others. Be gentle: `watch` waits at least an hour.

## Your data

Kept in one SQLite file: `%APPDATA%\kindware\subwatch\data\subwatch.db` on Windows, `~/.local/share/subwatch/subwatch.db` on Linux, `~/Library/Application Support/dev.kindware.subwatch/subwatch.db` on macOS, or wherever `--db` or `SUBWATCH_DB` says. It holds your webhook addresses, so treat it as a password file. On Linux and macOS only you can read it. On Windows the default folder is your own; if you point `--db` at a shared folder, check who else can read it. subwatch talks to the sources above, your alert services, and your DNS resolver if you ask for lookups or takeover hints. Nothing else.

Only watch domains you own or are allowed to test.

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer. By [Kindware](https://kindware.dev).
