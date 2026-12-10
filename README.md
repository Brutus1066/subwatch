# subwatch

Get told once when a new subdomain of a domain you watch appears in Certificate Transparency logs.

![subwatch finding a new name and sending it on](https://raw.githubusercontent.com/Brutus1066/subwatch/main/docs/subwatch.png)

Every TLS certificate is written to public logs, so a new `staging.example.com` often shows up there before anyone mentions it. subwatch remembers every name it has seen, so you hear about each one once. It is one program with one local file: no server, no database to set up.

## Install

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Brutus1066/subwatch/main/install.ps1 | iex
```

On Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/Brutus1066/subwatch/main/install.sh | sh
```

Both download the newest release, check its SHA-256 against the release's list, and put `subwatch` on your PATH so it runs from any terminal: `%LOCALAPPDATA%\Programs\subwatch` on Windows, `~/.local/bin` on Linux. Run them again to update. No administrator rights needed.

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
subwatch remove example.com
```

`run`, `list`, `seen` and `scan` take `--json`.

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

Domains with wildcard DNS answer for any name, which is marked. With `--only-live`, a name without a record is held back and asked about again for 14 days, then dropped from the alerts. `subwatch seen` still shows it. Looking up names sends DNS queries for them.

## Scheduling

With cron, every six hours:

```cron
0 */6 * * * $HOME/.local/bin/subwatch run
```

On Windows, use Task Scheduler with `subwatch.exe run`, or keep `subwatch watch` open.

## Where names come from

| Source | Notes |
|---|---|
| [crt.sh](https://crt.sh) | Full history. Often slow or busy. |
| crt.sh's public database | Used when the website fails. It has no TLS, so the data (public) is not encrypted in transit. Turn it off with `--no-database`. |
| [Cert Spotter](https://sslmate.com/certspotter/) | Fast, unexpired certificates only. Asked when crt.sh fails, or always with a free key in `SUBWATCH_CERTSPOTTER_KEY` or with `--certspotter`. |

If no source can answer for a domain it is reported **NOT CHECKED**, never as "nothing new".

Someone on the network path to the crt.sh database could add or hide names in its answer. They can only be valid names under your domain, and the website or Cert Spotter would contradict them later. If you rely on the alerts, use `--no-database`.

## What it cannot do

- It sees names that got a certificate. Internal names without one are missed.
- Logs lag, from minutes to hours.
- A wildcard certificate hides the names under it.
- crt.sh and Cert Spotter are free services run by others. Be gentle: `watch` waits at least an hour.

## Your data

Kept in one SQLite file: `%APPDATA%\kindware\subwatch\data\subwatch.db` on Windows, `~/.local/share/subwatch/subwatch.db` on Linux, or wherever `--db` or `SUBWATCH_DB` says. It holds your webhook addresses, so treat it as a password file. On Linux only you can read it. On Windows the default folder is your own; if you point `--db` at a shared folder, check who else can read it. subwatch talks to the sources above, your alert services, and your DNS resolver if you ask for lookups. Nothing else.

Only watch domains you own or are allowed to test.

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer. By [Kindware](https://kindware.dev).
