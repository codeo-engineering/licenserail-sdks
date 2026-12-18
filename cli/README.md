# licenserail CLI

Command-line tool for [LicenseRail](https://licenserail.com) licensing. Single static binary (Go, no dependencies). Command
`licenserail`, alias `lr`. Full reference: [CLI docs](https://licenserail.com/docs/cli/).

```
go install github.com/codeo-engineering/licenserail-sdks/cli/cmd/licenserail@latest   # or download a release binary
licenserail login                       # emailed 6-digit code; the first sign-in creates your organization and a Test key
licenserail products create --code my-app --name "My App"
licenserail features create --product my-app --code export --name "Export"
licenserail customers create --name "Acme"
licenserail licenses create --product my-app --customer cus_... --seats 3 --feature export
licenserail test activate --product my-app
licenserail init typescript --product my-app
licenserail mcp config --client claude
```

`--json` prints stable machine output for agents. Writes send an `Idempotency-Key` (resent with the same key after a network
error); pass `--idempotency-key <id>` to make running a command again safe. `--product` takes the product's code or id. In Live, irreversible actions print an
approval URL; after a person approves in the dashboard, repeat the command with `--approval apr_...`.

Moving from Lemon Squeezy (keys, activations, customers and products, through `/api/v2/imports`):

```
licenserail import lemonsqueezy          # asks for the Lemon Squeezy API key without showing it; dry run: shows the report, writes nothing
licenserail import lemonsqueezy --run --map 100=my-app --map 101=create   # dry run, report, "Import? [y/N]", import with progress
licenserail import confirm imp_... [--map ...] [--keep-key] [--wait]      # confirm a dry run later (agents: --yes --json)
licenserail import status imp_... --wait [--timeout 2h] | list | cancel imp_... | skipped imp_... > skipped.csv
```

The hidden prompt is the safest way to give the key. `--api-key ls_...` and `export LEMONSQUEEZY_API_KEY=ls_...` work too (for
scripts, CI and agents) but typed on a command line they stay in your shell history; read the key without echo first
(`read -rs LEMONSQUEEZY_API_KEY && export LEMONSQUEEZY_API_KEY`, or `$env:LEMONSQUEEZY_API_KEY = Read-Host -MaskInput` in
PowerShell 7) or take it from a secrets manager. Without a terminal (stdin from a pipe, a file or `/dev/null`) the CLI doesn't
prompt: pass the key one of those ways, and `--run` needs `--yes`. Git Bash (mintty) on Windows isn't a console the CLI can prompt
in: run `winpty licenserail …` or use Windows Terminal/PowerShell. Answering anything but `y`, or no answer, stops with exit 1 and
leaves the dry run waiting for `import confirm`.

Waiting for an import stops after `--timeout` (default `30m`, `0` = no limit); the import keeps running on the server and the CLI
prints the `import status ... --wait` that follows it. Network errors, 5xx and 429 (after its `Retry-After`, at most 5 minutes) are retried with backoff (up
to 30 seconds apart); after 20 failed reads in a row the CLI stops.

A test-mode Lemon Squeezy key imports into Test, a live-mode key into Live (use a Live API key, `login --token lr_live_...`).
`--keep-key` agrees to keep the Lemon Squeezy key (encrypted) for live sync after the import. In Live an agent's confirmation needs
a person's approval: the CLI prints the approval URL and the exact `import confirm ... --approval apr_...` to run afterwards.
Cancelling a Live import that is queued or running needs approval for an agent too.

Config: `~/.config/licenserail/config.json` (`%APPDATA%\licenserail` on Windows). Env overrides: `LICENSERAIL_API_KEY`,
`LICENSERAIL_ENV`, `LICENSERAIL_API_URL`.
