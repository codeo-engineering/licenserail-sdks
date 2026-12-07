# licenserail CLI

Single static binary (Go, no dependencies). Command `licenserail`, alias `lr`.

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
export LEMONSQUEEZY_API_KEY=...          # or --api-key, or leave both out to be asked (the key is never shown or printed)
licenserail import lemonsqueezy          # dry run: reads Lemon Squeezy, shows the report, writes nothing
licenserail import lemonsqueezy --run --map 100=my-app --map 101=create   # dry run, report, "Import? [y/N]", import with progress
licenserail import confirm imp_... [--map ...] [--keep-key] [--wait]      # confirm a dry run later (agents: --yes --json)
licenserail import status imp_... --wait | list | cancel imp_... | skipped imp_... > skipped.csv
```

A test-mode Lemon Squeezy key imports into Test, a live-mode key into Live (use a Live API key, `login --token lr_live_...`).
`--keep-key` agrees to keep the Lemon Squeezy key (encrypted) for live sync after the import. In Live an agent's confirmation needs
a person's approval: the CLI prints the approval URL and the exact `import confirm ... --approval apr_...` to run afterwards.

Config: `~/.config/licenserail/config.json` (`%APPDATA%\licenserail` on Windows). Env overrides: `LICENSERAIL_API_KEY`,
`LICENSERAIL_ENV`, `LICENSERAIL_API_URL`.
