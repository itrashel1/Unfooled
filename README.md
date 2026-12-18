# Unfooled

**Protecting people from the internet that's coming: scams, hackers and AI.**

Unfooled is built in three layers:

| | Layer | What it does | Status |
|---|---|---|---|
| 🛡 | **Guard** | Finds secrets and personal data before you publish them | **Ready (v0.1)** |
| 🎮 | **Play** | A game where every level is a real trick used to fool you | **[Play all 10 levels](https://itrashel1.github.io/Unfooled/play/)** |
| 🔍 | **Check** | Free tools for real life: is this store a scam? | **[Scam checker](https://itrashel1.github.io/Unfooled/check/)** (more tools planned) |

## You deleted the file. It's still there.

Someone commits `customers.csv` by mistake. They notice, delete it, commit again. The folder looks clean.

Git remembers.

```console
$ python3 guard.py .
Unfooled: nothing found.

$ python3 guard.py --history .
  Looks like personal records  customers.csv  (object 3a1b4d9):1   fields: name, address

Unfooled: 1 possible leak(s). Check them before you publish.
```

Guard exists for that second command.

## Try it in 10 seconds

One file. No install, no account, no dependencies, no network calls. You need Python 3.8+.

```bash
curl -O https://raw.githubusercontent.com/itrashel1/Unfooled/master/guard.py
```

```bash
python3 guard.py --history .
```

## Usage

| Command | What it scans |
|---|---|
| `python3 guard.py .` | Files in a folder |
| `python3 guard.py --history .` | Every file in every commit, including deleted ones |
| `python3 guard.py --staged` | What you are about to commit |

Exit code is `0` when nothing is found, `1` when something is, `2` if it could not scan. That makes it easy to use in a hook or CI.

## What it looks for

- API keys and tokens: AWS, GitHub, OpenAI / Anthropic / OpenRouter, Google, Stripe, Slack
- Private keys
- Database URLs with a password in them
- Email addresses
- Card numbers (Luhn checked)
- Files that look like personal records: CSV, TSV, SQL and **Jupyter notebooks**

Values are masked in the output, so the report doesn't become a new leak. Add `unfooled:ignore` to a line to skip it.

## What it doesn't do

Guard is pattern matching. It will miss things, and it will sometimes flag things that are fine. A clean result is not proof that a repo is safe. It skips binary files, files over 10 MB, and common dependency folders.

## I found something. Now what?

1. **Rotate the key first.** Assume it's been copied.
2. Remove it from history with [git-filter-repo](https://github.com/newren/git-filter-repo).
3. Force-push, then [ask GitHub to purge cached copies](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository). Old commits can stay reachable by direct link until they do.
4. If it was other people's data, tell whoever is responsible for it. They may need to notify those people.

## Contributing

A leak Guard missed, or a false alarm that annoyed you? Open an issue. **Never paste a real secret or real personal data in it.**

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT. Built by [Rashel Sheikh](https://github.com/itrashel1).
