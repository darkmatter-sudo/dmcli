# dmcli

A small command-line wallet and validator tool for the **IceRoot public testnet**. It runs on a server, next to your
own relay. No browser extension, no desktop app.

It also registers a validator straight from the forger's and relay's key files.

> **Unofficial and unaudited. Testnet only.** This is a community tool by
> [darkmatter](https://iceroot.thedarkmatter.xyz). It is not made, endorsed or reviewed by IceRoot. The testnet's
> chain id and genesis hash are fixed in the source, so it does not work on another network. Read the source before
> you trust it with a phrase. Most of the code was written by an AI tool (Claude).

## Build

You need Linux, git, a C compiler and [rustup](https://rustup.rs).

```sh
git clone https://github.com/darkmatter-sudo/dmcli.git
cd dmcli
./build.sh
sudo install -m 755 target/release/dmcli /usr/local/bin/dmcli
```

`build.sh` fetches the IceRoot SDK for Rust and Heartwood Core at fixed commits, builds, and runs the tests.

## Commands

| Command | What it does |
| --- | --- |
| `dmcli new` | Makes a 24-word phrase, encrypts it, prints the address |
| `dmcli import` | Imports a phrase, typed hidden |
| `dmcli address` | Prints the address |
| `dmcli pubkey` | Prints the ML-DSA-65 public key and the address |
| `dmcli balance` | Balance, nonce, name and validator status |
| `dmcli validators` | Validators by rank, with seat, weight and online state |
| `dmcli send <tice1...> <amount\|all> [--keep N]` | Sends testnet ROOT |
| `dmcli vote <name> [more...]` | Votes at equal shares. With fewer than 20 names it adds online, seated validators, and lists them before you confirm |
| `dmcli register <name>` | Registers this account as a validator from its Heartwood key files |
| `dmcli signin` | Signs a website's IceRoot sign-in message, after you type the site's address |
| `dmcli link <GitHub id>` | Signs the GitHub account link that the bounty program asks for |

- `--dry-run` on `send`, `vote` and `register` builds and signs, and submits nothing.
- `--wallet NAME` on any command uses a second wallet. A validator account cannot vote, so voting needs one.

## Settings

| Variable | Default |
| --- | --- |
| `DMCLI_HOME` | `~/.dmcli` (encrypted wallet files, mode 0600) |
| `DMCLI_RELAY` | `http://127.0.0.1:17669/api` |
| `DMCLI_NODE_KEY` | `/home/iceroot/.config/heartwood/testnet/node.key` |
| `DMCLI_NODE_PASS` | `/home/iceroot/heartwood-node.pass` |
| `DMCLI_CONSENSUS_KEY` | `/home/iceroot/.config/heartwood/testnet/consensus-1.key` |
| `DMCLI_CONSENSUS_PASS` | `/home/iceroot/heartwood-consensus.pass` |

The last four are read only by `register`. Balances and validator lists are what the relay reports, so use a relay
you run yourself.

## Keys

- The phrase is stored encrypted, in the SDK's own keystore format. There is no way to recover it without the words.
- Anyone with root on the server can read what you type there. Keep only testnet funds in it.

## Problems

Open an issue here, not on IceRoot's repositories. If it is a security problem in dmcli, use this repository's
private vulnerability reporting (the Security tab).

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
