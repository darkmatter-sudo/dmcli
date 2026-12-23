//! dmcli: a minimal, unofficial command-line wallet for the IceRoot public testnet, built on the
//! IceRoot SDK for Rust (github.com/iceroot-network/sdk-rust).
//!
//!   dmcli new       make a new 24-word phrase, encrypt it, print the tice1 address
//!   dmcli import    import an existing phrase (typed hidden)
//!   dmcli address   decrypt the keystore and print the tice1 address
//!   dmcli balance   ROOT balance, nonce, name and validator status (from your own relay)
//!   dmcli validators                active validators: rank, seat, weight, online
//!   dmcli --wallet voter new        a second wallet (any command takes --wallet NAME)
//!   dmcli --wallet voter vote darkmatter [more names] [--dry-run]
//!                     vote 20+ validators at equal shares (max 5% each), filled with online ones
//!   dmcli [--wallet NAME] send <tice1...> <amount|all> [--keep N] [--dry-run]
//!                     send ROOT; `all` sends everything except --keep ROOT (default 5) and the fee
//!   dmcli [--wallet NAME] pubkey   the account's ML-DSA-65 public key (3,904 hex) and address
//!   dmcli [--wallet NAME] signin   sign a website's IceRoot sign-in message (paste its 13 lines)
//!   dmcli [--wallet NAME] link <GitHub id>   sign the GitHub account link and print the comment
//!   dmcli register <name> [--dry-run]
//!                     register this account as a validator, proving the forger's consensus key
//!                     and the relay's node key from their Heartwood key files
//!
//! The keystore is the SDK's own format (Argon2id + XChaCha20-Poly1305 over the phrase entropy),
//! at ~/.dmcli/testnet.keystore (DMCLI_HOME changes the folder), mode 0600. The account is m/44'/1'/0'/0'/0', the SDK's default
//! testnet account, so the same phrase gives the same address in the official wallets.

use std::fs;
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::ExitCode;

use iceroot_sdk::keystore::{self, Payload, Preset};
use iceroot_sdk::phrase::Mnemonic;
use iceroot_sdk::profile::{Hrp, IdDevnetOptions};
use iceroot_sdk::{AccountOptions, Profile};
use iceroot_sdk::api::v2::{ChainPin, Currency, Paging, Submission, Unchecked, Validator, ValidatorStatus};
use iceroot_sdk::api::{HttpClient, Relay};
use iceroot_sdk_id::relay::fee_schedule;
use iceroot_sdk_id::wire::KeyRole;
use iceroot_sdk_id::{IdAccount, IdBuilder, IdChain, MlDsaKey};
use zeroize::Zeroizing;

const CHAIN_ID: &str = "17668";
const GENESIS: &str = "355df584875be7a1f2d5c581afc3e6cb161e70fc9ea114922336139c16a9f454";
const RELAY: &str = "http://127.0.0.1:17669/api";
const NETWORK: &str = "testnet";
// The relay's and the forger's Heartwood key files (relay guide defaults).
const NODE_KEY: &str = "/home/iceroot/.config/heartwood/testnet/node.key";
const NODE_PASS: &str = "/home/iceroot/heartwood-node.pass";
const CONSENSUS_KEY: &str = "/home/iceroot/.config/heartwood/testnet/consensus-1.key";
const CONSENSUS_PASS: &str = "/home/iceroot/heartwood-consensus.pass";
const DECIMALS: usize = 18;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// An environment setting, or its default.
fn setting(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_owned())
}

fn dir() -> Res<PathBuf> {
    if let Ok(d) = std::env::var("DMCLI_HOME") {
        if !d.is_empty() {
            return Ok(PathBuf::from(d));
        }
    }
    let home = std::env::var("HOME").map_err(|_| "HOME is not set")?;
    Ok(PathBuf::from(home).join(".dmcli"))
}

static WALLET: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn wallet_name() -> &'static str {
    WALLET.get().map(String::as_str).unwrap_or("testnet")
}

fn keystore_path() -> Res<PathBuf> {
    let name = wallet_name();
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("--wallet takes letters, digits, - and _".into());
    }
    Ok(dir()?.join(format!("{name}.keystore")))
}

fn profile() -> Res<Profile> {
    Ok(Profile::id_devnet(IdDevnetOptions {
        relays: vec![setting("DMCLI_RELAY", RELAY)],
        indexer: None,
        chain_id: Some(CHAIN_ID.to_owned()),
        genesis_hash: Some(GENESIS.to_owned()),
    })?)
}

fn account(phrase: &Mnemonic) -> Res<IdAccount> {
    let options = AccountOptions {
        account: 0,
        index: 0,
        passphrase: "",
    };
    Ok(IdAccount::from_phrase(&profile()?, phrase, &options)?)
}

fn new_password() -> Res<Zeroizing<String>> {
    loop {
        let a = Zeroizing::new(rpassword::prompt_password("New keystore password (min 12 chars): ")?);
        if a.chars().count() < 12 {
            eprintln!("Too short.");
            continue;
        }
        let b = Zeroizing::new(rpassword::prompt_password("Repeat password: ")?);
        if *a != *b {
            eprintln!("Passwords differ, try again.");
            continue;
        }
        return Ok(a);
    }
}

fn save(phrase: &Mnemonic) -> Res<()> {
    let path = keystore_path()?;
    if path.exists() {
        return Err(format!("{} already exists - refusing to overwrite", path.display()).into());
    }
    let password = new_password()?;
    eprintln!("Encrypting (Argon2id, 256 MiB, takes a few seconds)...");
    let payload = Payload::bip39_entropy(phrase.entropy())?;
    let sealed = keystore::encrypt(&payload, &password, Preset::Desktop)?;

    let d = dir()?;
    fs::create_dir_all(&d)?;
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700))?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    f.write_all(&sealed)?;
    f.sync_all()?;

    // Prove the file opens with the password before trusting it.
    let back = keystore::decrypt(&fs::read(&path)?, &password)?;
    let check = Mnemonic::from_entropy(back.secret_bytes())?;
    if check.phrase() != phrase.phrase() {
        return Err("keystore read-back mismatch".into());
    }
    eprintln!("Saved {}", path.display());
    Ok(())
}

fn load() -> Res<Mnemonic> {
    let path = keystore_path()?;
    let bytes = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let password = Zeroizing::new(rpassword::prompt_password("Keystore password: ")?);
    let payload = keystore::decrypt(&bytes, &password).map_err(|_| "wrong password or damaged keystore")?;
    Ok(Mnemonic::from_entropy(payload.secret_bytes())?)
}

fn cmd_new() -> Res<()> {
    if keystore_path()?.exists() {
        return Err(format!("wallet `{}` already exists - use `dmcli --wallet {} address`", wallet_name(), wallet_name()).into());
    }
    let phrase = Mnemonic::generate()?;
    let acct = account(&phrase)?;

    eprintln!();
    eprintln!("=== RECOVERY PHRASE (24 words) - write it on paper, it is shown ONCE ===");
    eprintln!();
    for (i, w) in phrase.phrase().split(' ').enumerate() {
        eprint!("{:>2}. {:<10}", i + 1, w);
        if (i + 1) % 4 == 0 {
            eprintln!();
        }
    }
    eprintln!();
    eprint!("Type `written` once it is on paper: ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    // Clear the phrase off the terminal.
    eprint!("\x1b[2J\x1b[3J\x1b[H");
    if line.trim() != "written" {
        return Err("aborted - nothing saved".into());
    }
    save(&phrase)?;
    println!("{}", acct.address_text(Hrp::Tice));
    Ok(())
}

fn cmd_import() -> Res<()> {
    let text = Zeroizing::new(rpassword::prompt_password("Recovery phrase (hidden): ")?);
    let phrase = Mnemonic::parse(text.trim())?;
    save(&phrase)?;
    println!("{}", account(&phrase)?.address_text(Hrp::Tice));
    Ok(())
}

fn cmd_address() -> Res<()> {
    let phrase = load()?;
    println!("{}", account(&phrase)?.address_text(Hrp::Tice));
    Ok(())
}


// ------------------------------------------------------------------ node connection

struct Conn {
    client: HttpClient,
    checked: iceroot_sdk::api::CheckedRelay,
    chain: IdChain,
    schedule: iceroot_sdk_id::FeeSchedule,
}

fn genesis_bytes() -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&GENESIS[i * 2..i * 2 + 2], 16).expect("const hex");
    }
    out
}

async fn connect() -> Res<Conn> {
    let relay = Relay::parse(&setting("DMCLI_RELAY", RELAY))?;
    let client = HttpClient::new(vec![relay.clone()])?;
    // Pinned to the public testnet: another chain id or genesis is refused.
    let pin = ChainPin::new(Some(CHAIN_ID.parse()?), Some(genesis_bytes()))?;
    let unchecked = Unchecked::new(pin, NETWORK)?;
    let configuration = client
        .configuration_v2(&relay, &unchecked)
        .await
        .map_err(|e| format!("cannot reach your relay at {}: {e}", setting("DMCLI_RELAY", RELAY)))?;
    if configuration.chain_id.to_string() != CHAIN_ID || configuration.genesis_hash.to_hex() != GENESIS {
        return Err("the relay is not on the IceRoot public testnet".into());
    }
    let checked = client.connect_v2(&relay, &unchecked).await?;
    let description = serde_json::json!({
        "name": configuration.network,
        "chainId": configuration.chain_id,
        "hrp": configuration.hrp,
        "genesisHash": configuration.genesis_hash.to_hex(),
        "epoch": configuration.epoch,
        "token": {"symbol": "ROOT", "decimals": 18},
        "slip44": 1,
    });
    let chain = IdChain::load(&profile()?, &description.to_string())?;
    let schedule = fee_schedule(&configuration)?;
    Ok(Conn { client, checked, chain, schedule })
}

fn root(units: u128) -> String {
    let s = format!("{units:0>width$}", width = DECIMALS + 1);
    let (whole, frac) = s.split_at(s.len() - DECIMALS);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() { format!("{whole} ROOT") } else { format!("{whole}.{frac} ROOT") }
}

async fn balance_of(c: &Conn, address: &str) -> Res<u128> {
    let call = c.checked.api().account_balance(address, None, &[Currency::root()])?;
    let b = c.client.exchange_v2(&c.checked, call.request(), |r| call.decode(r)).await?;
    Ok(b.balances.first().map_or(0, |x| x.value.magnitude))
}

async fn details_of(c: &Conn, address: &str) -> Res<iceroot_sdk::api::v2::AccountDetails> {
    let call = c.checked.api().account_details(address, false)?;
    Ok(c.client.exchange_v2(&c.checked, call.request(), |r| call.decode(r)).await?)
}

fn cmd_balance() -> Res<()> {
    let phrase = load()?;
    let address = account(&phrase)?.address_text(Hrp::Tice);
    drop(phrase);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let c = connect().await?;
        let units = balance_of(&c, &address).await?;
        let d = details_of(&c, &address).await?;
        println!("address    {address}");
        println!("balance    {}", root(units));
        println!("height     {}", d.block_identifier.index);
        println!("exists     {}", d.exists);
        println!("nonce      {}", d.nonce);
        println!("name       {}", d.name.as_deref().unwrap_or("-"));
        println!("vote       {}", if d.vote.as_ref().is_some_and(|v| !v.is_empty()) { "active" } else { "none" });
        println!("validator  {}", match &d.validator { Some(v) => format!("{v:?}"), None => "not registered".into() });
        Ok(())
    })
}

// ------------------------------------------------------------------ Heartwood key files

fn read_pass_file(path: &str) -> Res<heartwood_keystore::Passphrase> {
    let mut bytes = Zeroizing::new(fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?);
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    Ok(heartwood_keystore::Passphrase::new(std::mem::take(&mut *bytes)))
}

/// The ML-DSA-65 key sealed in the Heartwood key file `path`, as an SDK key, checked to be the
/// same key (same key id) the file's header names.
fn heartwood_key(path: &str, pass: &str) -> Res<MlDsaKey> {
    let bytes = Zeroizing::new(fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?);
    let store = heartwood_keystore::Keystore::decode(&bytes)?;
    let info = store.info();
    if info.kind != heartwood_keystore::KeyKind::MlDsa65 {
        return Err(format!("{path} is not an ML-DSA-65 key file").into());
    }
    let opened = store
        .open(&read_pass_file(pass)?)
        .map_err(|e| format!("{path}: {e}"))?;
    let key = MlDsaKey::from_seed_bytes(opened.secret_bytes().as_slice())?;
    if key.key_id().0 != info.key_id.0 {
        return Err(format!("{path}: the SDK derives a different key than Heartwood - stopping").into());
    }
    Ok(key)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn cmd_register(name: &str, dry_run: bool) -> Res<()> {
    let node = heartwood_key(&setting("DMCLI_NODE_KEY", NODE_KEY), &setting("DMCLI_NODE_PASS", NODE_PASS))?;
    let consensus = heartwood_key(&setting("DMCLI_CONSENSUS_KEY", CONSENSUS_KEY), &setting("DMCLI_CONSENSUS_PASS", CONSENSUS_PASS))?;
    if node.key_id().0 == consensus.key_id().0 {
        return Err("the consensus key and the node key must differ".into());
    }
    let phrase = load()?;
    let acct = account(&phrase)?;
    drop(phrase);
    let address = acct.address_text(Hrp::Tice);

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let c = connect().await?;
        let d = details_of(&c, &address).await?;
        if d.validator.is_some() {
            return Err("this account is already a validator".into());
        }
        if d.vote.as_ref().is_some_and(|v| !v.is_empty()) {
            return Err("this account has an active vote - withdraw it first".into());
        }
        // An account that already holds a name registers under it.
        let use_name = match d.name.as_deref() {
            Some(held) => {
                eprintln!("account already holds the name `{held}` - registering under it");
                None
            }
            None => Some(name),
        };
        let nonce = d.next_nonce().ok_or("nonce exhausted")?;
        let builder = IdBuilder::new(&c.chain, c.schedule.clone(), acct.address(), nonce)?;
        let proven_consensus = builder.prove(KeyRole::Consensus, &consensus)?;
        let proven_node = builder.prove(KeyRole::Node, &node)?;
        let draft = builder.validator_register(use_name, proven_consensus, proven_node)?;
        let fee: u128 = draft.fee().base_units();
        let have = balance_of(&c, &address).await?;

        println!("account        {address}");
        println!("name           {}", use_name.unwrap_or("(held name)"));
        println!("consensus key  {}", hex(&consensus.key_id().0));
        println!("node id        {}", hex(&node.node_id()));
        println!("fee            {}   (includes the 250 ROOT registration surcharge)", root(fee));
        println!("balance        {}", root(have));
        println!("nonce          {nonce}");
        if have < fee {
            return Err(format!("not enough ROOT: need {}, have {}", root(fee), root(have)).into());
        }
        let signed = draft.sign(&[(0, acct.key())])?;
        println!("tx id          {}", signed.id_hex());
        if dry_run {
            println!("\n--dry-run: built and signed, NOT submitted.");
            return Ok(());
        }

        eprint!("\nType the validator name to submit: ");
        io::stderr().flush()?;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        if line.trim() != use_name.unwrap_or(d.name.as_deref().unwrap_or("")) {
            return Err("not confirmed - nothing submitted".into());
        }

        let call = c.checked.api().submit(&[Submission::signed(signed.bytes())?])?;
        let answer = c.client.exchange_v2(&c.checked, call.request(), |r| call.decode(r)).await?;
        if !answer.any_accepted() {
            return Err(format!("the relay refused it: {answer:?}").into());
        }
        println!("submitted - waiting for a block...");
        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            let now = details_of(&c, &address).await?;
            if now.nonce >= nonce {
                println!("included at height {}.", now.block_identifier.index);
                println!("validator: {:?}", now.validator);
                return Ok(());
            }
        }
        Err("not seen in a block within 2 minutes - check `dmcli balance` shortly".into())
    })
}

// ------------------------------------------------------------------ validators and votes

async fn all_validators(c: &Conn) -> Res<Vec<Validator>> {
    let mut out = Vec::new();
    let mut paging = Paging::new(0, 100)?;
    loop {
        let page = c
            .client
            .send_v2(&c.checked, |api| api.validator_list(&[ValidatorStatus::Active], paging, false))
            .await?;
        out.extend(page.validators);
        match page.next_offset {
            Some(offset) => paging = Paging::new(u32::try_from(offset)?, 100)?,
            None => return Ok(out),
        }
    }
}

/// Attested online: the node holds an attestation from the current or the previous round.
fn online(v: &Validator, round: u64) -> bool {
    v.attestation.as_ref().is_some_and(|a| a.round + 1 >= round)
}

fn current_round(vs: &[Validator]) -> u64 {
    vs.iter().map(|v| v.ranking.round).max().unwrap_or(0)
}

fn cmd_validators() -> Res<()> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let c = connect().await?;
        let mut vs = all_validators(&c).await?;
        let round = current_round(&vs);
        vs.sort_by_key(|v| (v.ranking.rank.unwrap_or(u32::MAX), v.name.clone()));
        println!("{:>4}  {:<20} {:>6} {:>18} {:>6}  online", "rank", "name", "seated", "vote weight", "voters");
        for v in &vs {
            println!(
                "{:>4}  {:<20} {:>6} {:>18} {:>6}  {}",
                v.ranking.rank.map_or("-".into(), |r| r.to_string()),
                v.name,
                if v.ranking.seated { "yes" } else { "no" },
                root(v.ranking.vote_weight).trim_end_matches(" ROOT"),
                v.ranking.voters,
                if online(v, round) { "yes" } else { "NO" },
            );
        }
        let up = vs.iter().filter(|v| online(v, round)).count();
        println!("\n{} active validators, {} online, round {}", vs.len(), up, round);
        Ok(())
    })
}

/// Equal shares in basis points over `n` validators (20..=53), summing to 10,000, each at most 500.
fn shares(n: usize) -> Vec<u16> {
    let base = (10_000 / n) as u16;
    let extra = 10_000 % n;
    (0..n).map(|i| base + u16::from(i < extra)).collect()
}

fn cmd_vote(wanted: &[String], dry_run: bool) -> Res<()> {
    if wanted.is_empty() {
        return Err("usage: dmcli --wallet NAME vote <validator> [more...] [--dry-run]".into());
    }
    if wanted.len() > 53 {
        return Err("a vote names at most 53 validators".into());
    }
    let phrase = load()?;
    let acct = account(&phrase)?;
    drop(phrase);
    let address = acct.address_text(Hrp::Tice);

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let c = connect().await?;
        let d = details_of(&c, &address).await?;
        if d.validator.is_some() {
            return Err("this wallet is a validator account - validator accounts cannot vote. Use another wallet (--wallet voter)".into());
        }
        let vs = all_validators(&c).await?;
        let round = current_round(&vs);
        let find = |n: &str| vs.iter().find(|v| v.name == n);

        // Your picks first; each must exist and be attested online, or the pool refuses the vote.
        let mut picks: Vec<&Validator> = Vec::new();
        for n in wanted {
            let v = find(n).ok_or_else(|| format!("no active validator named `{n}`"))?;
            if !online(v, round) {
                return Err(format!("`{n}` is not attested online right now - the pool would refuse the vote (ERR_OFFLINE)").into());
            }
            if !picks.iter().any(|p| p.name == v.name) {
                picks.push(v);
            }
        }
        // Fill to 20 with online validators that are ALREADY SEATED, best-ranked first: they keep
        // their seats either way, so your weight on them never lifts a rival for the next free
        // seat. Unseated validators are used only if too few seated ones are online.
        let mut fill: Vec<&Validator> = vs
            .iter()
            .filter(|v| online(v, round) && !picks.iter().any(|p| p.name == v.name))
            .collect();
        fill.sort_by_key(|v| (!v.ranking.seated, v.ranking.rank.unwrap_or(u32::MAX), v.name.clone()));
        for v in fill {
            if picks.len() >= 20 {
                break;
            }
            picks.push(v);
        }
        if picks.len() < 20 {
            return Err(format!("only {} online validators available - a vote needs 20", picks.len()).into());
        }
        let bps = shares(picks.len());
        let entries: Vec<(&str, u16)> = picks.iter().map(|v| v.name.as_str()).zip(bps.iter().copied()).collect();

        let nonce = d.next_nonce().ok_or("nonce exhausted")?;
        let builder = IdBuilder::new(&c.chain, c.schedule.clone(), acct.address(), nonce)?;
        let draft = builder.vote(&entries)?;
        let fee = draft.fee().base_units();
        let have = balance_of(&c, &address).await?;

        println!("voter    {address}  (wallet `{}`)", wallet_name());
        println!("weight   {}   (your liquid ROOT; nothing is locked)", root(have));
        println!("vote     {} validators:", entries.len());
        for (name, bp) in &entries {
            let mark = if wanted.iter().any(|w| w == name) { "*" } else { " " };
            let seat = match find(name) { Some(v) if v.ranking.seated => "seated", _ => "NOT seated" };
            println!("   {mark} {name:<20} {:>3}.{:02}%  {seat}", bp / 100, bp % 100);
        }
        let rivals: Vec<&str> = entries.iter().map(|(n, _)| *n)
            .filter(|n| !wanted.iter().any(|w| w == n))
            .filter(|n| find(n).is_some_and(|v| !v.ranking.seated))
            .collect();
        if !rivals.is_empty() {
            println!("WARNING  not enough seated validators online - this vote also lifts unseated rivals: {}", rivals.join(", "));
        }
        println!("fee      {}", root(fee));
        if have <= fee {
            return Err(format!("not enough ROOT for the fee: have {}", root(have)).into());
        }
        let signed = draft.sign(&[(0, acct.key())])?;
        println!("tx id    {}", signed.id_hex());
        if dry_run {
            println!("\n--dry-run: built and signed, NOT submitted.");
            return Ok(());
        }
        eprint!("\nType `vote` to submit: ");
        io::stderr().flush()?;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        if line.trim() != "vote" {
            return Err("not confirmed - nothing submitted".into());
        }
        let call = c.checked.api().submit(&[Submission::signed(signed.bytes())?])?;
        let answer = c.client.exchange_v2(&c.checked, call.request(), |r| call.decode(r)).await?;
        if !answer.any_accepted() {
            return Err(format!("the relay refused it: {answer:?}").into());
        }
        println!("submitted - waiting for a block...");
        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            let now = details_of(&c, &address).await?;
            if now.nonce >= nonce {
                println!("included at height {}. Seats change at most one per election check (~2.8 h).", now.block_identifier.index);
                return Ok(());
            }
        }
        Err("not seen in a block within 2 minutes - check `dmcli --wallet NAME balance`".into())
    })
}

// ------------------------------------------------------------------ send

fn cmd_send(to: &str, amount_text: &str, keep_text: &str, dry_run: bool) -> Res<()> {
    let to_addr = iceroot_sdk_id::IdAddress::parse(to, Hrp::Tice)
        .map_err(|e| format!("`{to}` is not a valid testnet (tice1) address: {e}"))?;
    let keep = iceroot_sdk::Amount::parse(keep_text, 18)
        .map_err(|e| format!("--keep: {e}"))?
        .base_units();
    let phrase = load()?;
    let acct = account(&phrase)?;
    drop(phrase);
    let address = acct.address_text(Hrp::Tice);
    if acct.address().to_text(Hrp::Tice) == to_addr.to_text(Hrp::Tice) {
        return Err("refusing to send to the same wallet".into());
    }

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let c = connect().await?;
        let d = details_of(&c, &address).await?;
        let have = balance_of(&c, &address).await?;
        let nonce = d.next_nonce().ok_or("nonce exhausted")?;
        let builder = IdBuilder::new(&c.chain, c.schedule.clone(), acct.address(), nonce)?;

        // The fee does not depend on the amount, so a probe draft gives it.
        let probe = builder.transfer(&[(to_addr, iceroot_sdk::Amount::from_base_units(1))])?;
        let fee = probe.fee().base_units();
        let amount = if amount_text == "all" {
            have.checked_sub(fee).and_then(|x| x.checked_sub(keep))
                .filter(|x| *x > 0)
                .ok_or_else(|| format!("nothing to send: balance {}, fee {}, keep {}", root(have), root(fee), root(keep)))?
        } else {
            let a = iceroot_sdk::Amount::parse(amount_text, 18).map_err(|e| format!("amount: {e}"))?.base_units();
            if a == 0 { return Err("amount must be above 0".into()); }
            a
        };
        let total = amount.checked_add(fee).ok_or("overflow")?;
        if total > have {
            return Err(format!("not enough ROOT: need {} (+fee), have {}", root(amount), root(have)).into());
        }
        let draft = builder.transfer(&[(to_addr, iceroot_sdk::Amount::from_base_units(amount))])?;

        println!("from     {address}  (wallet `{}`)", wallet_name());
        println!("to       {}", to_addr.to_text(Hrp::Tice));
        println!("amount   {}", root(amount));
        println!("fee      {}", root(draft.fee().base_units()));
        println!("left     {}", root(have - amount - draft.fee().base_units()));
        let signed = draft.sign(&[(0, acct.key())])?;
        println!("tx id    {}", signed.id_hex());
        if dry_run {
            println!("\n--dry-run: built and signed, NOT submitted.");
            return Ok(());
        }
        eprint!("\nType `send` to submit: ");
        io::stderr().flush()?;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        if line.trim() != "send" {
            return Err("not confirmed - nothing submitted".into());
        }
        let call = c.checked.api().submit(&[Submission::signed(signed.bytes())?])?;
        let answer = c.client.exchange_v2(&c.checked, call.request(), |r| call.decode(r)).await?;
        if !answer.any_accepted() {
            return Err(format!("the relay refused it: {answer:?}").into());
        }
        println!("submitted - waiting for a block...");
        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            let now = details_of(&c, &address).await?;
            if now.nonce >= nonce {
                println!("included at height {}.", now.block_identifier.index);
                return Ok(());
            }
        }
        Err("not seen in a block within 2 minutes - check `dmcli balance`".into())
    })
}

// ------------------------------------------------------------------ public key and website sign-in

fn testnet_chain() -> Res<IdChain> {
    let net = format!(
        r#"{{"name":"testnet","chainId":{CHAIN_ID},"hrp":"tice","genesisHash":"{GENESIS}","epoch":"2026-12-11T18:00:00Z","token":{{"symbol":"ROOT","decimals":18}},"slip44":1}}"#
    );
    Ok(IdChain::load(&profile()?, &net)?)
}

fn cmd_pubkey() -> Res<()> {
    let phrase = load()?;
    let acct = account(&phrase)?;
    drop(phrase);
    eprintln!("address    {}", acct.address_text(Hrp::Tice));
    eprintln!("public key (3,904 hex characters, one line):");
    println!("{}", hex(acct.key().public_key().as_bytes()));
    Ok(())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn cmd_signin() -> Res<()> {
    let phrase = load()?;
    let acct = account(&phrase)?;
    drop(phrase);
    let chain = testnet_chain()?;
    let my_key = hex(acct.key().public_key().as_bytes());
    let my_addr = acct.address_text(Hrp::Tice);

    eprintln!("Paste the sign-in message (13 lines, starting with the title line). It is read once 13 lines are in:");
    let stdin = io::stdin();
    let mut lines: Vec<String> = Vec::new();
    for line in stdin.lock().lines() {
        let line = line?;
        let line = line.trim_end_matches('\r').trim_end().to_string();
        if lines.is_empty() && line.trim().is_empty() {
            continue;
        }
        lines.push(line);
        if lines.len() == 13 {
            break;
        }
    }
    if lines.len() != 13 {
        return Err(format!("expected 13 lines, got {}", lines.len()).into());
    }
    let message = lines.join("\n");

    // Read it first with no origin expectation, so you can see which site it is for.
    let expected = iceroot_sdk::signin::SignInExpected { origin: None, public_key: Some(&my_key), address: Some(&my_addr) };
    let c = iceroot_sdk_id::signin::parse(&chain, &message, &expected, now_ms())
        .map_err(|e| format!("refused before signing: {e}  (wrong key/wallet, another network, or the message expired: sites give you 5 minutes)"))?;
    let left = (c.expires_at_ms - now_ms()) / 1000;
    eprintln!();
    eprintln!("site       {}", c.origin);
    eprintln!("login uri  {}", c.uri);
    eprintln!("network    {}", c.network);
    eprintln!("address    {}", c.address);
    eprintln!("expires    in {left}s");
    eprintln!("This proves you control this address. It signs no transaction and moves nothing.");
    eprint!("\nType the site exactly as shown above ({}) to sign: ", c.origin);
    io::stderr().flush()?;
    let mut typed = String::new();
    io::stdin().lock().read_line(&mut typed)?;
    let typed = typed.trim();
    if typed != c.origin {
        return Err("site not confirmed - nothing signed".into());
    }
    let signed = iceroot_sdk_id::signin::sign(&chain, acct.key(), &message, typed, now_ms())
        .map_err(|e| format!("refused: {e}"))?;
    eprintln!("\nsignature (paste this into the site):");
    println!("{}", hex(signed.signature.as_bytes()));
    Ok(())
}

/// `YYYY-MM-DDTHH:MM:SSZ` of a Unix time in seconds (days to a civil date, proleptic Gregorian).
fn utc_text(secs: i64) -> String {
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rest / 3_600, rest % 3_600 / 60, rest % 60)
}

/// The `/bounty link` comment for `github_id` (iceroot-network/programs, bindings/README.md).
fn link_comment(chain: &IdChain, acct: &IdAccount, github_id: u64, secs: i64) -> Res<String> {
    let address = acct.address_text(Hrp::Tice);
    let at = utc_text(secs);
    let message = format!("IceRoot GitHub link v1\nGitHub user id: {github_id}\nAccount: {address}\nDate: {at}");
    let signed = iceroot_sdk_id::message::sign(chain, acct.key(), message.as_bytes())?;
    if !iceroot_sdk_id::message::verify(chain, &message, &signed.public_key, &signed.signature) {
        return Err("the signature did not verify - nothing printed".into());
    }
    let body = serde_json::json!({
        "testnet_address": address, "signed_at": at, "message": message,
        "public_key": hex(signed.public_key.as_bytes()), "signature": hex(signed.signature.as_bytes()),
    });
    Ok(format!("/bounty link\n{body}"))
}

fn cmd_link(github_id: &str) -> Res<()> {
    let id: u64 = github_id.parse().map_err(|_| "the GitHub id must be the numeric one (gh api user --jq .id)")?;
    if id == 0 {
        return Err("the GitHub id must be the numeric one (gh api user --jq .id)".into());
    }
    let phrase = load()?;
    let acct = account(&phrase)?;
    drop(phrase);
    let chain = testnet_chain()?;
    eprintln!("GitHub id  {id}");
    eprintln!("address    {}", acct.address_text(Hrp::Tice));
    eprintln!("This publicly links that GitHub account to this address. It moves nothing.");
    eprint!("Type yes to sign: ");
    io::stderr().flush()?;
    let mut typed = String::new();
    io::stdin().lock().read_line(&mut typed)?;
    if typed.trim() != "yes" {
        return Err("not confirmed - nothing signed".into());
    }
    let comment = link_comment(&chain, &acct, id, now_ms() / 1000)?;
    eprintln!("\nPost this as one new comment, and never edit it:\n");
    println!("{comment}");
    Ok(())
}

fn main() -> ExitCode {
    // Global option: --wallet NAME, anywhere on the line.
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(i) = args.iter().position(|a| a == "--wallet") {
        if i + 1 >= args.len() {
            eprintln!("error: --wallet needs a name");
            return ExitCode::from(2);
        }
        let name = args.remove(i + 1);
        args.remove(i);
        let _ = WALLET.set(name);
    }
    let cmd = args.first().cloned().unwrap_or_default();
    let rest: Vec<String> = args.iter().skip(1).cloned().collect();
    let r = match cmd.as_str() {
        "new" => cmd_new(),
        "import" => cmd_import(),
        "address" => cmd_address(),
        "balance" => cmd_balance(),
        "validators" => cmd_validators(),
        "pubkey" => cmd_pubkey(),
        "signin" => cmd_signin(),
        "link" => match rest.first() {
            Some(id) => cmd_link(id),
            None => Err("usage: dmcli [--wallet NAME] link <numeric GitHub id>".into()),
        },
        "send" => {
            let dry = rest.iter().any(|a| a == "--dry-run");
            let mut keep = "5".to_string();
            let mut pos: Vec<String> = Vec::new();
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                if a == "--keep" { if let Some(k) = it.next() { keep = k.clone(); } }
                else if !a.starts_with("--") { pos.push(a.clone()); }
            }
            match pos.as_slice() {
                [to, amount] => cmd_send(to, amount, &keep, dry),
                _ => Err("usage: dmcli [--wallet NAME] send <tice1...> <amount|all> [--keep N] [--dry-run]".into()),
            }
        }
        "vote" => {
            let dry = rest.iter().any(|a| a == "--dry-run");
            let names: Vec<String> = rest.iter().filter(|a| !a.starts_with("--")).cloned().collect();
            cmd_vote(&names, dry)
        }
        "register" => {
            let dry = rest.iter().any(|a| a == "--dry-run");
            match rest.iter().find(|a| !a.starts_with("--")) {
                Some(name) => cmd_register(name, dry),
                None => Err("usage: dmcli register <name> [--dry-run]".into()),
            }
        }
        _ => {
            eprintln!("usage: dmcli [--wallet NAME] new | import | address | balance | validators | pubkey | signin | link <GitHub id> | vote <names..> [--dry-run] | send <to> <amount|all> [--keep N] [--dry-run] | register <name> [--dry-run]");
            return ExitCode::from(2);
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_keystore::{KdfParams, KeyKind, Keystore, Passphrase};

    fn write_key_file(dir: &std::path::Path, name: &str, pass: &str) -> (String, String) {
        let key_path = dir.join(name);
        let pass_path = dir.join(format!("{name}.pass"));
        // The pass file ends in a newline, as `head -c 24 /dev/urandom | base64 > file` writes it.
        fs::write(&pass_path, format!("{pass}\n")).unwrap();
        let store = Keystore::generate(KeyKind::MlDsa65, &Passphrase::from_text(pass), KdfParams::MIN).unwrap();
        fs::write(&key_path, store.encode()).unwrap();
        (key_path.to_str().unwrap().into(), pass_path.to_str().unwrap().into())
    }

    #[test]
    fn heartwood_key_files_and_registration() {
        let dir = std::env::temp_dir().join(format!("dmcli-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (nk, np) = write_key_file(&dir, "node.key", "node-pass-123456");
        let (ck, cp) = write_key_file(&dir, "consensus-1.key", "cons-pass-123456");

        // The SDK key from the Heartwood file is the same key the file's header names.
        let node = heartwood_key(&nk, &np).unwrap();
        let consensus = heartwood_key(&ck, &cp).unwrap();
        assert_ne!(node.key_id().0, consensus.key_id().0);
        // And the same public key Heartwood itself computes from the seed.
        let store = Keystore::decode(&fs::read(&nk).unwrap()).unwrap();
        let hw_pub = store.open(&Passphrase::from_text("node-pass-123456")).unwrap().public_key().unwrap();
        assert_eq!(hw_pub.as_bytes(), node.public_key().as_bytes());

        // A wrong passphrase is refused.
        fs::write(dir.join("bad.pass"), "wrong-pass-000000\n").unwrap();
        assert!(heartwood_key(&nk, dir.join("bad.pass").to_str().unwrap()).is_err());

        // Build and sign a registration on the testnet chain identity, offline.
        let phrase = Mnemonic::parse(&format!("{}art", "abandon ".repeat(23))).unwrap();
        let acct = account(&phrase).unwrap();
        let net = format!(
            r#"{{"name":"testnet","chainId":{CHAIN_ID},"hrp":"tice","genesisHash":"{GENESIS}","epoch":"2026-12-11T18:00:00Z","token":{{"symbol":"ROOT","decimals":18}},"slip44":1}}"#
        );
        let chain = IdChain::load(&profile().unwrap(), &net).unwrap();
        let schedule = iceroot_sdk_id::FeeSchedule::first_milestone();
        let builder = IdBuilder::new(&chain, schedule, acct.address(), 1).unwrap();
        let pc = builder.prove(KeyRole::Consensus, &consensus).unwrap();
        let pn = builder.prove(KeyRole::Node, &node).unwrap();
        let draft = builder.validator_register(Some("circlenine"), pc, pn).unwrap();
        let fee = draft.fee().base_units();
        println!("register fee {} length {}", root(fee), draft.length());
        assert!(fee >= 250 * 10u128.pow(18), "fee must include the 250 ROOT surcharge");
        let signed = draft.sign(&[(0, acct.key())]).unwrap();
        // Heartwood's decoder reads it back as a validator registration.
        let back = iceroot_sdk_id::IdTransaction::decode(signed.bytes(), &iceroot_sdk_id::wire::TxRules::default()).unwrap();
        assert_eq!(back.id_hex(), signed.id_hex());
        let op = format!("{:?}", back.inner());
        assert!(op.contains("ValidatorRegister"), "decoded op: {}", &op[..op.len().min(200)]);
        assert_eq!(back.fee().base_units(), fee);
        println!("tx {} decoded OK as ValidatorRegister, {} signature(s)", signed.id_hex(), back.signature_count());

        // Bad names are refused before anything is signed.
        let b2 = IdBuilder::new(&chain, iceroot_sdk_id::FeeSchedule::first_milestone(), acct.address(), 1).unwrap();
        let pc2 = b2.prove(KeyRole::Consensus, &consensus).unwrap();
        let pn2 = b2.prove(KeyRole::Node, &node).unwrap();
        assert!(b2.validator_register(Some("Circle9"), pc2, pn2).is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn vote_shares_and_build() {
        for n in 20..=53 {
            let s = shares(n);
            assert_eq!(s.iter().map(|&x| u32::from(x)).sum::<u32>(), 10_000);
            assert!(s.iter().all(|&x| (1..=500).contains(&x)), "n={n}");
        }
        let phrase = Mnemonic::parse(&format!("{}art", "abandon ".repeat(23))).unwrap();
        let acct = account(&phrase).unwrap();
        let net = format!(
            r#"{{"name":"testnet","chainId":{CHAIN_ID},"hrp":"tice","genesisHash":"{GENESIS}","epoch":"2026-12-11T18:00:00Z","token":{{"symbol":"ROOT","decimals":18}},"slip44":1}}"#
        );
        let chain = IdChain::load(&profile().unwrap(), &net).unwrap();
        let b = IdBuilder::new(&chain, iceroot_sdk_id::FeeSchedule::first_milestone(), acct.address(), 1).unwrap();
        let mut names: Vec<String> = vec!["darkmatter".into()];
        for i in 0..19u8 { names.push(format!("genesis{}{}", (b'a' + i / 26) as char, (b'a' + i % 26) as char)); }
        let bps = shares(names.len());
        let entries: Vec<(&str, u16)> = names.iter().map(String::as_str).zip(bps).collect();
        let draft = b.vote(&entries).unwrap();
        let signed = draft.sign(&[(0, acct.key())]).unwrap();
        let back = iceroot_sdk_id::IdTransaction::decode(signed.bytes(), &iceroot_sdk_id::wire::TxRules::default()).unwrap();
        assert!(format!("{:?}", back.inner()).contains("Vote"));
        println!("vote fee {}", root(draft.fee().base_units()));
        // 19 validators is refused.
        let short: Vec<(&str, u16)> = names.iter().take(19).map(|n| (n.as_str(), 500u16)).collect();
        assert!(b.vote(&short).is_err());
    }

    #[test]
    fn send_build() {
        let phrase = Mnemonic::parse(&format!("{}art", "abandon ".repeat(23))).unwrap();
        let acct = account(&phrase).unwrap();
        let net = format!(
            r#"{{"name":"testnet","chainId":{CHAIN_ID},"hrp":"tice","genesisHash":"{GENESIS}","epoch":"2026-12-11T18:00:00Z","token":{{"symbol":"ROOT","decimals":18}},"slip44":1}}"#
        );
        let chain = IdChain::load(&profile().unwrap(), &net).unwrap();
        let to = iceroot_sdk_id::IdAddress::parse("tice1zsa4ctq7zzm50d26jjfmp5flytjm0csy25yvt4gxvp2k9pflq6jqd3nq8u", Hrp::Tice).unwrap();
        assert!(iceroot_sdk_id::IdAddress::parse("tice1zsa4ctq7zzm50d26jjfmp5flytjm0csy25yvt4gxvp2k9pflq6jqd3nq8v", Hrp::Tice).is_err());
        let amt = iceroot_sdk::Amount::parse("244.5", 18).unwrap();
        assert_eq!(amt.base_units(), 244_500_000_000_000_000_000);
        let b = IdBuilder::new(&chain, iceroot_sdk_id::FeeSchedule::first_milestone(), acct.address(), 2).unwrap();
        let f1 = b.transfer(&[(to, iceroot_sdk::Amount::from_base_units(1))]).unwrap().fee();
        let d = b.transfer(&[(to, amt)]).unwrap();
        assert_eq!(f1, d.fee(), "fee must not depend on the amount");
        let signed = d.sign(&[(0, acct.key())]).unwrap();
        let back = iceroot_sdk_id::IdTransaction::decode(signed.bytes(), &iceroot_sdk_id::wire::TxRules::default()).unwrap();
        assert!(format!("{:?}", back.inner()).contains("Transfer"));
        println!("send fee {}", root(d.fee().base_units()));
    }

    #[test]
    fn signin_roundtrip() {
        let phrase = Mnemonic::parse(&format!("{}art", "abandon ".repeat(23))).unwrap();
        let acct = account(&phrase).unwrap();
        let chain = testnet_chain().unwrap();
        let now = now_ms() / 1000;
        let msg = iceroot_sdk_id::signin::build(&chain, &iceroot_sdk_id::signin::SignInRequest {
            origin: "https://portal.iceroot.com", public_key: acct.key().public_key(),
            nonce: &"ab".repeat(32), issued_at: now, expires_at: now + 300,
        }).unwrap();
        assert_eq!(msg.lines().count(), 13);
        assert!(msg.contains(&hex(acct.key().public_key().as_bytes())));
        assert_eq!(hex(acct.key().public_key().as_bytes()).len(), 3904);
        let sig = iceroot_sdk_id::signin::sign(&chain, acct.key(), &msg, "https://portal.iceroot.com", now_ms()).unwrap();
        let exp = iceroot_sdk::signin::SignInExpected { origin: Some("https://portal.iceroot.com"), public_key: None, address: None };
        iceroot_sdk_id::signin::verify(&chain, &msg, &exp, now_ms(), &sig.signature).unwrap();
        // a phishing origin is refused
        assert!(iceroot_sdk_id::signin::sign(&chain, acct.key(), &msg, "https://p0rtal-iceroot.com", now_ms()).is_err());
        // an expired message is refused
        assert!(iceroot_sdk_id::signin::sign(&chain, acct.key(), &msg, "https://portal.iceroot.com", (now + 400) * 1000).is_err());
        // the plain message path will not sign a sign-in message
        assert!(iceroot_sdk_id::message::sign(&chain, acct.key(), msg.as_bytes()).is_err());
        println!("signin sig {} hex chars", hex(sig.signature.as_bytes()).len());
    }

    #[test]
    fn github_link() {
        assert_eq!(utc_text(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_text(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc_text(1_798_761_599), "2026-12-31T23:59:59Z");
        let phrase = Mnemonic::parse(&format!("{}art", "abandon ".repeat(23))).unwrap();
        let acct = account(&phrase).unwrap();
        let text = link_comment(&testnet_chain().unwrap(), &acct, 9_999_999_999, 1_798_000_000).unwrap();
        let (first, json) = text.split_once('\n').unwrap();
        assert_eq!(first, "/bounty link");
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(v["public_key"].as_str().unwrap().len(), 3904);
        assert_eq!(v["signature"].as_str().unwrap().len(), 6618);
        if let Ok(path) = std::env::var("LINK_OUT") {
            std::fs::write(path, json).unwrap();
        }
    }

    #[test]
    fn root_format() {
        assert_eq!(root(0), "0 ROOT");
        assert_eq!(root(10u128.pow(18)), "1 ROOT");
        assert_eq!(root(250_009_875_000_000_000_000), "250.009875 ROOT");
    }
}

