<h1 align="center">🦉 ORedisX</h1>

<p align="center"><b>Redis / Valkey / KeyDB Configuration Auditor</b><br/>
Bind · Protected-Mode · Auth · ACL · Commands · TLS · Persistence · Replication · Probe · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-Audit-0a0a0a?style=flat-square&labelColor=b30000" alt="Category Audit"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ORedisX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Offline by design — ORedisX reads config files only; its optional probe sends **PING + INFO** and never authenticates or runs data commands. Audit only systems you own or are authorised to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard library only — no dependencies.

ORedisX is an **offline, read-only** security auditor for **Redis** and its forks
**Valkey** and **KeyDB**. It parses `redis.conf` with a stdlib parser that mirrors
Redis's own `sdssplitargs` quoting and `include` semantics, then checks network
**exposure** (`bind`, `protected-mode`), **authentication** (`requirepass`, ACL
users and rule strength), **dangerous & renamed commands**, **TLS**,
**persistence** and filesystem (RDB/AOF directory and dump permissions),
**replication / cluster / Sentinel**, **service units** (systemd, `--root` aware),
and general **hardening / hygiene**. An optional **safe probe** sends only
`PING` + `INFO` (never `AUTH`). Secrets are masked; findings carry a **CWE** and
**MITRE ATT&CK** mapping, are scored and graded **A+…F**, and export to
**TXT / MD / JSON / CSV / SARIF 2.1.0**.

## 💭 Why I built this

An unauthenticated Redis bound to `0.0.0.0` with `protected-mode no` is one of the
most reliably exploited misconfigurations on the internet — `CONFIG SET dir` + a
write command drops an SSH key or cron job. The risky settings are spread across
`bind`, `requirepass`, the ACL users, renamed commands and the persistence dir,
and Valkey/KeyDB add their own quirks. I wanted one dependency-free tool that
parses the config exactly like the server, judges all of that, and (optionally)
confirms exposure with the safest possible probe — never touching your data.

## ✨ Features

- `redis.conf` parser mirroring **sdssplitargs** quoting + **include** semantics
- **Network exposure** (`bind`, `protected-mode`), **auth** (`requirepass`, ACL strength)
- **Dangerous & renamed commands**, **TLS**, **persistence** & RDB/AOF permissions
- **Replication / cluster / Sentinel**, **systemd** service units, hardening & hygiene
- Optional **safe probe** — `PING` + `INFO` only, never `AUTH`
- **CWE + MITRE ATT&CK** on every rule; **A+…F** scoring; secrets masked
- `--root` / `--scan` discovery; export **TXT / MD / JSON / CSV / SARIF**; `--fail-on`
- `--demo` self-test; interactive menu TUI and a non-interactive CLI
- Works with **Redis, Valkey and KeyDB**

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/ORedisX.git
cd ORedisX
pip install .        # stdlib only, no dependencies
# or: python3 -m oredisx
```

## 🚀 Usage

```bash
ORedisX                                   # interactive menu
ORedisX --conf /etc/redis/redis.conf      # audit a config file
ORedisX --root /mnt/case --sarif -o oredisx.sarif --fail-on high
ORedisX --scan                            # discover configs on this host
ORedisX --probe 127.0.0.1:6379            # safe PING + INFO probe
ORedisX --list-rules --format md
ORedisX --explain RDX-001
ORedisX --demo                            # self-test
```

## 🗂️ Project layout

A Python package (`oredisx/`): `identity_constants`, `colour_design_system`,
`ui_primitives`, `config`, `finding_model`, `rule_catalogue`, `knowledge_base`,
`path_helpers`, `config_parser` (parser + ACL engine), `secret_strength`, the
check modules (`checks_exposure`, `checks_crypto_data`, `checks_host`),
`discovery`, `safe_probe`, `orchestration`, `rendering`, `exports`,
`save_clipboard`, `demo_selftest`, `interactive_modules`, `menu`,
`cli_non_interactive` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ORedisX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
