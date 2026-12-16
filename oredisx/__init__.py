# ORedisX — Redis / Valkey / KeyDB Configuration Auditor
# Offline, read-only auditor for Redis and its forks (Valkey, KeyDB): bind &
# protected-mode exposure, requirepass / ACL strength, dangerous & renamed
# commands, TLS, persistence & filesystem (RDB/AOF dir and dump permissions),
# replication / cluster / Sentinel, service units and general hardening/hygiene.
# Ships a stdlib redis.conf parser (sdssplitargs + include semantics) and an ACL
# engine, optionally runs a SAFE probe (PING + INFO only — never AUTH), scores
# A+…F with CWE + MITRE ATT&CK, masks secrets, and exports TXT/MD/JSON/CSV/SARIF.
# Interactive menu plus a non-interactive CLI with --demo self-test and CI gates.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
