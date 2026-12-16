from __future__ import annotations

from typing import Dict, List, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# Knowledge base
# ═══════════════════════════════════════════════════════════════


# Directives understood by Redis 7.x / 8.x, Valkey 7.2–8.x and KeyDB 6.x.
KNOWN_DIRECTIVES: Set[str] = set("""
include loadmodule bind bind-source-addr protected-mode enable-protected-configs
enable-debug-command enable-module-command port tcp-backlog unixsocket unixsocketperm
unixsocketgroup timeout tcp-keepalive socket-mark-id tls-port tls-cert-file tls-key-file
tls-key-file-pass tls-client-cert-file tls-client-key-file tls-client-key-file-pass
tls-dh-params-file tls-ca-cert-file tls-ca-cert-dir tls-auth-clients tls-replication
tls-cluster tls-protocols tls-ciphers tls-ciphersuites tls-prefer-server-ciphers
tls-session-caching tls-session-cache-size tls-session-cache-timeout daemonize supervised
pidfile loglevel logfile syslog-enabled syslog-ident syslog-facility crash-log-enabled
crash-memcheck-enabled databases always-show-logo set-proc-title proc-title-template
locale-collate save stop-writes-on-bgsave-error rdbcompression rdbchecksum
sanitize-dump-payload dbfilename rdb-del-sync-files dir replicaof slaveof masterauth
masteruser replica-serve-stale-data slave-serve-stale-data replica-read-only
slave-read-only repl-diskless-sync repl-diskless-sync-delay repl-diskless-sync-max-replicas
repl-diskless-load repl-ping-replica-period repl-ping-slave-period repl-timeout
repl-disable-tcp-nodelay repl-backlog-size repl-backlog-ttl replica-priority
slave-priority propagation-error-behavior replica-ignore-disk-write-errors
replica-announced min-replicas-to-write min-slaves-to-write min-replicas-max-lag
min-slaves-max-lag replica-announce-ip slave-announce-ip replica-announce-port
slave-announce-port tracking-table-max-keys acllog-max-len aclfile requirepass
acl-pubsub-default rename-command user maxclients maxmemory maxmemory-policy
maxmemory-samples maxmemory-eviction-tenacity replica-ignore-maxmemory
slave-ignore-maxmemory active-expire-effort lazyfree-lazy-eviction lazyfree-lazy-expire
lazyfree-lazy-server-del replica-lazy-flush slave-lazy-flush lazyfree-lazy-user-del
lazyfree-lazy-user-flush io-threads io-threads-do-reads oom-score-adj oom-score-adj-values
disable-thp appendonly appendfilename appenddirname appendfsync no-appendfsync-on-rewrite
auto-aof-rewrite-percentage auto-aof-rewrite-min-size aof-load-truncated
aof-use-rdb-preamble aof-timestamp-enabled shutdown-timeout shutdown-on-sigint
shutdown-on-sigterm lua-time-limit busy-reply-threshold cluster-enabled cluster-config-file
cluster-node-timeout cluster-port cluster-replica-validity-factor
cluster-slave-validity-factor cluster-migration-barrier cluster-allow-replica-migration
cluster-require-full-coverage cluster-replica-no-failover cluster-slave-no-failover
cluster-allow-reads-when-down cluster-allow-pubsubshard-when-down cluster-link-sendbuf-limit
cluster-announce-hostname cluster-announce-human-nodename cluster-preferred-endpoint-type
cluster-announce-ip cluster-announce-port cluster-announce-tls-port
cluster-announce-bus-port slowlog-log-slower-than slowlog-max-len
latency-monitor-threshold latency-tracking latency-tracking-info-percentiles
notify-keyspace-events hash-max-listpack-entries hash-max-listpack-value
hash-max-ziplist-entries hash-max-ziplist-value list-max-listpack-size
list-max-ziplist-size list-compress-depth set-max-intset-entries set-max-listpack-entries
set-max-listpack-value zset-max-listpack-entries zset-max-listpack-value
zset-max-ziplist-entries zset-max-ziplist-value hll-sparse-max-bytes
stream-node-max-bytes stream-node-max-entries activerehashing client-output-buffer-limit
client-query-buffer-limit proto-max-bulk-len hz dynamic-hz aof-rewrite-incremental-fsync
rdb-save-incremental-fsync lfu-log-factor lfu-decay-time max-new-connections-per-cycle
max-new-tls-connections-per-cycle activedefrag active-defrag-ignore-bytes
active-defrag-threshold-lower active-defrag-threshold-upper active-defrag-cycle-min
active-defrag-cycle-max active-defrag-max-scan-fields jemalloc-bg-thread server-cpulist
bio-cpulist aof-rewrite-cpulist bgsave-cpulist ignore-warnings maxmemory-clients
enable-debug-assert server-threads server-thread-affinity active-replica multi-master
replica-weighting-factor storage-provider db-s3-object scratch-file-path
enable-pro min-clients-per-thread replica-quorum
availability-zone cluster-announce-client-ipv4 cluster-announce-client-ipv6
extended-redis-compatibility hide-user-data-from-log import-mode
rdb-version-check cluster-manual-failover-timeout cluster-databases
""".split())

SENTINEL_DIRECTIVES: Set[str] = {"sentinel", "port", "bind", "dir", "daemonize", "pidfile",
                                 "logfile", "requirepass", "user", "aclfile", "protected-mode",
                                 "tls-port", "tls-cert-file", "tls-key-file", "tls-ca-cert-file",
                                 "tls-replication", "tls-auth-clients", "include", "announce-ip",
                                 "announce-port", "acllog-max-len", "loglevel", "unixsocket",
                                 "unixsocketperm", "supervised", "syslog-enabled", "rename-command"}

SECURITY_DIRECTIVES: Set[str] = {
    "bind", "protected-mode", "port", "requirepass", "masterauth", "masteruser", "aclfile",
    "tls-port", "tls-auth-clients", "tls-replication", "tls-cluster", "dir", "dbfilename",
    "enable-debug-command", "enable-module-command", "enable-protected-configs",
    "unixsocketperm", "replica-read-only", "appendfilename",
}

# Dangerous commands: name → (severity, why, alias-group)
DANGEROUS_COMMANDS: Dict[str, Tuple[str, str, str]] = {
    "CONFIG":    ("critical", "CONFIG SET dir/dbfilename → arbitrary file write, disable auth", "config"),
    "MODULE":    ("critical", "MODULE LOAD → native code execution", "module"),
    "SLAVEOF":   ("high", "attach to rogue primary → data overwrite / rogue-server RCE", "replicaof"),
    "REPLICAOF": ("high", "attach to rogue primary → data overwrite / rogue-server RCE", "replicaof"),
    "DEBUG":     ("high", "DEBUG SEGFAULT / SLEEP / RELOAD — crash & DoS", "debug"),
    "FLUSHALL":  ("high", "wipe every database instantly", "flush"),
    "FLUSHDB":   ("medium", "wipe the current database", "flush"),
    "SHUTDOWN":  ("medium", "stop the server (DoS)", "shutdown"),
    "KEYS":      ("low", "O(N) scan blocks the event loop; key enumeration", "keys"),
    "EVAL":      ("medium", "Lua execution — sandbox escapes yield host code exec", "scripting"),
    "EVALSHA":   ("medium", "Lua execution by SHA", "scripting"),
    "FUNCTION":  ("medium", "persistent Lua function libraries", "scripting"),
    "SCRIPT":    ("low", "script cache manipulation", "scripting"),
    "MIGRATE":   ("low", "exfiltrate keys to an attacker-controlled host", "migrate"),
    "BGSAVE":    ("low", "force dumps to (possibly attacker-chosen) dir", "save"),
    "SAVE":      ("low", "blocking dump to disk", "save"),
    "ACL":       ("high", "ACL SETUSER — create a new admin user", "acl"),
    "CLIENT":    ("low", "CLIENT KILL / LIST — session disruption & recon", "client"),
}

# Commands the ACL category @dangerous covers (subset relevant here)
_ACL_DANGEROUS_SET: Set[str] = {"CONFIG", "MODULE", "SLAVEOF", "REPLICAOF", "DEBUG", "FLUSHALL",
                                "FLUSHDB", "SHUTDOWN", "KEYS", "MIGRATE", "BGSAVE", "SAVE",
                                "ACL", "CLIENT"}
_ACL_SCRIPTING_SET: Set[str] = {"EVAL", "EVALSHA", "FUNCTION", "SCRIPT"}
_ACL_ADMIN_SET: Set[str] = {"CONFIG", "MODULE", "SLAVEOF", "REPLICAOF", "DEBUG", "SHUTDOWN",
                            "BGSAVE", "SAVE", "ACL", "MIGRATE"}
_ACL_KEYSPACE_SET: Set[str] = {"KEYS", "FLUSHALL", "FLUSHDB", "MIGRATE"}

_WILDCARD_BINDS: Set[str] = {"0.0.0.0", "*", "::", "-::*", "::*", "[::]", "-*", "0:0:0:0:0:0:0:0"}
_LOOPBACK_RE = re.compile(r"^-?(127\.\d+\.\d+\.\d+|::1|localhost)$", re.I)
_PRIVATE_RE = re.compile(r"^-?(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+"
                         r"|169\.254\.\d+\.\d+|f[cd][0-9a-f]{2}:.*|fe80:.*)$", re.I)

_SENSITIVE_DIRS: List[Tuple[str, str]] = [
    (r"(^|/)\.ssh/?$", "SSH key directory → authorized_keys overwrite"),
    (r"^/root/?$", "root home directory"),
    (r"^/home/[^/]+/?$", "user home directory (.ssh/.bashrc reachable)"),
    (r"^/var/spool/cron(/crontabs)?/?$", "cron spool → scheduled command execution"),
    (r"^/etc/cron\.(d|hourly|daily|weekly|monthly)/?$", "cron drop-in directory"),
    (r"^/etc/?$", "/etc (system configuration)"),
    (r"^/etc/(profile\.d|sudoers\.d|systemd/system|init\.d|ld\.so\.conf\.d)/?$",
     "system execution hook directory"),
    (r"^/var/www(/.*)?$", "web root → webshell"),
    (r"^/srv/(www|http|htdocs)(/.*)?$", "web root → webshell"),
    (r"^/usr/share/nginx/html(/.*)?$", "nginx web root → webshell"),
    (r"^/opt/lampp/htdocs(/.*)?$", "XAMPP web root → webshell"),
    (r"^/(usr/local/)?s?bin/?$", "executable search path"),
    (r"^/lib/systemd/system/?$", "systemd unit directory"),
    (r"^/$", "filesystem root"),
]

_WEAPON_FILENAMES: List[Tuple[str, str]] = [
    (r"^authorized_keys2?$", "SSH authorized_keys"),
    (r"^(root|crontab|[a-z_][a-z0-9_-]*\.cron)$", "crontab file"),
    (r"\.(php\d?|phtml|jsp|jspx|asp|aspx|cgi|pl|py|sh)$", "executable web/script file"),
    (r"^\.(bashrc|profile|bash_profile|zshrc)$", "shell start-up file"),
    (r"^(passwd|shadow|sudoers)$", "system credential file"),
    (r"\.(so|service|timer)$", "library / systemd unit"),
    (r"^ld\.so\.preload$", "dynamic loader preload"),
]

_TEMP_DIRS: Tuple[str, ...] = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")

_COMMON_PASSWORDS: Set[str] = set("""
redis valkey keydb password passw0rd p@ssw0rd p@ssword admin admin123 root toor 123456
12345678 123456789 1234567890 qwerty qwerty123 letmein changeme changeit secret secret123
foobared default test test123 guest master masterpass replica cache redispass redis123
redispassword redis@123 iloveyou welcome welcome1 abc123 111111 000000 dragon monkey
football baseball sunshine princess trustno1 superman batman access shadow 654321 pass
pass123 password1 password123 hunter2 opensesame owlsec mypassword yourpassword
""".split())

_DEFAULTS: Dict[str, str] = {
    "protected-mode": "yes", "port": "6379", "tls-port": "0", "timeout": "0",
    "tcp-keepalive": "300", "dir": "./", "dbfilename": "dump.rdb", "appendonly": "no",
    "appendfilename": "appendonly.aof", "replica-read-only": "yes",
    "enable-debug-command": "no", "enable-module-command": "no",
    "enable-protected-configs": "no", "tls-auth-clients": "yes", "tls-replication": "no",
    "tls-cluster": "no", "loglevel": "notice", "logfile": "", "maxmemory": "0",
    "maxclients": "10000", "acl-pubsub-default": "resetchannels", "daemonize": "no",
    "lua-time-limit": "5000", "busy-reply-threshold": "5000", "cluster-enabled": "no",
    "slowlog-log-slower-than": "10000", "tls-prefer-server-ciphers": "no",
    "unixsocketperm": "0",
}

# End-of-life / vulnerable version thresholds per flavour: (min-safe-per-major)
_SAFE_VERSIONS: Dict[str, Dict[str, Tuple[int, int, int]]] = {
    "redis": {"6.2": (6, 2, 20), "7.2": (7, 2, 11), "7.4": (7, 4, 6), "8.0": (8, 0, 4),
              "8.2": (8, 2, 2)},
    "valkey": {"7.2": (7, 2, 11), "8.0": (8, 0, 6), "8.1": (8, 1, 4)},
}
_EOL_BELOW: Tuple[int, int] = (6, 2)
