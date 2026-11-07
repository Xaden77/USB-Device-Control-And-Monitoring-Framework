{
  "mode": "audit",
  "default_action": "block",
  "controlled_types": ["storage"],
  "allow_vid_pid_only_rules": false,
  "allowlist": [
    {
      "vid": "0000",
      "pid": "0000",
      "serial": "REPLACE_WITH_REAL_SERIAL",
      "description": "Example entry - replace or delete"
    }
  ],
  "blocklist": [],
  "file_auditing": {
    "enabled": true,
    "hash_files": false,
    "hash_max_mb": 100
  },
  "suspicious_activity": {
    "burst_threshold": 50,
    "burst_window_seconds": 60,
    "sensitive_extensions": [".kdbx", ".pst", ".ost", ".sql", ".bak", ".pem", ".key", ".pfx", ".db"]
  }
}
