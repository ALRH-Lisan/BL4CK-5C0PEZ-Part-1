import os
import yaml
from typing import Any, Dict, Optional

DEFAULT_CONFIG: Dict[str, Any] = {
    "target": {
        "domain": "",
        "resolvers": [
            "1.1.1.1",
            "8.8.8.8",
            "9.9.9.9",
            "1.0.0.1",
        ],
    },
    "paths": {
        "db_path": "data/recon.db",
        "log_path": "logs/ultimate.log",
        "wordlist": "data/wordlist.txt",
        "output_dir": "output",
    },
    "runtime": {
        "timeout": 30,
        "retries": 3,
        "concurrency": 20,
        "user_agent": "UltimateRecon/7.0",
    },
    "features": {
        "passive": True,
        "bruteforce": True,
        "permutations": True,
        "validation": True,
        "asn_enrichment": True,
        "cloud_discovery": True,
        "http_probing": True,
        "takeover_checks": True,
        "vuln_scanning": True,
        "crawling": False,
        "tui": False,
    },
    "api_keys": {
        "chaos": "",
        "securitytrails": "",
        "shodan": "",
        "virustotal": "",
        "leakix": "",
        "certspotter": "",
        "fullhunt": "",
        "rapiddns": "",
        "whoisxmlapi": "",
        "binaryedge": "",
        "censys": {"id": "", "secret": ""},
    },
    "sources": {
        "crtsh": True,
        "alienvault": True,
        "urlscan": True,
        "certspotter": True,
        "bufferover": True,
        "hackertarget": True,
        "threatcrowd": True,
        "threatminer": True,
        "anubis": True,
        "sonar": True,
        "wayback": True,
        "fullhunt": False,
        "rapiddns": False,
        "whoisxmlapi": False,
        "binaryedge": False,
        "chaos": False,
        "securitytrails": False,
        "shodan": False,
        "virustotal": False,
        "leakix": False,
        "censys": False,
    },
}


def _deep_merge(base: Dict[str, Any], other: Dict[str, Any]) -> Dict[str, Any]:
    for key, value in other.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            base[key] = _deep_merge(dict(base[key]), value)
        else:
            base[key] = value
    return base


def _load_yaml(path: str) -> Dict[str, Any]:
    if not path:
        return {}
    if not os.path.exists(path):
        raise FileNotFoundError(f"Config file not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError("Config file must be a YAML mapping at the top level")
    return data


def _env_to_config(prefix: str = "ULTIRECON__") -> Dict[str, Any]:
    config: Dict[str, Any] = {}
    for key, value in os.environ.items():
        if not key.startswith(prefix):
            continue
        path = key[len(prefix):].lower().split("__")
        cursor = config
        for part in path[:-1]:
            cursor = cursor.setdefault(part, {})
        cursor[path[-1]] = value
    return config


def _coerce_types(config: Dict[str, Any]) -> Dict[str, Any]:
    # Best-effort coercion for common scalar types from env/cli overrides.
    def coerce(val: Any) -> Any:
        if not isinstance(val, str):
            return val
        lower = val.lower()
        if lower in {"true", "false"}:
            return lower == "true"
        if lower.isdigit():
            return int(lower)
        try:
            return float(val)
        except ValueError:
            return val

    def walk(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: walk(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [walk(v) for v in obj]
        return coerce(obj)

    return walk(config)


def load_config(
    path: Optional[str] = None,
    cli_overrides: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    config = dict(DEFAULT_CONFIG)
    yaml_config = _load_yaml(path) if path else {}
    env_config = _env_to_config()
    merged = _deep_merge(config, yaml_config)
    merged = _deep_merge(merged, _coerce_types(env_config))
    if cli_overrides:
        merged = _deep_merge(merged, _coerce_types(cli_overrides))
    return merged
