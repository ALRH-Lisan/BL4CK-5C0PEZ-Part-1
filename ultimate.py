#!/usr/bin/env python3
import argparse
import asyncio
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from core.config import load_config
from core.database import ReconDatabase
from core.engine import ReconEngine
from core.logger import setup_logger, log
from core.utils import is_valid_domain


def _parse_overrides(pairs: list[str]) -> Dict[str, Any]:
    overrides: Dict[str, Any] = {}
    for pair in pairs:
        if "=" not in pair:
            raise ValueError(f"Invalid override '{pair}'. Use key=value.")
        key, value = pair.split("=", 1)
        path = key.strip().split(".")
        cursor = overrides
        for part in path[:-1]:
            cursor = cursor.setdefault(part, {})
        cursor[path[-1]] = value.strip()
    return overrides


def main() -> None:
    parser = argparse.ArgumentParser(description="BL4CK-5C0PEZ: Subdomain Harvest (Part I)")
    parser.add_argument("-d", "--domain", help="Target domain")
    parser.add_argument("-c", "--config", help="Path to YAML config")
    parser.add_argument("--set", dest="overrides", action="append", default=[], help="Override config value (key=value)")
    parser.add_argument("--quiet", action="store_true", help="Disable TUI/log queue output")
    parser.add_argument("--quick", action="store_true", help="Quick mode (reduce stages)")
    args = parser.parse_args()

    banner = r"""
══════════════════════════════════════════════════════════════════════
$$$$$$$\  $$\ $$\   $$\  $$$$$$\  $$\   $$\       $$$$$$$\   $$$$$$\   $$$$$$\  $$$$$$$\  $$$$$$$$\
$$  __$$\ $$ |$$ |  $$ |$$  __$$\ $$ | $$  |      $$  __$$\ $$$ __$$\ $$  __$$\ $$  _____|\____$$  |
$$ |  $$ |$$ |$$ |  $$ |$$ /  \__|$$ |$$  /       $$ |  $$ |$$$$\ $$ |$$ |  $$ |$$ |          $$  / 
$$$$$$$\ |$$ |$$$$$$$$ |$$ |      $$$$$  /        $$$$$$$\  $$\$$\$$ |$$$$$$$  |$$$$$\       $$  /  
$$  __$$\ $$ |\_____$$ |$$ |      $$  $$<         \_____$$\ $$ \$$$$ |$$  ____/ $$  __|     $$  /   
$$ |  $$ |$$ |      $$ |$$ |  $$\ $$ |\$$\        $$\   $$ |$$ |\$$$ |$$ |      $$ |       $$  /    
$$$$$$$  |$$$$$$$$\ $$ |\$$$$$$  |$$ | \$$\       \$$$$$$  |\$$$$$$  /$$ |      $$$$$$$$\ $$$$$$$$\ 
\_______/ \________|\__| \______/ \__|  \__|       \______/  \______/ \__|      \________|\________|

BL4CK-5C0PEZ: Subdomain Harvest (Part I) — Developed by L157X
══════════════════════════════════════════════════════════════════════
"""
    print(banner, flush=True)
    print("Welcome. Recon session starting...\n", flush=True)

    cli_overrides = _parse_overrides(args.overrides)
    config = load_config(args.config, cli_overrides)

    if args.domain:
        if not is_valid_domain(args.domain):
            raise SystemExit("Invalid domain format")
        config["target"]["domain"] = args.domain

    if args.quiet:
        config["features"]["tui"] = False

    if args.quick:
        config["features"]["bruteforce"] = False
        config["features"]["permutations"] = False
        config["features"]["vuln_scanning"] = False
        config["features"]["crawling"] = False

    run_dir = None
    if config["target"]["domain"]:
        base_out = Path(config["paths"].get("output_dir", "output"))
        safe_domain = config["target"]["domain"].replace("/", "_")
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        run_dir = base_out / safe_domain / f"run_{timestamp}"
        run_dir.mkdir(parents=True, exist_ok=True)
        config["paths"]["db_path"] = str(run_dir / "recon.db")
        config["paths"]["log_path"] = str(run_dir / "ultimate.log")

    logger = setup_logger(config["paths"]["log_path"], level=logging.INFO)
    log(logging.INFO, "BL4CK-5C0PEZ starting")

    db = ReconDatabase(config["paths"]["db_path"])
    log(logging.INFO, "Database initialized")

    logger.info("Loaded config for domain: %s", config["target"]["domain"] or "(none)")
    if run_dir:
        logger.info("Run directory: %s", run_dir)
    enabled_sources = [k for k, v in config.get("sources", {}).items() if v]
    if enabled_sources:
        logger.info("Enabled passive sources: %s", ", ".join(enabled_sources))

    if config["target"]["domain"] and config["features"].get("passive"):
        engine = ReconEngine(config, db)

        async def run_passive() -> None:
            log(logging.INFO, "Stage: Passive enumeration started")
            await engine._stage_passive_sources()
            log(logging.INFO, "Stage: Passive enumeration completed")
            await engine.close()

        asyncio.run(run_passive())
        domains = db.get_domains()
        if domains:
            sorted_domains = sorted(domains)
            print("\nCollected subdomains:")
            for item in sorted_domains:
                print(item)
            print(f"\nTotal: {len(sorted_domains)}")
            if run_dir:
                out_path = Path(run_dir) / "subdomains.txt"
                out_path.write_text("\n".join(sorted_domains) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
