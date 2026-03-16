import sqlite3
from typing import Iterable, List, Optional, Tuple


class ReconDatabase:
    def __init__(self, path: str) -> None:
        self.path = path
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        cur = self.conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS domains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT UNIQUE NOT NULL,
                source TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                risk_score INTEGER DEFAULT 0
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS resolutions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                ip TEXT NOT NULL,
                source TEXT,
                asn TEXT,
                org TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS asn_cache (
                ip TEXT PRIMARY KEY,
                asn TEXT,
                org TEXT,
                updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS certificates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT,
                issuer TEXT,
                subject TEXT,
                not_before TEXT,
                not_after TEXT
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS checkpoints (
                stage TEXT PRIMARY KEY,
                completed INTEGER DEFAULT 0,
                updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS live_hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT,
                url TEXT,
                status_code INTEGER,
                title TEXT,
                technologies TEXT,
                cdn TEXT,
                waf TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS takeovers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT,
                template TEXT,
                severity TEXT,
                evidence TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS vulns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT,
                template TEXT,
                severity TEXT,
                evidence TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        self.conn.commit()

    def add_domain(self, domain: str, source: Optional[str] = None) -> None:
        cur = self.conn.cursor()
        cur.execute(
            """
            INSERT OR IGNORE INTO domains(domain, source)
            VALUES(?, ?)
            """,
            (domain, source),
        )
        self.conn.commit()

    def add_domains(self, domains: Iterable[str], source: Optional[str] = None) -> None:
        cur = self.conn.cursor()
        cur.executemany(
            """
            INSERT OR IGNORE INTO domains(domain, source)
            VALUES(?, ?)
            """,
            [(d, source) for d in domains],
        )
        self.conn.commit()

    def add_resolution(
        self, domain: str, ip: str, source: Optional[str] = None,
        asn: Optional[str] = None, org: Optional[str] = None
    ) -> None:
        cur = self.conn.cursor()
        cur.execute(
            """
            INSERT INTO resolutions(domain, ip, source, asn, org)
            VALUES(?, ?, ?, ?, ?)
            """,
            (domain, ip, source, asn, org),
        )
        self.conn.commit()

    def save_checkpoint(self, stage: str) -> None:
        cur = self.conn.cursor()
        cur.execute(
            """
            INSERT INTO checkpoints(stage, completed, updated)
            VALUES(?, 1, CURRENT_TIMESTAMP)
            ON CONFLICT(stage) DO UPDATE SET completed=1, updated=CURRENT_TIMESTAMP
            """,
            (stage,),
        )
        self.conn.commit()

    def is_completed(self, stage: str) -> bool:
        cur = self.conn.cursor()
        cur.execute(
            "SELECT completed FROM checkpoints WHERE stage=?",
            (stage,),
        )
        row = cur.fetchone()
        return bool(row[0]) if row else False

    def get_domains(self) -> List[str]:
        cur = self.conn.cursor()
        cur.execute("SELECT domain FROM domains")
        return [row[0] for row in cur.fetchall()]

    def get_resolutions(self) -> List[Tuple[str, str]]:
        cur = self.conn.cursor()
        cur.execute("SELECT domain, ip FROM resolutions")
        return [(row[0], row[1]) for row in cur.fetchall()]

    def close(self) -> None:
        self.conn.close()
