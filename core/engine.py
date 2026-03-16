import asyncio
import json
import time
from typing import Any, Dict, Iterable, List, Optional, Set
from urllib.parse import urlparse

import aiohttp

from core.database import ReconDatabase
from core.logger import log
from core.utils import is_valid_domain, retry


class ReconEngine:
    def __init__(self, config: Dict[str, Any], db: ReconDatabase) -> None:
        self.config = config
        self.db = db
        self.stats: Dict[str, Any] = {"sources": {}}
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None:
            timeout = aiohttp.ClientTimeout(total=self.config["runtime"]["timeout"])
            connector = aiohttp.TCPConnector(limit=self.config["runtime"]["concurrency"])
            headers = {"User-Agent": self.config["runtime"]["user_agent"]}
            self._session = aiohttp.ClientSession(timeout=timeout, connector=connector, headers=headers)
        return self._session

    async def close(self) -> None:
        if self._session:
            await self._session.close()
            self._session = None

    @staticmethod
    def _normalize_subdomain(value: str) -> Optional[str]:
        sub = value.strip().lower().rstrip(".")
        if not sub or sub == "*":
            return None
        if sub.startswith("*."):
            sub = sub[2:]
        if not sub or "@" in sub or "/" in sub or " " in sub:
            return None
        if not is_valid_domain(sub):
            return None
        return sub

    @staticmethod
    def _filter_subdomains(candidates: Iterable[str], domain: str) -> Set[str]:
        domain = domain.lower().strip()
        results: Set[str] = set()
        for item in candidates:
            if not item:
                continue
            sub = ReconEngine._normalize_subdomain(item)
            if not sub:
                continue
            if sub == domain or sub.endswith(f".{domain}"):
                results.add(sub)
        return results

    @staticmethod
    def _parse_crtsh(text: str, domain: str) -> Set[str]:
        # crt.sh can return a JSON array or newline-delimited JSON
        items = []
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                items = parsed
            elif isinstance(parsed, dict):
                items = [parsed]
        except json.JSONDecodeError:
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        names = []
        for entry in items:
            name_value = entry.get("name_value") if isinstance(entry, dict) else None
            if name_value:
                names.extend(name_value.splitlines())
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_alienvault(data: Dict[str, Any], domain: str) -> Set[str]:
        names = []
        for item in data.get("passive_dns", []):
            host = item.get("hostname")
            if host:
                names.append(host)
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_urlscan(data: Dict[str, Any], domain: str) -> Set[str]:
        names = []
        for item in data.get("results", []):
            page = item.get("page") or {}
            for key in ("domain", "apexDomain"):
                val = page.get(key)
                if val:
                    names.append(val)
            # urlscan sometimes includes task.domain
            task = item.get("task") or {}
            if task.get("domain"):
                names.append(task.get("domain"))
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_certspotter(data: List[Dict[str, Any]], domain: str) -> Set[str]:
        names: List[str] = []
        for item in data or []:
            dns_names = item.get("dns_names") if isinstance(item, dict) else None
            if dns_names:
                names.extend(dns_names)
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_bufferover(data: Dict[str, Any], domain: str) -> Set[str]:
        names: List[str] = []
        for key in ("FDNS_A", "RDNS"):
            values = data.get(key) or []
            for entry in values:
                if not entry:
                    continue
                parts = entry.split(",")
                host = parts[-1].strip()
                if host:
                    names.append(host)
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_hackertarget(text: str, domain: str) -> Set[str]:
        names: List[str] = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("error"):
                continue
            parts = line.split(",")
            if parts:
                names.append(parts[0])
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_threatcrowd(data: Dict[str, Any], domain: str) -> Set[str]:
        names = data.get("subdomains") or []
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_threatminer(data: Dict[str, Any], domain: str) -> Set[str]:
        names = data.get("results") or []
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_anubis(data: Any, domain: str) -> Set[str]:
        if isinstance(data, list):
            names = data
        elif isinstance(data, dict):
            names = data.get("subdomains") or []
        else:
            names = []
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_sonar(data: Any, domain: str) -> Set[str]:
        if isinstance(data, list):
            names = data
        elif isinstance(data, dict):
            names = data.get("subdomains") or []
        else:
            names = []
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_wayback(data: Any, domain: str) -> Set[str]:
        names: List[str] = []
        if isinstance(data, list) and data:
            rows = data[1:] if isinstance(data[0], list) else data
            for row in rows:
                if isinstance(row, list) and row:
                    url = row[0]
                elif isinstance(row, str):
                    url = row
                else:
                    continue
                host = urlparse(url).hostname or ""
                if host:
                    names.append(host)
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_securitytrails(data: Dict[str, Any], domain: str) -> Set[str]:
        labels = data.get("subdomains") or []
        names = [f"{label}.{domain}" for label in labels if label]
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_shodan(data: Dict[str, Any], domain: str) -> Set[str]:
        labels = data.get("subdomains") or []
        names = [f"{label}.{domain}" for label in labels if label]
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_virustotal(data: Dict[str, Any], domain: str) -> Set[str]:
        names: List[str] = []
        for item in data.get("data", []) or []:
            if isinstance(item, dict) and item.get("id"):
                names.append(item["id"])
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_leakix(data: Any, domain: str) -> Set[str]:
        names: List[str] = []
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    for key in ("subdomain", "host", "domain"):
                        if item.get(key):
                            names.append(item[key])
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_fullhunt(data: Dict[str, Any], domain: str) -> Set[str]:
        names = data.get("hosts") or []
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_rapiddns(data: Dict[str, Any], domain: str) -> Set[str]:
        names: List[str] = []
        payload = data.get("data") or {}
        rows = payload.get("data") or []
        for row in rows:
            if isinstance(row, dict) and row.get("subdomain"):
                names.append(row["subdomain"])
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_whoisxml(data: Dict[str, Any], domain: str) -> Set[str]:
        result = data.get("result") or {}
        names = result.get("subdomains") or data.get("subdomains") or []
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_binaryedge(data: Dict[str, Any], domain: str) -> Set[str]:
        names: List[str] = []
        for key in ("events", "records", "data"):
            rows = data.get(key) or []
            for row in rows:
                if isinstance(row, dict):
                    for k in ("domain", "subdomain"):
                        if row.get(k):
                            names.append(row[k])
        return ReconEngine._filter_subdomains(names, domain)

    @staticmethod
    def _parse_censys(data: Dict[str, Any], domain: str) -> Set[str]:
        names: List[str] = []
        result = data.get("result") or {}
        hits = result.get("hits") or []
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            if "parsed.names" in hit and isinstance(hit["parsed.names"], list):
                names.extend(hit["parsed.names"])
            parsed = hit.get("parsed")
            if isinstance(parsed, dict) and isinstance(parsed.get("names"), list):
                names.extend(parsed["names"])
        return ReconEngine._filter_subdomains(names, domain)

    async def _fetch_text(self, url: str) -> str:
        session = await self._get_session()
        async with session.get(url) as resp:
            if resp.status == 429:
                raise RuntimeError("rate_limited")
            resp.raise_for_status()
            return await resp.text()

    async def _fetch_json(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        auth: Optional[aiohttp.BasicAuth] = None,
    ) -> Any:
        session = await self._get_session()
        async with session.get(url, headers=headers, auth=auth) as resp:
            if resp.status == 429:
                raise RuntimeError("rate_limited")
            resp.raise_for_status()
            return await resp.json()

    def _source_enabled(self, name: str) -> bool:
        return bool(self.config.get("sources", {}).get(name, False))

    def _get_api_key(self, name: str) -> str:
        return str(self.config.get("api_keys", {}).get(name, "")).strip()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_crtsh(self, domain: str) -> Set[str]:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        text = await self._fetch_text(url)
        return self._parse_crtsh(text, domain)

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_alienvault(self, domain: str) -> Set[str]:
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
        data = await self._fetch_json(url)
        return self._parse_alienvault(data, domain)

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_urlscan(self, domain: str) -> Set[str]:
        url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}"
        data = await self._fetch_json(url)
        return self._parse_urlscan(data, domain)

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_certspotter(self, domain: str) -> Set[str]:
        url = (
            "https://api.certspotter.com/v1/issuances"
            f"?domain={domain}&include_subdomains=true&expand=dns_names"
        )
        headers = {}
        token = self._get_api_key("certspotter")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = await self._fetch_json(url, headers=headers or None)
        if isinstance(data, list):
            return self._parse_certspotter(data, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_bufferover(self, domain: str) -> Set[str]:
        url = f"https://dns.bufferover.run/dns?q={domain}"
        data = await self._fetch_json(url)
        if isinstance(data, dict):
            return self._parse_bufferover(data, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_hackertarget(self, domain: str) -> Set[str]:
        url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
        text = await self._fetch_text(url)
        return self._parse_hackertarget(text, domain)

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_threatcrowd(self, domain: str) -> Set[str]:
        url = f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={domain}"
        data = await self._fetch_json(url)
        if isinstance(data, dict):
            return self._parse_threatcrowd(data, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_threatminer(self, domain: str) -> Set[str]:
        url = f"https://api.threatminer.org/v2/domain.php?q={domain}&rt=5"
        data = await self._fetch_json(url)
        if isinstance(data, dict):
            return self._parse_threatminer(data, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_anubis(self, domain: str) -> Set[str]:
        url = f"https://jldc.me/anubis/subdomains/{domain}"
        data = await self._fetch_json(url)
        return self._parse_anubis(data, domain)

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_sonar(self, domain: str) -> Set[str]:
        url = f"https://sonar.omnisint.io/subdomains/{domain}"
        data = await self._fetch_json(url)
        return self._parse_sonar(data, domain)

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_wayback(self, domain: str) -> Set[str]:
        url = (
            "https://web.archive.org/cdx/search/cdx"
            f"?url=*.{domain}/*&output=json&fl=original&collapse=urlkey"
        )
        data = await self._fetch_json(url)
        return self._parse_wayback(data, domain)

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_chaos(self, domain: str) -> Set[str]:
        key = self._get_api_key("chaos")
        url = f"https://dns.projectdiscovery.io/dns/{domain}/subdomains"
        headers = {"Authorization": key}
        data = await self._fetch_json(url, headers=headers)
        if isinstance(data, dict):
            names = data.get("subdomains") or []
            # Chaos returns labels; rebuild FQDNs
            fqdn = [f"{name}.{domain}" for name in names if name]
            return self._filter_subdomains(fqdn, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_securitytrails(self, domain: str) -> Set[str]:
        key = self._get_api_key("securitytrails")
        url = f"https://api.securitytrails.com/v1/domain/{domain}/subdomains"
        headers = {"APIKEY": key}
        data = await self._fetch_json(url, headers=headers)
        if isinstance(data, dict):
            return self._parse_securitytrails(data, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_shodan(self, domain: str) -> Set[str]:
        key = self._get_api_key("shodan")
        url = f"https://api.shodan.io/dns/domain/{domain}?key={key}"
        data = await self._fetch_json(url)
        if isinstance(data, dict):
            return self._parse_shodan(data, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_virustotal(self, domain: str) -> Set[str]:
        key = self._get_api_key("virustotal")
        url = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains"
        headers = {"x-apikey": key}
        data = await self._fetch_json(url, headers=headers)
        if isinstance(data, dict):
            return self._parse_virustotal(data, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_leakix(self, domain: str) -> Set[str]:
        key = self._get_api_key("leakix")
        url = f"https://leakix.net/api/subdomains/{domain}"
        headers = {"api-key": key}
        data = await self._fetch_json(url, headers=headers)
        return self._parse_leakix(data, domain)

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_fullhunt(self, domain: str) -> Set[str]:
        key = self._get_api_key("fullhunt")
        url = f"https://fullhunt.io/api/v1/domain/{domain}/subdomains"
        headers = {"X-API-KEY": key}
        data = await self._fetch_json(url, headers=headers)
        if isinstance(data, dict):
            return self._parse_fullhunt(data, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_rapiddns(self, domain: str) -> Set[str]:
        key = self._get_api_key("rapiddns")
        url = f"https://rapiddns.io/api/search/{domain}?page=1&pagesize=1000"
        headers = {"X-API-KEY": key}
        data = await self._fetch_json(url, headers=headers)
        if isinstance(data, dict):
            return self._parse_rapiddns(data, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_whoisxml(self, domain: str) -> Set[str]:
        key = self._get_api_key("whoisxmlapi")
        url = f"https://subdomains.whoisxmlapi.com/api/v1?apiKey={key}&domainName={domain}"
        data = await self._fetch_json(url)
        if isinstance(data, dict):
            return self._parse_whoisxml(data, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_binaryedge(self, domain: str) -> Set[str]:
        key = self._get_api_key("binaryedge")
        url = f"https://api.binaryedge.io/v2/query/domains/enumeration/{domain}"
        headers = {"X-Key": key}
        data = await self._fetch_json(url, headers=headers)
        if isinstance(data, dict):
            return self._parse_binaryedge(data, domain)
        return set()

    @retry(attempts=3, base_delay=2, max_delay=20, exceptions=(Exception,))
    async def _source_censys(self, domain: str) -> Set[str]:
        creds = self.config.get("api_keys", {}).get("censys", {}) or {}
        api_id = str(creds.get("id", "")).strip()
        api_secret = str(creds.get("secret", "")).strip()
        auth = aiohttp.BasicAuth(api_id, api_secret)
        query = f"parsed.names: *.{domain}"
        url = (
            "https://search.censys.io/api/v2/certificates/search"
            f"?query={query}&per_page=100&fields=parsed.names"
        )
        data = await self._fetch_json(url, auth=auth)
        if isinstance(data, dict):
            return self._parse_censys(data, domain)
        return set()

    async def _stage_passive_sources(self) -> None:
        domain = self.config["target"]["domain"]
        tasks = []
        sources = []

        async def _run_source(name: str, coro: Any) -> Set[str]:
            start = time.perf_counter()
            log(20, f"[{name}] started")
            try:
                result = await coro
            except Exception as exc:
                log(40, f"[{name}] failed: {exc}")
                raise
            elapsed = time.perf_counter() - start
            log(20, f"[{name}] done in {elapsed:.1f}s")
            return result

        if self._source_enabled("crtsh"):
            tasks.append(_run_source("crtsh", self._source_crtsh(domain)))
            sources.append("crtsh")
        if self._source_enabled("alienvault"):
            tasks.append(_run_source("alienvault", self._source_alienvault(domain)))
            sources.append("alienvault")
        if self._source_enabled("urlscan"):
            tasks.append(_run_source("urlscan", self._source_urlscan(domain)))
            sources.append("urlscan")
        if self._source_enabled("certspotter"):
            tasks.append(_run_source("certspotter", self._source_certspotter(domain)))
            sources.append("certspotter")
        if self._source_enabled("bufferover"):
            tasks.append(_run_source("bufferover", self._source_bufferover(domain)))
            sources.append("bufferover")
        if self._source_enabled("hackertarget"):
            tasks.append(_run_source("hackertarget", self._source_hackertarget(domain)))
            sources.append("hackertarget")
        if self._source_enabled("threatcrowd"):
            tasks.append(_run_source("threatcrowd", self._source_threatcrowd(domain)))
            sources.append("threatcrowd")
        if self._source_enabled("threatminer"):
            tasks.append(_run_source("threatminer", self._source_threatminer(domain)))
            sources.append("threatminer")
        if self._source_enabled("anubis"):
            tasks.append(_run_source("anubis", self._source_anubis(domain)))
            sources.append("anubis")
        if self._source_enabled("sonar"):
            tasks.append(_run_source("sonar", self._source_sonar(domain)))
            sources.append("sonar")
        if self._source_enabled("wayback"):
            tasks.append(_run_source("wayback", self._source_wayback(domain)))
            sources.append("wayback")
        if self._source_enabled("fullhunt"):
            if self._get_api_key("fullhunt"):
                tasks.append(_run_source("fullhunt", self._source_fullhunt(domain)))
                sources.append("fullhunt")
            else:
                log(30, "FullHunt enabled but no API key provided; skipping")
        if self._source_enabled("rapiddns"):
            if self._get_api_key("rapiddns"):
                tasks.append(_run_source("rapiddns", self._source_rapiddns(domain)))
                sources.append("rapiddns")
            else:
                log(30, "RapidDNS enabled but no API key provided; skipping")
        if self._source_enabled("whoisxmlapi"):
            if self._get_api_key("whoisxmlapi"):
                tasks.append(_run_source("whoisxmlapi", self._source_whoisxml(domain)))
                sources.append("whoisxmlapi")
            else:
                log(30, "WhoisXML API enabled but no API key provided; skipping")
        if self._source_enabled("binaryedge"):
            if self._get_api_key("binaryedge"):
                tasks.append(_run_source("binaryedge", self._source_binaryedge(domain)))
                sources.append("binaryedge")
            else:
                log(30, "BinaryEdge enabled but no API key provided; skipping")
        if self._source_enabled("chaos"):
            if self._get_api_key("chaos"):
                tasks.append(_run_source("chaos", self._source_chaos(domain)))
                sources.append("chaos")
            else:
                log(30, "Chaos enabled but no API key provided; skipping")
        if self._source_enabled("securitytrails"):
            if self._get_api_key("securitytrails"):
                tasks.append(_run_source("securitytrails", self._source_securitytrails(domain)))
                sources.append("securitytrails")
            else:
                log(30, "SecurityTrails enabled but no API key provided; skipping")
        if self._source_enabled("shodan"):
            if self._get_api_key("shodan"):
                tasks.append(_run_source("shodan", self._source_shodan(domain)))
                sources.append("shodan")
            else:
                log(30, "Shodan enabled but no API key provided; skipping")
        if self._source_enabled("virustotal"):
            if self._get_api_key("virustotal"):
                tasks.append(_run_source("virustotal", self._source_virustotal(domain)))
                sources.append("virustotal")
            else:
                log(30, "VirusTotal enabled but no API key provided; skipping")
        if self._source_enabled("leakix"):
            if self._get_api_key("leakix"):
                tasks.append(_run_source("leakix", self._source_leakix(domain)))
                sources.append("leakix")
            else:
                log(30, "LeakIX enabled but no API key provided; skipping")
        if self._source_enabled("censys"):
            creds = self.config.get("api_keys", {}).get("censys", {}) or {}
            api_id = str(creds.get("id", "")).strip()
            api_secret = str(creds.get("secret", "")).strip()
            if api_id and api_secret:
                tasks.append(_run_source("censys", self._source_censys(domain)))
                sources.append("censys")
            else:
                log(30, "Censys enabled but no API key provided; skipping")

        if not tasks:
            log(20, "No passive sources enabled")
            return

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for source, result in zip(sources, results):
            if isinstance(result, Exception):
                # failure already logged by wrapper; keep summary count
                continue
            count = len(result)
            if count:
                self.db.add_domains(result, source)
            self.stats["sources"][source] = count
            log(20, f"[{source}] found {count} subdomains")
