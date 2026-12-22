#!/usr/bin/env python3
"""VPN Gate SSTP 节点检测与优选入口流水线（模板仓库）。

流程:
  1. 多源合并抓取 VPN Gate 原始节点（官方 API + 活跃 GitHub 镜像合并，扩大候选池）
  2. 只保留带 TCP 入口的 SSTP 节点（VPN Gate 的 TCP 端口即 SSTP 端口）
  3. (host, port) + (ip, port) 双重去重 → 按 Ping/Score 预排序 → 按上限截断（保护 Worker 免费额度）
  4. 并发调用检测 Worker（仅对瞬态超时重试，遇 HTTP 429 自动熔断）
  5. 合并静态多端口三网优选域名与优选 API 端点，并发执行真 Cloudflare 探活（不消耗 Worker 额度）
  6. 住宅与低延迟出口分配多条不同主机的活跃优选入口轮换，生成 public/data.json + index.html + nodes.txt
  7. 累积池：跨轮次保留近 POOL_TTL_DAYS 天见过的候选（含 GeorgeXie2333 累积镜像补源），
     小国家志愿者上线时不被单次快照漏掉；池内节点与新鲜节点一样逐个过 Worker 检测与住宅复验才入订阅。
     持久化不靠 Actions cache：池写入 public/pool.json 随 Pages 发布，下一轮启动时从
     自己的 Pages 地址拉回（POOL_URL 可覆盖，POOL_FILE=off 关闭），workflow 无需改动。

配置全部来自环境变量。模板仓库约定：用户只需在仓库里配置 Secret `DOMAIN`，
工作流会拼出检测地址；本地运行时可以直接设置 CHECK_WORKER。
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA_VERSION = 1

# Cloudflare Workers 免费版每日请求额度（仅用于日志占比提示）
CF_FREE_DAILY_REQUESTS = 100_000

# VPN Gate 没有 HTTPS 接口，官方 API 只提供 HTTP。
DEFAULT_VPNGATE_API = "http://www.vpngate.net/api/iphone/"
DEFAULT_VPNGATE_MIRROR = (
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json"
)
DEFAULT_VPNGATE_EXTRA_MIRRORS = (
    "https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
)
DEFAULT_OPTIMAL_API = ""

# 占位符检测：命中任意一个就认为用户还没配置
PLACEHOLDER_MARKERS = ("你的", "YOUR_", "YOUR-", "example.com", "yourdomain")

# 20 个三网优选域名（443）+ 10 个高稳 8443 端口变体；运行前由 Runner 直接做真 CF 探活过滤（零 Worker 额度）
DEFAULT_EDGE_HOSTS = [
    # 443 优选域名（20 个三网优化核心池）
    "mfa.gov.ua:443",
    "saas.sin.fan:443",
    "store.ubi.com:443",
    "openai.com:443",
    "cf.0sm.com:443",
    "www.shopify.com:443",
    "cf.877774.xyz:443",
    "cdns.doon.eu.org:443",
    "cdn.664667.xyz:443",
    "www.nexusmods.com:443",
    "cf.090227.xyz:443",
    "cloudflare.182682.xyz:443",
    "cf.licdn.top:443",
    "freeyx.cloudflare88.eu.org:443",
    "bestcf.onecf.eu.org:443",
    "icook.tw:443",
    "www.visa.com.sg:443",
    "www.csgo.com:443",
    "ip.sb:443",
    "www.cloudflare-cn.com:443",
    # 8443 优选域名（与 443 交替分配，降低单端口拥堵与封锁风险）
    "saas.sin.fan:8443",
    "cf.090227.xyz:8443",
    "cloudflare.182682.xyz:8443",
    "cf.877774.xyz:8443",
    "cf.0sm.com:8443",
    "openai.com:8443",
    "www.shopify.com:8443",
    "www.visa.com.sg:8443",
    "icook.tw:8443",
    "ip.sb:8443",
]

NON_TLS_PORTS = {80, 8080, 8880, 2052, 2082, 2086, 2095}

# 明确属于永久性失败或限流的特征：命中则不再重试，避免白耗 Cloudflare Worker 额度
NON_RETRYABLE_ERROR_MARKERS = (
    "http 400",
    "http 401",
    "http 403",
    "http 404",
    "http 429",
    "too many requests",
    "quota",
    "refused",
    "econnrefused",
    "nxdomain",
    "enotfound",
    "no such host",
    "invalid",
    "unauthorized",
    "auth failed",
)

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB",
]

RESIDENTIAL_ORG_KEYWORDS = [
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE",
    "IIJ", "SEIKO", "CLEVER-NET", "AT&T", "COMCAST", "XFINITY", "VERIZON",
    "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM",
    "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE", "BT OPEN",
]

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸", "EC": "厄瓜多尔",
    "PA": "巴拿马", "VE": "委内瑞拉", "IR": "伊朗", "IQ": "伊拉克", "PK": "巴基斯坦",
    "BD": "孟加拉国", "KH": "柬埔寨", "LA": "老挝", "PE": "秘鲁", "UY": "乌拉圭",
    "PY": "巴拉圭", "BO": "玻利维亚", "CR": "哥斯达黎加", "GT": "危地马拉",
}

_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6|tcp-client)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)


# ---------------------------------------------------------------------------
# 日志与错误
# ---------------------------------------------------------------------------
_section: str | None = None


def log(section: str, msg: str = "") -> None:
    global _section
    if section != _section:
        print(f"========== {section} ==========")
        _section = section
    if msg:
        print(msg, flush=True)


class ConfigError(Exception):
    """配置缺失或非法；main 会把它转成可读的失败信息。"""


def die(section: str, msg: str, code: int = 2) -> None:
    log(section, f"[失败] {msg}")
    raise SystemExit(code)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是整数，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是数字，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _is_ip_literal(host: str) -> bool:
    if ":" in host:
        return True
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))


def normalize_worker_base(raw: str) -> str:
    """把 CHECK_WORKER / DOMAIN 归一化成以 `sstp=vpn:vpn@` 结尾的检测地址前缀。

    允许的写法：
      - https://abc.workers.dev/check?sstp=vpn:vpn@
      - abc.workers.dev                （自动补 https:// 与 /check?sstp=vpn:vpn@）
      - https://abc.workers.dev/check  （自动补查询串）
    """
    value = (raw or "").strip()
    if not value:
        raise ConfigError(
            "未配置检测 Worker 地址。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），"
            "或本地运行时设置环境变量 CHECK_WORKER。"
        )
    lowered = value.lower()
    if any(marker.lower() in lowered for marker in PLACEHOLDER_MARKERS):
        raise ConfigError(
            "检测地址仍是占位符。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），工作流会自动拼出检测地址。"
        )
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        value = "https://" + value
    parts = urlsplit(value)
    if not parts.netloc:
        raise ConfigError(f"无法解析检测 Worker 地址：{value!r}")

    path = parts.path.rstrip("/")
    if not path.endswith("/check"):
        path = path + "/check"

    query = parts.query
    if "sstp=" not in query:
        query = (query + "&" if query else "") + "sstp=vpn:vpn@"
    else:
        params = [item for item in query.split("&") if item]
        for i, item in enumerate(params):
            if item.startswith("sstp="):
                target = item[len("sstp="):]
                if "@" not in target:
                    params[i] = "sstp=" + (target or "vpn:vpn") + "@"
        query = "&".join(params)
    return f"{parts.scheme}://{parts.netloc}{path}?{query}"


def normalize_endpoint(raw: str) -> str | None:
    """把 `IP:端口` / 域名 / IPv6 归一化成可用的 `host:port` 或 `[v6]:port`。"""
    text = (raw or "").strip()
    if not text:
        return None
    text = text.split("#", 1)[0].strip().split("/", 1)[0].strip()
    if not text:
        return None

    host: str
    port: str
    if text.startswith("["):
        match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", text)
        if not match:
            return None
        host = match.group(1)
        port = match.group(2) or "443"
    else:
        colons = text.count(":")
        if colons == 0:
            host, port = text, "443"
        elif colons == 1:
            host, port = text.rsplit(":", 1)
        else:  # 裸 IPv6
            host, port = text, "443"
        if colons <= 1 and not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            return None

    try:
        port_number = int(port)
    except ValueError:
        return None
    if not 1 <= port_number <= 65535:
        return None
    if ":" in host:
        return f"[{host}]:{port_number}"
    return f"{host}:{port_number}"


def split_host_port(endpoint: str, default_port: int = 443) -> tuple[str, int]:
    """拆分归一化后的 `host:port` 或 `[v6]:port`。"""
    text = endpoint.strip()
    if text.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", text)
        if match:
            return match.group(1), int(match.group(2) or default_port)
    if ":" in text:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            return host, int(port)
    return text, default_port


def parse_edge_hosts(raw: str) -> list[str]:
    endpoints: list[str] = []
    seen: set[str] = set()
    for item in raw.split(","):
        endpoint = normalize_endpoint(item)
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            endpoints.append(endpoint)
    return endpoints


def derive_nodes_url() -> str:
    """从 GITHUB_REPOSITORY 推导 nodes.txt 地址；本地运行回退占位。"""
    explicit = os.environ.get("NODES_URL", "").strip()
    if explicit:
        return explicit
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "/" in repo:
        owner, name = repo.split("/", 1)
        if owner and name:
            return f"https://{owner}.github.io/{name}/nodes.txt"
    return "https://<owner>.github.io/<repo>/nodes.txt"


def derive_pool_url() -> str:
    """累积池上一轮产物地址：自己的 Pages pool.json；本地运行无仓库信息时为空。"""
    explicit = os.environ.get("POOL_URL", "").strip()
    if explicit:
        return explicit
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "/" in repo:
        owner, name = repo.split("/", 1)
        if owner and name:
            return f"https://{owner}.github.io/{name}/pool.json"
    return ""


@dataclass(frozen=True)
class Config:
    vpngate_api: str
    vpngate_mirror: str
    worker_base: str
    concurrency: int
    check_timeout: float
    deadline_s: float
    http_timeout: float
    max_check_nodes: int
    public_dir: str
    template_html: str
    edge_hosts: tuple[str, ...]
    optimal_api: str
    nodes_url: str
    min_success_ratio: float
    max_residential_per_country: int
    max_datacenter_per_country: int
    vpngate_extra_mirrors: tuple[str, ...] = DEFAULT_VPNGATE_EXTRA_MIRRORS
    check_retries: int = 1
    edge_per_node: int = 3
    fast_latency_ms: int = 1500
    edge_probe_timeout: float = 3.5
    probe_edges: bool = True
    merge_mirror: bool = True
    pool_file: str = ""
    pool_url: str = ""
    pool_ttl_days: float = 14.0
    pool_max_per_country: int = 40
    pool_max_total: int = 900
    local_fallback: bool = True

    @classmethod
    def load(cls) -> "Config":
        raw_worker = os.environ.get("CHECK_WORKER", "").strip()
        if not raw_worker:
            domain = os.environ.get("DOMAIN", "").strip()
            if domain:
                raw_worker = f"https://{domain}/check?sstp=vpn:vpn@"
        worker_base = normalize_worker_base(raw_worker)

        static_raw = os.environ.get("HOSTS_ENTRY", "").strip()
        if not static_raw:
            static_raw = os.environ.get("EDGE_HOSTS", "").strip()
        edge_hosts = parse_edge_hosts(static_raw) if static_raw else []
        if not edge_hosts:
            edge_hosts = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]

        if "VPNGATE_EXTRA_MIRRORS" in os.environ:
            extra_mirrors = tuple(
                u.strip() for u in os.environ["VPNGATE_EXTRA_MIRRORS"].split(",") if u.strip()
            )
        else:
            extra_mirrors = DEFAULT_VPNGATE_EXTRA_MIRRORS

        return cls(
            vpngate_api=os.environ.get("VPNGATE_API", DEFAULT_VPNGATE_API),
            vpngate_mirror=os.environ.get("VPNGATE_MIRROR", DEFAULT_VPNGATE_MIRROR),
            worker_base=worker_base,
            concurrency=_env_int("CHECK_CONCURRENCY", 20, minimum=1),
            check_timeout=_env_float("CHECK_TIMEOUT", 25.0, minimum=1.0),
            deadline_s=_env_float("CHECK_DEADLINE", 1200.0, minimum=30.0),
            http_timeout=_env_float("HTTP_TIMEOUT", 60.0, minimum=5.0),
            max_check_nodes=_env_int("MAX_CHECK_NODES", 150),
            public_dir=os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public")),
            template_html=os.path.join(REPO_DIR, "web", "index.html"),
            edge_hosts=tuple(edge_hosts),
            optimal_api=os.environ.get("OPTIMAL_API", DEFAULT_OPTIMAL_API),
            nodes_url=derive_nodes_url(),
            min_success_ratio=_env_float("MIN_SUCCESS_RATIO", 0.0, minimum=0.0),
            # 优化钳制：workflow 环境变量可能残留旧值，代码侧封顶，少而精导出
            max_residential_per_country=min(_env_int("MAX_RESIDENTIAL_PER_COUNTRY", 20), 20),
            max_datacenter_per_country=_env_int("MAX_DATACENTER_PER_COUNTRY", 30),
            vpngate_extra_mirrors=extra_mirrors,
            check_retries=_env_int("CHECK_RETRIES", 1, minimum=0),
            edge_per_node=min(_env_int("EDGE_PER_NODE", 1, minimum=1), 1),
            fast_latency_ms=_env_int("FAST_LATENCY_MS", 1500, minimum=0),
            edge_probe_timeout=_env_float("EDGE_PROBE_TIMEOUT", 3.5, minimum=0.5),
            probe_edges=_env_bool("PROBE_EDGES", True),
            merge_mirror=_env_bool("MERGE_MIRROR", True),
            pool_file=(
                ""
                if os.environ.get("POOL_FILE", "").strip().lower() in ("off", "none", "-")
                else os.environ.get("POOL_FILE", "").strip()
                or os.path.join(
                    os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public")), "pool.json"
                )
            ),
            pool_url=derive_pool_url(),
            pool_ttl_days=min(_env_float("POOL_TTL_DAYS", 3.0, minimum=0.0), 3.0),
            pool_max_per_country=_env_int("POOL_MAX_PER_COUNTRY", 40, minimum=1),
            pool_max_total=_env_int("POOL_MAX_TOTAL", 900, minimum=1),
            local_fallback=_env_bool("LOCAL_CHECK_FALLBACK", True),
        )


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def make_session(pool_size: int = 32, retries: int = 2) -> requests.Session:
    session = requests.Session()
    if retries > 0:
        retry: Retry | int = Retry(
            total=retries,
            connect=retries,
            read=retries,
            backoff_factor=0.5,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset({"GET"}),
            raise_on_status=False,
        )
    else:
        retry = 0
    adapter = HTTPAdapter(
        pool_connections=pool_size,
        pool_maxsize=pool_size,
        max_retries=retry,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; gate-checker)"})
    return session


# ---------------------------------------------------------------------------
# 数据抓取与解析（支持多源合并扩大候选池）
# ---------------------------------------------------------------------------
def _parse_mirror_response(resp: requests.Response) -> list[dict[str, Any]]:
    text = resp.text or ""
    head = "\n".join(text.splitlines()[:10])
    if "HostName" in head:
        return parse_csv(text)
    return parse_mirror_json(resp.json())


def fetch_vpngate(cfg: Config, session: requests.Session) -> tuple[list[dict[str, Any]], str]:
    combined: list[dict[str, Any]] = []
    has_primary = False
    mirror_hits = 0

    try:
        log("VPN GATE", f"获取官方 API: {cfg.vpngate_api}")
        resp = session.get(cfg.vpngate_api, timeout=cfg.http_timeout)
        resp.raise_for_status()
        rows = parse_csv(resp.text)
        if rows:
            log("VPN GATE", f"主源(官方 API) 获取到 {len(rows)} 个原始节点")
            combined.extend(rows)
            has_primary = True
        else:
            log("VPN GATE", "主源(官方 API) 返回 0 行数据")
    except Exception as exc:  # noqa: BLE001 - 需要降级/合并镜像
        log("VPN GATE", f"官方 API 获取失败: {exc}")

    raw_mirrors: list[str] = []
    for url in (*cfg.vpngate_extra_mirrors, cfg.vpngate_mirror):
        cleaned = (url or "").strip()
        if cleaned and cleaned not in raw_mirrors:
            raw_mirrors.append(cleaned)

    # 本地集成测试仅 mock 主源时不意外访问外网默认镜像；若显式提供本地镜像桩则正常执行
    if _is_loopback_url(cfg.vpngate_api):
        raw_mirrors = [u for u in raw_mirrors if _is_loopback_url(u)]

    if cfg.merge_mirror or not combined:
        mirror_timeout = min(cfg.http_timeout, 25.0)
        for url in raw_mirrors:
            try:
                label = "补充镜像" if combined else "回退镜像"
                log("VPN GATE", f"获取{label}: {url}")
                resp = session.get(url, timeout=mirror_timeout)
                resp.raise_for_status()
                rows = _parse_mirror_response(resp)
                if rows:
                    log("VPN GATE", f"{label}获取到 {len(rows)} 个原始节点")
                    combined.extend(rows)
                    mirror_hits += 1
                    if not cfg.merge_mirror:
                        break
            except Exception as exc:  # noqa: BLE001
                log("VPN GATE", f"镜像获取失败(忽略继续): {exc}")

    if not combined:
        die("VPN GATE", "官方 API 与回退镜像均不可用，数据源完全失败")

    if has_primary and mirror_hits:
        source = (
            f"vpngate.net/api/iphone + {mirror_hits} mirrors"
            if mirror_hits > 1
            else "vpngate.net/api/iphone + github-mirror"
        )
    elif has_primary:
        source = "vpngate.net/api/iphone"
    elif mirror_hits == 1:
        source = "github-mirror"
    else:
        source = f"{mirror_hits} mirrors"
    return combined, source


def parse_csv(text: str) -> list[dict[str, Any]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, line in enumerate(lines):
        if line.lstrip("#").startswith("HostName"):
            header_idx = i
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = [h.strip().lstrip("*").lower() for h in lines[header_idx].lstrip("#").split(",")]
    column = {name: idx for idx, name in enumerate(header) if name}

    def pick(*names: str, default: int | None = None) -> int | None:
        for name in names:
            if name in column:
                return column[name]
        return default

    idx_host = pick("hostname", default=0)
    idx_ip = pick("ip", default=1)
    idx_long = pick("countrylong", default=5)
    idx_short = pick("countryshort", default=6)
    idx_ping = pick("ping")
    idx_score = pick("score")
    idx_config = pick("openvpn_configdata_base64")
    if idx_config is None:
        idx_config = next(
            (i for i, name in enumerate(header) if "base64" in name),
            len(header) - 1,
        )

    rows: list[dict[str, Any]] = []
    for line in lines[header_idx + 1:]:
        if line.startswith(("*", "#")):
            continue
        try:
            fields = next(csv.reader(io.StringIO(line)))
        except Exception:  # noqa: BLE001 - 坏行直接跳过
            continue
        if len(fields) <= max(idx_host or 0, idx_ip or 0):
            continue

        def cell(index: int | None) -> str:
            if index is None or index >= len(fields):
                return ""
            return fields[index].strip()

        host = cell(idx_host)
        ip = cell(idx_ip)
        if not host or not ip:
            continue

        def to_int(index: int | None) -> int | None:
            raw = cell(index)
            return int(raw) if raw.isdigit() else None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": cell(idx_long),
                "country_short": cell(idx_short),
                "config_b64": cell(idx_config),
                "ping": to_int(idx_ping),
                "score": to_int(idx_score),
            }
        )
    return rows


def parse_mirror_json(data: Any) -> list[dict[str, Any]]:
    servers: list[dict[str, Any]] = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict) and item.get("hostname"):
            servers.append(item)

    rows: list[dict[str, Any]] = []
    for server in servers:
        if not isinstance(server, dict):
            continue
        host = str(server.get("hostname") or server.get("host") or "").strip()
        ip = str(server.get("ip") or "").strip()
        if not host or not ip:
            continue

        def as_int(key: str) -> int | None:
            try:
                return int(str(server.get(key) or "").strip())
            except (TypeError, ValueError):
                return None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": str(
                    server.get("countrylong") or server.get("country_long") or server.get("country") or ""
                ).strip(),
                "country_short": str(
                    server.get("countryshort") or server.get("country_short") or ""
                ).strip(),
                "config_b64": str(
                    server.get("openvpn_configdata_base64") or server.get("config_b64") or ""
                ).strip(),
                "ping": as_int("ping"),
                "score": as_int("score"),
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 筛选 SSTP 节点
# ---------------------------------------------------------------------------
@dataclass
class Node:
    host: str
    port: int
    ip: str
    country: str
    country_code: str
    ping: int | None = None
    score: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "ip": self.ip,
            "country": self.country,
            "country_code": self.country_code,
            "ping": self.ping,
            "score": self.score,
        }


def to_sstp_nodes(rows: Iterable[dict[str, Any]]) -> list[Node]:
    nodes: list[Node] = []
    for row in rows:
        config_b64 = row.get("config_b64") or ""
        if not config_b64:
            continue
        try:
            config = base64.b64decode(config_b64, validate=False).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        if not _PROTO_TCP_RE.search(config):
            continue
        match = _REMOTE_RE.search(config)
        if not match:
            continue
        port = int(match.group(2))
        if not 1 <= port <= 65535:
            continue

        host = (row.get("host") or "").strip().lower()
        if not host:
            continue
        # VPN Gate 主机名有时是 public-vpn-153，有时已是完整域名
        if "." not in host:
            host = f"{host}.opengw.net"

        nodes.append(
            Node(
                host=host,
                port=port,
                ip=(row.get("ip") or "").strip(),
                country=(row.get("country_long") or "").strip(),
                country_code=(row.get("country_short") or "").strip().upper(),
                ping=row.get("ping"),
                score=row.get("score"),
            )
        )
    return nodes


def dedupe_nodes(nodes: Iterable[Node]) -> list[Node]:
    """按 (host, port) 与 (ip, port) 双重去重，避免多源合并后重复检测同一台机器。"""
    seen_host: set[tuple[str, int]] = set()
    seen_ip: set[tuple[str, int]] = set()
    unique: list[Node] = []
    for node in nodes:
        host_key = (node.host, node.port)
        ip_key = (node.ip, node.port)
        if host_key in seen_host or (node.ip and ip_key in seen_ip):
            continue
        seen_host.add(host_key)
        if node.ip:
            seen_ip.add(ip_key)
        unique.append(node)
    return unique


def prioritize(nodes: list[Node]) -> list[Node]:
    """按 Ping 升序、Score 降序预排序，让抽样先测质量更好的节点。"""
    return sorted(
        nodes,
        key=lambda n: (n.ping is None, n.ping or 0, -(n.score or 0), n.host),
    )


def select_nodes(nodes: list[Node], max_nodes: int) -> list[Node]:
    """按国家轮询截取：每轮每国取一个（国内按 Ping 排序），小国家不被日本挤掉。

    max_nodes<=0 或候选不超过上限时全量检测（2026-12-20 改：原按 Ping 全局截断
    150 个，353 候选里 203 个没测、成功池只剩日本为主）。
    """
    if max_nodes <= 0 or len(nodes) <= max_nodes:
        return list(nodes)
    by_country: dict[str, list[Node]] = {}
    for node in nodes:
        by_country.setdefault(node.country_code or "??", []).append(node)
    groups = [by_country[code] for code in sorted(by_country, key=lambda c: (len(by_country[c]), c))]
    picked: list[Node] = []
    round_idx = 0
    while len(picked) < max_nodes:
        progressed = False
        for group in groups:
            if round_idx < len(group):
                picked.append(group[round_idx])
                progressed = True
                if len(picked) >= max_nodes:
                    break
        if not progressed:
            break
        round_idx += 1
    return picked



# ---------------------------------------------------------------------------
# 累积池：跨轮次保留候选，补小国家覆盖（2026-12-21 吸收家宽 2.0 双源累积池）
# 池内节点不直通订阅：与新鲜节点走同一条 Worker 检测 + 住宅复验（classify_network）。
# ---------------------------------------------------------------------------
def _pool_entry(node: Node, last_seen: float) -> dict[str, Any]:
    entry = node.to_dict()
    entry["last_seen"] = last_seen
    return entry


def load_pool(
    path: str, url: str = "", session: requests.Session | None = None
) -> list[dict[str, Any]]:
    """先读本地池文件；Actions 每轮是全新 checkout，本地没有就从自己 Pages 拉上一轮的池。"""
    data: Any = None
    if path and os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except Exception as exc:  # noqa: BLE001 - 池损坏不阻断流水线
            log("POOL", f"累积池读取失败（忽略，重新积累）: {exc}")
            return []
    elif url:
        try:
            getter = session.get if session is not None else requests.get
            resp = getter(url, timeout=20)
            if resp.status_code == 200:
                data = resp.json()
                log("POOL", f"已从 Pages 拉回上一轮累积池: {url}")
            else:
                log("POOL", f"Pages 累积池暂不可用（HTTP {resp.status_code}），本轮从零积累")
                return []
        except Exception as exc:  # noqa: BLE001 - 拉不到不阻断流水线
            log("POOL", f"Pages 累积池拉取失败（忽略，重新积累）: {exc}")
            return []
    else:
        return []
    entries = data.get("nodes") if isinstance(data, dict) else data
    return [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []


def merge_pool(
    fresh: list[Node], pool_entries: list[dict[str, Any]], cfg: Config, now: float | None = None
) -> tuple[list[Node], list[dict[str, Any]]]:
    """新鲜节点在前（检测截止时先保新鲜），池内独有节点按 last_seen 新到旧补后。

    返回 (待检测节点, 修剪后的池条目)。修剪：超 TTL 丢弃、每国上限、总量上限
    （总量修剪先砍大国家最旧条目，小国家保底不被挤掉）。
    """
    now = time.time() if now is None else now
    cutoff = now - cfg.pool_ttl_days * 86400 if cfg.pool_ttl_days > 0 else 0.0
    merged: dict[tuple[str, int], dict[str, Any]] = {}
    for entry in pool_entries:
        try:
            host = str(entry.get("host") or "").strip().lower()
            port = int(entry.get("port") or 0)
            last_seen = float(entry.get("last_seen") or 0)
        except (TypeError, ValueError):
            continue
        if not host or not 1 <= port <= 65535 or last_seen < cutoff:
            continue
        key = (host, port)
        if key not in merged or last_seen > merged[key]["last_seen"]:
            merged[key] = {
                "host": host,
                "port": port,
                "ip": str(entry.get("ip") or ""),
                "country": str(entry.get("country") or ""),
                "country_code": str(entry.get("country_code") or "").upper(),
                "ping": entry.get("ping") if isinstance(entry.get("ping"), int) else None,
                "score": entry.get("score") if isinstance(entry.get("score"), int) else None,
                "last_seen": last_seen,
                "last_ok": float(entry.get("last_ok") or 0),
                "fails": int(entry.get("fails") or 0),
            }
    fresh_keys = {(n.host, n.port) for n in fresh}
    for node in fresh:
        entry = _pool_entry(node, now)
        prior = merged.get((node.host, node.port)) or {}
        entry["last_ok"] = prior.get("last_ok", 0.0)
        entry["fails"] = prior.get("fails", 0)
        merged[(node.host, node.port)] = entry

    # 每国上限：国内按 last_seen 新到旧保留
    by_country: dict[str, list[dict[str, Any]]] = {}
    for entry in merged.values():
        by_country.setdefault(entry["country_code"] or "??", []).append(entry)
    kept: list[dict[str, Any]] = []
    for entries in by_country.values():
        entries.sort(key=lambda e: -e["last_seen"])
        kept.extend(entries[: cfg.pool_max_per_country])
    # 总量上限：轮询式从大国家砍最旧，小国家保底
    if len(kept) > cfg.pool_max_total:
        kept.sort(key=lambda e: -e["last_seen"])
        protected = [e for e in kept if e["last_seen"] >= now - 1]
        rest = [e for e in kept if e["last_seen"] < now - 1]
        # 小国家（池内 <=5 条）优先保留，其余按新到旧补满
        counts: dict[str, int] = {}
        for e in rest:
            counts[e["country_code"] or "??"] = counts.get(e["country_code"] or "??", 0) + 1
        small = [e for e in rest if counts[e["country_code"] or "??"] <= 5]
        big = [e for e in rest if counts[e["country_code"] or "??"] > 5]
        room = max(0, cfg.pool_max_total - len(protected))
        kept = protected + (small + big)[:room]

    pool_only = [e for e in kept if (e["host"], e["port"]) not in fresh_keys]
    pool_only.sort(key=lambda e: (-(e.get("last_ok") or 0), -e["last_seen"]))
    nodes = list(fresh) + [
        Node(
            host=e["host"], port=e["port"], ip=e["ip"], country=e["country"],
            country_code=e["country_code"], ping=e["ping"], score=e["score"],
        )
        for e in pool_only
    ]
    return nodes, kept



def update_pool_after_check(
    entries: list[dict[str, Any]], results: list[dict[str, Any]], fresh_keys: set[tuple[str, int]],
    now: float | None = None, max_fails: int = 2,
) -> list[dict[str, Any]]:
    """保活换血：成功清零 fails 并记 last_ok；池内独有节点连续失败
    max_fails 轮淘汰；从没成功过的节点失败 1 次即淘汰，不占检测名额。
    检测服务整体异常不计失败。"""
    now = time.time() if now is None else now
    by_key = {(r.get("host"), r.get("port")): r for r in results}
    kept = []
    for entry in entries:
        key = (entry["host"], entry["port"])
        result = by_key.get(key)
        if result is not None:
            if result.get("success"):
                entry["fails"] = 0
                entry["last_ok"] = now
            elif not result.get("worker_error") and not result.get("rate_limited"):
                entry["fails"] = int(entry.get("fails") or 0) + 1
                never_ok = not entry.get("last_ok")
                if (never_ok and entry["fails"] >= 1) or (
                    key not in fresh_keys and entry["fails"] >= max_fails
                ):
                    continue
        kept.append(entry)
    return kept


def save_pool(path: str, entries: list[dict[str, Any]]) -> None:
    if not path:
        return
    payload = {"updated_at": datetime.now(timezone.utc).isoformat(), "nodes": entries}
    atomic_write_text(path, json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


# ---------------------------------------------------------------------------
# 分类（以 Worker 的出口信息为准，缺失时才看 Operator 关键字）
# ---------------------------------------------------------------------------
def classify_network(org: str | None, is_datacenter: bool | None) -> str:
    if is_datacenter is True:
        return "datacenter"
    if is_datacenter is False:
        return "residential"
    upper = (org or "").upper()
    if upper:
        if any(keyword in upper for keyword in DATA_CENTER_ORG_KEYWORDS):
            return "datacenter"
        if any(keyword in upper for keyword in RESIDENTIAL_ORG_KEYWORDS):
            return "residential"
    return "unknown"


# ---------------------------------------------------------------------------
# 检测（智能重试 + HTTP 429 熔断，保护 Cloudflare Worker 免费额度）
# ---------------------------------------------------------------------------
def _is_retryable_failure(result: dict[str, Any]) -> bool:
    if result.get("success") or result.get("rate_limited"):
        return False
    err = str(result.get("error") or "").lower()
    if not err:
        return True
    return not any(marker in err for marker in NON_RETRYABLE_ERROR_MARKERS)


def _check_once(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
) -> dict[str, Any]:
    result: dict[str, Any] = node.to_dict()
    result.update(
        {
            "protocol": "sstp",
            "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
            "status": "failed",
            "success": False,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "exit": None,
            "latency_ms": None,
            "colo": None,
            "error": None,
            "worker_error": False,
            "rate_limited": False,
            "residential": "unknown",
        }
    )
    url = worker_base + quote(f"{node.host}:{node.port}", safe="")
    try:
        response = session.get(url, timeout=timeout)
        if response.status_code != 200:
            result["error"] = f"HTTP {response.status_code}"
            result["worker_error"] = True
            if response.status_code == 429:
                result["rate_limited"] = True
            return result

        payload = response.json()
        success = bool(payload.get("success"))
        result["success"] = success
        result["status"] = "success" if success else "failed"
        result["latency_ms"] = payload.get("responseTime")
        result["colo"] = payload.get("colo")
        result["error"] = None if success else (
            payload.get("error") or payload.get("message") or "check failed"
        )

        exit_info = payload.get("exit") or {}
        if success and exit_info:
            asn = exit_info.get("asn") or {}
            org = str(asn.get("org") or asn.get("name") or "")
            result["exit"] = {
                "ip": exit_info.get("ip"),
                "country": exit_info.get("country"),
                "country_code": exit_info.get("country_code"),
                "city": exit_info.get("city"),
                "continent": exit_info.get("continent"),
                "asn": asn.get("asn"),
                "org": org,
                "is_datacenter": exit_info.get("is_datacenter"),
            }
            result["residential"] = classify_network(org, exit_info.get("is_datacenter"))
        elif success:
            result["residential"] = "unknown"
        return result
    except Exception as exc:  # noqa: BLE001 - 单节点失败不影响整体
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["worker_error"] = True
        return result


def check_one(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
    retries: int = 0,
    retry_delay: float = 1.5,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    if stop_event is not None and stop_event.is_set():
        stub = node.to_dict()
        stub.update(
            {
                "protocol": "sstp",
                "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
                "status": "failed",
                "success": False,
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "exit": None,
                "latency_ms": None,
                "colo": None,
                "error": "Worker 限流保护，已跳过剩余检测",
                "worker_error": True,
                "rate_limited": True,
                "residential": "unknown",
                "attempts": 0,
            }
        )
        return stub

    attempts = 1
    result = _check_once(node, session, worker_base, timeout)
    if result.get("rate_limited") and stop_event is not None:
        stop_event.set()
        result["attempts"] = attempts
        return result

    for _ in range(max(0, retries)):
        if result.get("success") or not _is_retryable_failure(result):
            break
        if stop_event is not None and stop_event.is_set():
            break
        if retry_delay > 0:
            time.sleep(retry_delay)
        attempts += 1
        result = _check_once(node, session, worker_base, timeout)
        if result.get("rate_limited") and stop_event is not None:
            stop_event.set()
            break

    result["attempts"] = attempts
    return result


def check_all(
    nodes: list[Node],
    session: requests.Session,
    cfg: Config,
) -> tuple[list[dict[str, Any]], int]:
    """并发检测；返回 (结果列表, 因整体超时未完成的数量)。"""
    results: list[dict[str, Any]] = []
    deadline = time.monotonic() + cfg.deadline_s
    retries = cfg.check_retries  # 本地检测零额度，同样重试
    stop_event = threading.Event()
    with ThreadPoolExecutor(max_workers=cfg.concurrency) as pool:
        futures = {
            pool.submit(
                check_one, node, session, cfg.worker_base, cfg.check_timeout, retries, 1.5, stop_event
            ): node
            for node in nodes
        }
        pending = set(futures)
        try:
            for future in as_completed(pending, timeout=max(0.1, deadline - time.monotonic())):
                pending.discard(future)
                results.append(future.result())
        except TimeoutError:
            log("CLOUDFLARE WORKER", f"整体检测超时（{cfg.deadline_s:.0f}s），未完成的节点按失败处理")

    timed_out = 0
    for future in pending:
        node = futures[future]
        if future.done() and not future.cancelled():
            # 截止瞬间刚好完成的请求，结果依然有效，不要丢掉
            try:
                results.append(future.result())
                continue
            except Exception:  # noqa: BLE001
                pass
        future.cancel()
        stub = node.to_dict()
        stub.update(
            {
                "protocol": "sstp",
                "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
                "status": "failed",
                "success": False,
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "exit": None,
                "latency_ms": None,
                "colo": None,
                "error": "整体检测超时，未完成",
                "worker_error": False,
                "residential": "unknown",
                "attempts": 0,
            }
        )
        results.append(stub)
        timed_out += 1

    if stop_event.is_set():
        log("CLOUDFLARE WORKER", "检测到 HTTP 429 限流，已自动熔断剩余检测以保护免费额度")
    return results, timed_out


# ---------------------------------------------------------------------------
# 优选入口（API 合并 + Cloudflare 探活 + 443/非 443 交替排序；零 Worker 额度消耗）
# ---------------------------------------------------------------------------
def fetch_optimal_endpoints(cfg: Config, session: requests.Session) -> list[str]:
    raw = (cfg.optimal_api or "").strip()
    if not raw:
        return []
    endpoints: list[str] = []
    seen: set[str] = set()
    for url in (u.strip() for u in raw.split(",") if u.strip()):
        try:
            log("OPTIMAL API", f"请求优选 API: {url}")
            response = session.get(url, timeout=min(cfg.http_timeout, 15))
            if response.status_code != 200:
                log("OPTIMAL API", f"API 返回状态码异常: {response.status_code}")
                continue
            count = 0
            for line in response.text.splitlines():
                endpoint = normalize_endpoint(line)
                if endpoint and endpoint not in seen:
                    seen.add(endpoint)
                    endpoints.append(endpoint)
                    count += 1
            log("OPTIMAL API", f"成功从 API 获取到 {count} 个优选端点")
        except Exception as exc:  # noqa: BLE001
            log("OPTIMAL API", f"拉取优选 API 失败 ({url}): {exc}")
    return endpoints


def probe_one_edge(endpoint: str, timeout: float) -> tuple[str, int, bool, int | None]:
    """执行 TCP/TLS + /cdn-cgi/trace 校验，剔除失联或已脱离 Cloudflare 的优选入口。"""
    host, port = split_host_port(endpoint, 443)
    is_ip = _is_ip_literal(host)
    # 使用入口自身域名做 SNI/Host 校验（不能使用 workers.dev，否则第三方 CF 域会拒绝 SNI）
    sni = None if is_ip else host
    req_host = "cloudflare.com" if is_ip else host
    req = (
        f"GET /cdn-cgi/trace HTTP/1.1\r\n"
        f"Host: {req_host}\r\n"
        f"User-Agent: Mozilla/5.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")

    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port not in NON_TLS_PORTS:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=sni) as tls_sock:
                    tls_sock.sendall(req)
                    raw = _recv_http_sample(tls_sock)
            else:
                sock.sendall(req)
                raw = _recv_http_sample(sock)

        first_line = raw.splitlines()[0].lower() if raw else ""
        lower = raw.lower()
        is_cf = ("colo=" in lower) or (
            "200 ok" in first_line and ("cf-ray:" in lower or "server: cloudflare" in lower)
        )
        if not is_cf:
            return endpoint, port, False, None
        ms = int((time.monotonic() - t0) * 1000)
        return endpoint, port, True, ms
    except Exception:  # noqa: BLE001
        return endpoint, port, False, None


def _recv_http_sample(sock: socket.socket, limit: int = 4096) -> str:
    chunks: list[bytes] = []
    received = 0
    while received < limit:
        try:
            data = sock.recv(min(2048, limit - received))
        except socket.timeout:
            break
        if not data:
            break
        chunks.append(data)
        received += len(data)
        if b"colo=" in data.lower():
            break
    return b"".join(chunks).decode("utf-8", errors="ignore")


def probe_edge_hosts(endpoints: list[str], timeout: float) -> list[str]:
    """并发探活优选入口，按延迟排序并交替排列 443 与非 443 端口，同时输出失效名单。"""
    if not endpoints:
        return []
    alive_443: list[tuple[int, str]] = []
    alive_other: list[tuple[int, str]] = []
    failed: list[str] = []
    workers = min(16, max(1, len(endpoints)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe_one_edge, ep, timeout) for ep in endpoints]
        for fut in as_completed(futures):
            ep, port, ok, ms = fut.result()
            if ok and ms is not None:
                if port == 443:
                    alive_443.append((ms, ep))
                else:
                    alive_other.append((ms, ep))
            else:
                failed.append(ep)

    alive_443.sort(key=lambda x: x[0])
    alive_other.sort(key=lambda x: x[0])

    interleaved: list[str] = []
    i = j = 0
    while i < len(alive_443) or j < len(alive_other):
        if i < len(alive_443):
            interleaved.append(alive_443[i][1])
            i += 1
        if j < len(alive_other):
            interleaved.append(alive_other[j][1])
            j += 1

    log(
        "EDGE POOL",
        f"真 CF 优选探活: 候选 {len(endpoints)} -> 可用 {len(interleaved)} "
        f"(443端口 {len(alive_443)} / 其他端口 {len(alive_other)})",
    )
    if failed:
        log("EDGE POOL", f"失效/非CF优选入口 ({len(failed)}): {', '.join(sorted(failed))}")
    return interleaved


def resolve_edge_hosts(cfg: Config, session: requests.Session) -> tuple[list[str], int]:
    """返回 (可用优选入口列表, 合并去重后的总候选入口数)。"""
    api_endpoints = fetch_optimal_endpoints(cfg, session)
    combined: list[str] = []
    seen: set[str] = set()
    for endpoint in api_endpoints + list(cfg.edge_hosts):
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            combined.append(endpoint)
    if not combined:  # 双保险：静态池在 Config 里已兜底，这里再兜一次
        combined = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]
    total_candidates = len(combined)
    log(
        "EDGE POOL",
        f"入口地址池: 静态/配置 {len(cfg.edge_hosts)} 个, API {len(api_endpoints)} 个, 合并 {total_candidates} 个",
    )
    if cfg.probe_edges:  # 优选探活由 runner 直连，本地检测模式同样执行
        probed = probe_edge_hosts(combined, cfg.edge_probe_timeout)
        if probed:
            return probed, total_candidates
        log("EDGE POOL", "探活全部失败，回退使用原始合并列表")
    return combined, total_candidates


def get_combined_edge_hosts(cfg: Config, session: requests.Session) -> list[str]:
    active, _ = resolve_edge_hosts(cfg, session)
    return active


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sanitize_remark(text: str) -> str:
    """备注会出现在 nodes.txt 的 `入口#备注$链接` 里，去掉分隔符与换行。"""
    return re.sub(r"[#$\r\n]", "", text).strip() or "节点"


def build_outputs(
    results: list[dict[str, Any]],
    raw_count: int,
    sstp_count: int,
    source: str,
    worker_host: str,
    duration_s: float,
    timed_out: int,
    edge_total: int = 0,
    edge_alive: int = 0,
    worker_requests: int = 0,
    alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    available = [r for r in results if r.get("success")]
    countries: dict[str, dict[str, Any]] = {}
    for node in available:
        # 以 Worker 实测出口国家分组，标注国家与出口不一致时不冒充该国住宅
        exit_code = str((node.get("exit") or {}).get("country_code") or "").upper()
        code = exit_code or (node.get("country_code") or "").upper() or "??"
        name = COUNTRY_ZH.get(code) or node.get("country") or code
        group = countries.setdefault(
            code, {"code": code, "name": name, "count": 0, "residential": 0, "datacenter": 0, "unknown": 0, "nodes": []}
        )
        if group["name"] == code and name:
            group["name"] = name
        group["nodes"].append(node)

    for group in countries.values():
        group["count"] = len(group["nodes"])
        group["residential"] = sum(1 for n in group["nodes"] if n.get("residential") == "residential")
        group["datacenter"] = sum(1 for n in group["nodes"] if n.get("residential") == "datacenter")
        group["unknown"] = group["count"] - group["residential"] - group["datacenter"]
        group["nodes"].sort(
            key=lambda n: (n.get("residential") != "residential", n.get("latency_ms") is None, n.get("latency_ms") or 0)
        )

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results),
        "success": len(available),
        "failed": len(results) - len(available),
        "worker_errors": sum(1 for r in results if r.get("worker_error")),
        "worker_requests": worker_requests,
        "timed_out": timed_out,
        "countries": len(countries),
        "residential_est": sum(1 for n in available if n.get("residential") == "residential"),
        "datacenter_est": sum(1 for n in available if n.get("residential") == "datacenter"),
        "unknown_est": sum(1 for n in available if n.get("residential") == "unknown"),
        "edge_total": edge_total,
        "edge_alive": edge_alive,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "worker_host": worker_host,
        "duration_s": round(duration_s, 1),
        "stats": stats,
        "alerts": alerts or [],
        "countries": countries,
    }


def build_nodes_text(data: dict[str, Any], edge_hosts: list[str], cfg: Config) -> str:
    """生成订阅清单；住宅与低延迟出口分配多条不同主机的活跃优选入口互为备份。"""
    if not edge_hosts:
        raise ConfigError("优选入口池为空，无法生成 nodes.txt")
    lines: list[str] = []
    seen_links: set[str] = set()
    index = 0
    ordered = sorted(
        data["countries"].items(),
        key=lambda kv: (-int(kv[1].get("count") or 0), str(kv[1].get("code") or kv[0])),
    )
    for code, group in ordered:
        name = COUNTRY_ZH.get(code) or group.get("name") or code
        nodes = sorted(
            group["nodes"],
            key=lambda n: (n.get("residential") != "residential", n.get("latency_ms") is None, n.get("latency_ms") or 0),
        )
        residential = [n for n in nodes if n.get("residential") == "residential"]
        others = [n for n in nodes if n.get("residential") != "residential"]
        res_picked = (
            residential
            if cfg.max_residential_per_country == 0
            else residential[: cfg.max_residential_per_country]
        )
        other_picked = (
            others
            if cfg.max_datacenter_per_country == 0
            else others[: cfg.max_datacenter_per_country]
        )
        chosen = res_picked + other_picked
        counters = {"residential": 0, "datacenter": 0, "unknown": 0}
        for node in chosen:
            link = f"sstp://vpn:vpn@{node['host']}:{node['port']}"
            if link in seen_links:
                continue
            seen_links.add(link)
            kind_key = node.get("residential") if node.get("residential") in counters else "unknown"
            counters[kind_key] += 1
            kind = {"residential": "住宅", "datacenter": "机房", "unknown": "未知"}[kind_key]

            latency = node.get("latency_ms")
            is_fast = latency is not None and latency <= cfg.fast_latency_ms
            copies = cfg.edge_per_node if (kind_key == "residential" or is_fast) else 1
            copies = max(1, min(copies, len(edge_hosts)))

            # 优先为同一节点挑选不同优选域名，避免 443/8443 重复绑定到同一个域名上
            used_hosts: set[str] = set()
            picked_entries: list[str] = []
            scanned = 0
            while len(picked_entries) < copies and scanned < len(edge_hosts):
                candidate = edge_hosts[index % len(edge_hosts)]
                index += 1
                scanned += 1
                cand_host, _ = split_host_port(candidate, 443)
                if cand_host not in used_hosts:
                    used_hosts.add(cand_host)
                    picked_entries.append(candidate)

            fallback_scanned = 0
            while len(picked_entries) < copies and fallback_scanned < len(edge_hosts):
                candidate = edge_hosts[index % len(edge_hosts)]
                index += 1
                fallback_scanned += 1
                if candidate not in picked_entries:
                    picked_entries.append(candidate)

            for line_idx, entry in enumerate(picked_entries, start=1):
                suffix = f"-线{line_idx}" if len(picked_entries) > 1 else ""
                remark = sanitize_remark(f"{name}-{kind}-{counters[kind_key]:02d}{suffix}")
                lines.append(f"{entry}#{remark}${link}")
    return "\n".join(lines) + ("\n" if lines else "")


def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    temp_path = f"{path}.tmp-{os.getpid()}"
    with open(temp_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(temp_path, path)


def write_outputs(
    data: dict[str, Any], cfg: Config, edge_hosts: list[str]
) -> tuple[str, str, str, str]:
    os.makedirs(cfg.public_dir, exist_ok=True)
    data_path = os.path.join(cfg.public_dir, "data.json")
    html_path = os.path.join(cfg.public_dir, "index.html")
    nodes_path = os.path.join(cfg.public_dir, "nodes.txt")

    nodes_text = build_nodes_text(data, edge_hosts, cfg)
    data["stats"]["exported_nodes"] = len([line for line in nodes_text.splitlines() if line.strip()])

    atomic_write_text(data_path, json.dumps(data, ensure_ascii=False, separators=(",", ":")))

    if os.path.exists(cfg.template_html):
        with open(cfg.template_html, "r", encoding="utf-8") as handle:
            html = handle.read()
    else:
        html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>VPN Gate SSTP</title></head>"
            "<body><h1>VPN Gate SSTP 节点</h1><pre id='out'>加载中…</pre></body>"
            "<script>fetch('data.json').then(r=>r.json())"
            ".then(d=>out.textContent=JSON.stringify(d.stats,null,2))"
            ".catch(e=>out.textContent='加载失败: '+e)</script></html>"
        )
    atomic_write_text(html_path, html)
    atomic_write_text(nodes_path, nodes_text)
    return data_path, html_path, nodes_path, nodes_text


def write_step_summary(data: dict[str, Any], nodes_count: int, cfg: Config) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    stats = data["stats"]
    worker_reqs = stats.get("worker_requests", 0)
    quota_pct = (worker_reqs / CF_FREE_DAILY_REQUESTS) * 100
    rows = [
        "| 指标 | 数值 |\n| :--- | ---: |\n",
        f"| 原始节点 | {stats['raw_nodes']} |\n",
        f"| SSTP 候选 | {stats['sstp_nodes']} |\n",
        f"| 已检测 | {stats['checked']} |\n",
        f"| 可用出口 | {stats['success']} |\n",
        f"| 失败 | {stats['failed']}（Worker 异常 {stats['worker_errors']}）|\n",
        f"| Worker 请求消耗 | {worker_reqs}（占免费日额 {quota_pct:.2f}%）|\n",
        f"| 国家/地区 | {stats['countries']} |\n",
        f"| 住宅 / 机房 / 未知 | {stats['residential_est']} / {stats['datacenter_est']} / {stats['unknown_est']} |\n",
        f"| 活跃优选入口 | {stats.get('edge_alive', 0)} / {stats.get('edge_total', 0)} |\n",
        f"| 订阅输出行数 | {nodes_count} |\n",
        f"| 用时 | {data['duration_s']}s |\n",
        f"| 数据源 | {data['source']} |\n",
    ]
    top = sorted(data["countries"].values(), key=lambda g: -g["count"])[:5]
    if top:
        rows.append("\n**节点最多的 5 个国家/地区**\n\n| 国家/地区 | 数量 | 住宅 |\n| :--- | ---: | ---: |\n")
        for group in top:
            rows.append(f"| {group['name']}（{group['code']}）| {group['count']} | {group['residential']} |\n")
    rows.append(f"\n订阅地址：`{cfg.nodes_url}`\n")
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write("".join(rows))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def _display_path(path: str) -> str:
    try:
        return os.path.relpath(path, REPO_DIR)
    except ValueError:
        return path


def main() -> None:
    started = time.time()
    try:
        cfg = Config.load()
    except ConfigError as exc:
        die("配置", str(exc))

    # 外部抓取用带重试会话；Worker 检测关闭底层自动重试，严格控制免费额度消耗
    api_session = make_session(pool_size=8, retries=2)
    worker_session = make_session(pool_size=cfg.concurrency, retries=0)

    log("CONFIG", f"检测地址: {cfg.worker_base.rsplit('?', 1)[0]}?sstp=***")
    log(
        "CONFIG",
        f"并发 {cfg.concurrency}, 重试 {cfg.check_retries}, 单节点超时 {cfg.check_timeout}s, "
        f"检测上限 {cfg.max_check_nodes or '不限'}, 优质节点入口倍数 x{cfg.edge_per_node}",
    )

    rows, source = fetch_vpngate(cfg, api_session)
    raw_count = len(rows)
    if raw_count == 0:
        die("VPN GATE", "VPN Gate 返回 0 个原始节点，拒绝生成空结果")

    sstp_nodes = to_sstp_nodes(rows)
    sstp_count = len(sstp_nodes)
    if sstp_count == 0:
        die("VPN GATE", f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点")

    unique_nodes = prioritize(dedupe_nodes(sstp_nodes))
    fresh_keys: set[tuple[str, int]] = set()
    kept_entries: list[dict[str, Any]] = []
    if cfg.pool_file:
        pool_entries = load_pool(cfg.pool_file, cfg.pool_url, api_session)
        fresh_keys = {(n.host, n.port) for n in unique_nodes}
        unique_nodes, kept_entries = merge_pool(unique_nodes, pool_entries, cfg)
        pool_countries = sorted({e["country_code"] for e in kept_entries if e["country_code"]})
        log(
            "POOL",
            f"累积池 {len(kept_entries)} 条 / {len(pool_countries)} 国"
            f"（TTL {cfg.pool_ttl_days:g} 天，每国上限 {cfg.pool_max_per_country}），"
            f"待检测 {len(unique_nodes)} 个（新鲜在前，池内节点同过住宅复验）",
        )
        source = f"{source} + cumulative-pool"
    total_unique = len(unique_nodes)
    if cfg.max_check_nodes > 0 and total_unique > cfg.max_check_nodes:
        unique_nodes = select_nodes(unique_nodes, cfg.max_check_nodes)
        log(
            "VPN GATE",
            f"合并原始节点 {raw_count}, SSTP {sstp_count}, 双重去重后 {total_unique} "
            f"(按国家轮询保底截取 {len(unique_nodes)} 个候选)",
        )
    else:
        log("VPN GATE", f"合并原始节点 {raw_count}, SSTP {sstp_count}, 双重去重后 {total_unique}")

    # Worker 预检 + 本地兜底：节点死活由 Worker 以 HTTP 200 + success=false
    # 返回，非 200 / 网络异常说明检测服务本身不可用（如 2026-12-21
    # Cloudflare 免费额度打满，check 服务全返 404）。预检失败先切
    # runner 本机检测器（local_checker.py，127.0.0.1）继续本轮；
    # 本地也起不来才快速失败，不发布空结果。
    alerts: list[dict[str, Any]] = []
    using_local = _is_loopback_url(cfg.worker_base)
    if unique_nodes and not using_local:
        probe = _check_once(unique_nodes[0], worker_session, cfg.worker_base, cfg.check_timeout)
        if probe.get("worker_error"):
            time.sleep(2)
            probe = _check_once(unique_nodes[0], worker_session, cfg.worker_base, cfg.check_timeout)
        if probe.get("worker_error"):
            worker_host = urlsplit(cfg.worker_base).netloc or "unknown"
            if cfg.local_fallback:
                try:
                    from local_checker import start_local_checker

                    _local_server, local_base = start_local_checker(
                        timeout=max(5.0, cfg.check_timeout - 2)
                    )
                except Exception as exc:  # noqa: BLE001
                    die(
                        "LOCAL CHECKER",
                        f"检测 Worker 不可用（{worker_host} 预检返回 {probe.get('error')}），"
                        f"本地检测器也启动失败（{type(exc).__name__}: {exc}），本次不发布",
                    )
                alerts.append({
                    "level": "warn", "code": "worker_unavailable_fallback_local",
                    "message": f"检测 Worker 不可用（{worker_host} 预检 {probe.get('error')}，疑似 Cloudflare 免费额度耗尽），已切本地检测兜底",
                })
                cfg = replace(cfg, worker_base=local_base, concurrency=max(cfg.concurrency, 32))
                using_local = True
                log(
                    "LOCAL CHECKER",
                    f"检测 Worker 不可用（{worker_host} 预检返回 {probe.get('error')}），"
                    f"已切换 runner 本机检测 {local_base.rsplit('?', 1)[0]}，不消耗 Cloudflare 额度",
                )
            else:
                die(
                    "CLOUDFLARE WORKER",
                    f"检测 Worker 不可用（{worker_host} 预检返回 {probe.get('error')}），"
                    "不是节点问题；本地兜底已关闭（LOCAL_CHECK_FALLBACK=0），本次不发布",
                )

    log("LOCAL CHECKER" if using_local else "CLOUDFLARE WORKER", f"提交检测: {len(unique_nodes)}")

    check_started = time.time()
    results, timed_out = check_all(unique_nodes, worker_session, cfg)
    elapsed = time.time() - check_started

    success = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    worker_errors = [r for r in failed if r.get("worker_error")]
    worker_requests = sum(int(r.get("attempts") or 0) for r in results)
    quota_pct = (worker_requests / CF_FREE_DAILY_REQUESTS) * 100

    if using_local:
        log(
            "LOCAL CHECKER",
            f"成功 {len(success)}, 失败 {len(failed)}（本地检测异常 {len(worker_errors)}）, "
            f"本机检测 {worker_requests} 次（零 Cloudflare 额度）, 用时 {elapsed:.1f}s",
        )
    else:
        log(
            "CLOUDFLARE WORKER",
            f"成功 {len(success)}, 失败 {len(failed)}（Worker 异常 {len(worker_errors)}）, "
            f"实际消耗 Worker 请求 {worker_requests} 次（占免费日额 {quota_pct:.2f}%）, 用时 {elapsed:.1f}s",
        )

    if unique_nodes and not success and len(worker_errors) == len(unique_nodes):
        sample = worker_errors[0].get("error") if worker_errors else "unknown"
        die(
            "LOCAL CHECKER" if using_local else "CLOUDFLARE WORKER",
            f"检测服务全部请求异常（样本错误: {sample}），本次不发布（保留上一次产物）",
        )

    if unique_nodes and not success:
        die("RESULT", "所有节点检测失败，本次不发布（保留上一次产物）")

    ratio = len(success) / len(unique_nodes) if unique_nodes else 0.0
    if cfg.min_success_ratio > 0 and ratio < cfg.min_success_ratio:
        die(
            "RESULT",
            f"成功率 {ratio:.1%} 低于阈值 {cfg.min_success_ratio:.1%}，"
            "本次不发布（保留上一次产物）；确认无误可调低 MIN_SUCCESS_RATIO",
        )

    if cfg.pool_file:
        kept_entries = update_pool_after_check(kept_entries, results, fresh_keys)
        save_pool(cfg.pool_file, kept_entries)
        log("POOL", f"保活换血后累积池 {len(kept_entries)} 条（连续失败 2 轮、从没成功失败 1 次的池内死节点已淘汰）")

    if worker_errors and len(worker_errors) > len(unique_nodes) * 0.2:
        alerts.append({
            "level": "warn", "code": "worker_error_rate_high",
            "message": f"检测异常 {len(worker_errors)}/{len(unique_nodes)} 超 20%，样本: {worker_errors[0].get('error')}",
        })
    if ratio < 0.15:
        alerts.append({
            "level": "warn", "code": "success_ratio_low",
            "message": f"节点成功率仅 {ratio:.1%}（{len(success)}/{len(unique_nodes)}），住宅供给可能不足",
        })
    edge_hosts, edge_total = resolve_edge_hosts(cfg, api_session)
    edge_alive = len(edge_hosts)

    worker_host = urlsplit(cfg.worker_base).netloc or "unknown"
    data = build_outputs(
        results=results,
        raw_count=raw_count,
        sstp_count=sstp_count,
        source=source,
        worker_host=worker_host,
        duration_s=time.time() - started,
        timed_out=timed_out,
        edge_total=edge_total,
        edge_alive=edge_alive,
        worker_requests=worker_requests,
        alerts=alerts,
    )

    data_path, html_path, nodes_path, nodes_text = write_outputs(data, cfg, edge_hosts)
    nodes_count = len([line for line in nodes_text.splitlines() if line.strip()])
    log("RESULT", f"可用出口 {data['stats']['success']}, 国家/地区 {data['stats']['countries']}, nodes.txt {nodes_count} 行")
    log("WEBSITE", f"生成 {_display_path(data_path)}")
    log("WEBSITE", f"生成 {_display_path(html_path)}")
    log("WEBSITE", f"生成 {_display_path(nodes_path)}")
    log("USAGE", f"把 {cfg.nodes_url} 填入 edgetunnel 后台「自定义优选 IP」")
    write_step_summary(data, nodes_count, cfg)
    log("WEBSITE", "完成（GitHub Pages 部署由 workflow 执行）")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        die("INTERRUPT", "已被中断")
    except Exception as exc:  # noqa: BLE001
        die("FATAL", f"程序异常: {type(exc).__name__}: {exc}")
