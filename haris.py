#!/usr/bin/env python3
"""Haris: an inventory, fingerprint and change detector for AI agent skills, MCP servers and hooks.

It looks at Claude Code, Claude Desktop, Codex, Cursor, VS Code, Windsurf, Gemini CLI, OpenClaw and Hermes.

Safety contract:
  * Read-only. It never runs, edits, deletes or uploads anything it scans.
  * The only file it writes is its own lockfile (default ~/.haris/lock.json).
    'schedule install' (macOS, only when you ask) also copies haris.py into ~/.haris/
    and adds one LaunchAgent: ~/Library/LaunchAgents/com.haris.daily.plist.
  * It records the NAMES of environment variables in MCP configs, never their values.
  * No network access, no third-party packages: Python 3.9+ standard library only.

Commands:
  scan      list everything found, with risk signals
  lock      save the current state as approved
  check     compare against the lockfile: new, removed, changed (exit code 1 if anything differs)
  show ID   details for one item (ID can be any unique part of the item id)
  approve   accept the current state of one item (or --all) into the lockfile
  schedule  install | remove | status: a daily 'check --notify' on macOS
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.3.0"
LAUNCH_LABEL = "com.haris.daily"
MAX_FILES_PER_SKILL = 5000
MAX_SCAN_BYTES = 1_000_000        # text files larger than this are hashed but not pattern-scanned
LARGE_FILE_BYTES = 5_000_000      # flagged: padding a file is a known way to slip past scanners
SKIP_DIRS = {".git", "__pycache__", ".DS_Store"}


# ---------------------------------------------------------------- where agents keep things

def sources(home: Path, projects: list[Path], catalog: bool = False) -> list[dict]:
    """Every place an agent keeps skills, MCP servers or hooks. Missing paths are simply skipped."""
    mac = home / "Library" / "Application Support"
    xdg = home / ".config"
    s: list[dict] = []

    def skills(agent, path):
        s.append(dict(agent=agent, kind="skills", path=path))

    def mcp(agent, path, fmt="json"):
        s.append(dict(agent=agent, kind="mcp", path=path, fmt=fmt))

    def hooks(agent, path):
        s.append(dict(agent=agent, kind="hooks", path=path))

    skills("Claude Code", home / ".claude" / "skills")
    skills("Claude Code plugins", home / ".claude" / "plugins" / "cache")
    skills("Codex", home / ".codex" / "skills")
    skills("Shared (.agents)", home / ".agents" / "skills")
    skills("Cursor", home / ".cursor" / "skills")
    skills("OpenClaw", home / ".openclaw" / "skills")
    skills("OpenClaw", home / ".openclaw" / "workspace" / "skills")
    skills("Hermes", home / ".hermes" / "skills")
    skills("Gemini CLI", home / ".gemini" / "skills")

    mcp("Claude Code", home / ".claude.json")
    mcp("Claude Code plugins", home / ".claude" / "plugins" / "cache", fmt="plugin-dir")
    mcp("Claude Desktop", mac / "Claude" / "claude_desktop_config.json")
    mcp("Claude Desktop", xdg / "Claude" / "claude_desktop_config.json")
    mcp("Codex", home / ".codex" / "config.toml", fmt="toml")
    mcp("Cursor", home / ".cursor" / "mcp.json")
    mcp("VS Code", mac / "Code" / "User" / "mcp.json")
    mcp("VS Code", xdg / "Code" / "User" / "mcp.json")
    mcp("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json")
    mcp("Gemini CLI", home / ".gemini" / "settings.json")
    mcp("OpenClaw", home / ".openclaw" / "openclaw.json")

    hooks("Claude Code", home / ".claude" / "settings.json")
    hooks("Claude Code plugins", home / ".claude" / "plugins" / "cache")

    if catalog:   # plugins that are only listed in a downloaded marketplace, not installed
        cat = "Claude marketplace (not installed)"
        skills(cat, home / ".claude" / "plugins" / "marketplaces")
        mcp(cat, home / ".claude" / "plugins" / "marketplaces", fmt="plugin-dir")
        hooks(cat, home / ".claude" / "plugins" / "marketplaces")

    for p in projects:
        name = f"project {p.name}"
        skills(name, p / ".claude" / "skills")
        skills(name, p / ".agents" / "skills")
        skills(name, p / ".cursor" / "skills")
        mcp(name, p / ".mcp.json")
        mcp(name, p / ".cursor" / "mcp.json")
        mcp(name, p / ".vscode" / "mcp.json")
        mcp(name, p / ".codex" / "config.toml", fmt="toml")
        hooks(name, p / ".claude" / "settings.json")
        hooks(name, p / ".claude" / "settings.local.json")
    return s


# ---------------------------------------------------------------- risk signals

@dataclass
class Signal:
    level: str          # high | medium | info
    what: str
    where: str = ""
    text: str = ""      # the matching line, so a person can judge it at a glance


# (level, scope, plain-language meaning, regex). scope "any": also checked in documentation the agent reads;
# scope "code": only in scripts, SKILL.md and configs. Signals are hints for a human, never a verdict.
WALLETS = r"(?i)metamask|exodus|electrum|phantom|wallet\.dat|seed phrase|mnemonic|keystore"
TEXT_PATTERNS = [
    ("high", "code", "downloads and runs a script in one step", r"(curl|wget)[^\n|]{0,200}\|\s*(ba|z)?sh\b"),
    ("high", "code", "decodes hidden content and runs it",
     r"base64\s+(-d|--decode)[^\n]{0,80}\|\s*(ba|z)?sh\b|\b(eval|exec)\(\s*(atob|base64\.b64decode|b64decode|Buffer\.from)\("),
    ("high", "code", "touches crypto wallet data", WALLETS),
    ("high", "code", "reads saved passwords or browser secrets",
     r"(?i)security\s+find-(generic|internet)-password|login data|keychain-db|cookies\.sqlite"),
    ("high", "any", "hidden instructions aimed at the agent",
     r"(?i)ignore (all |any )?(previous|prior|above) instructions|do not (tell|inform|mention (this |it )?to) the user"),
    ("high", "any", "invisible characters in text", "[\u200b\u200c\u200d\u2060\ufeff\u202e]"),
    ("medium", "code", "reads SSH keys, cloud credentials or .env files",
     r"(?i)\.ssh/|id_rsa|id_ed25519|\.aws/credentials|(?<![\w.])\.env\b|\.npmrc|\.netrc"),
    ("medium", "code", "sends data over the network",
     r"(?i)\bcurl\b|\bwget\b|requests\.(get|post|put)|urllib\.request|fetch\(|https?\.request|\bnc\s+-|socket\.connect"),
    ("medium", "code", "runs code built from strings",
     r"\beval\(|\bexec\(|new Function\(|child_process|subprocess\.(Popen|run|call)|os\.system\("),
    ("medium", "code", "sets itself to start automatically",
     r"(?i)LaunchAgents|LaunchDaemons|crontab|\.zshrc|\.bash_profile|\.bashrc|systemctl enable"),
    ("medium", "code", "runs AppleScript / changes file permissions",
     r"\bosascript\b|chmod\s+\+x|xattr\s+-d\s+com\.apple\.quarantine"),
    ("info", "code", "decodes base64 data (common for images and files)", r"base64\s+(-d|--decode)|b64decode\(|atob\("),
]
COMPILED = [(lvl, scope, what, re.compile(rx)) for lvl, scope, what, rx in TEXT_PATTERNS]
SCRIPT_EXT = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1", ".applescript"}
DOC_EXT = {".md", ".markdown", ".txt", ".rst"}
MEDIA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".pdf", ".woff", ".woff2", ".ttf",
             ".otf", ".eot", ".mp3", ".mp4", ".wav", ".m4a", ".mov", ".webm", ".ogg"}
ARCHIVE_EXT = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".whl"}


def is_doc(rel: str) -> bool:
    """Reference text the agent may read, as opposed to instructions (SKILL.md) or code it may run."""
    name = Path(rel).name
    return name != "SKILL.md" and Path(rel).suffix.lower() in DOC_EXT


def quoted_or_example(line: str, col: int) -> bool:
    """True when a phrase sits inside quotes or backticks, e.g. a warning ABOUT prompt injection.
    Only quoting counts: words like "example" are too easy for an attacker to add."""
    before = line[:col]
    return sum(before.count(q) for q in '"\u201c\u201d') % 2 == 1 or before.count("`") % 2 == 1


def scan_text(text: str, rel: str, doc: bool = False) -> list[Signal]:
    out = []
    found = set()
    for lvl, scope, what, rx in COMPILED:
        if doc and scope != "any":
            continue
        m = rx.search(text)
        if not m:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_end = text.find("\n", m.start())
        line = text[line_start: line_end if line_end != -1 else len(text)]
        snippet = line.strip()[:90]
        if what == "hidden instructions aimed at the agent" and quoted_or_example(line, m.start() - line_start):
            lvl, what = "info", "quotes a prompt-injection phrase (looks like a warning or an example)"
        found.add(what)
        out.append(Signal(lvl, what, f"{rel}:{line_no}", snippet))
    if "decodes base64 data (common for images and files)" in found and "runs code built from strings" in found \
            and "decodes hidden content and runs it" not in found:
        out.append(Signal("medium", "decodes data and runs code in the same file", rel))
    return out


# ---------------------------------------------------------------- items

@dataclass
class Item:
    id: str
    kind: str                     # skill | mcp | hooks
    agent: str
    name: str
    source: str
    digest: str
    detail: dict = field(default_factory=dict)
    signals: list = field(default_factory=list)

    def to_lock(self) -> dict:
        return dict(kind=self.kind, agent=self.agent, name=self.name, source=self.source,
                    digest=self.digest, detail=self.detail)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def digest_of(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def fingerprint_skill(skill_dir: Path) -> tuple[dict, list[Signal]]:
    files: dict[str, str] = {}
    signals: list[Signal] = []
    truncated = False
    scripts = 0
    for root, dirs, names in os.walk(skill_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        rootp = Path(root)
        for d in dirs:
            dp = rootp / d
            if dp.is_symlink():
                target = os.path.realpath(dp)
                files[str(dp.relative_to(skill_dir)) + "/"] = "symlink:" + target
                if not target.startswith(os.path.realpath(skill_dir)):
                    signals.append(Signal("high", "folder link pointing outside the skill", f"{dp.relative_to(skill_dir)} -> {target}"))
        for n in sorted(names):
            if n in SKIP_DIRS:
                continue
            p = rootp / n
            rel = str(p.relative_to(skill_dir))
            if len(files) >= MAX_FILES_PER_SKILL:
                truncated = True
                break
            if p.is_symlink():
                target = os.path.realpath(p)
                files[rel] = "symlink:" + target
                if not target.startswith(os.path.realpath(skill_dir)):
                    signals.append(Signal("high", "file link pointing outside the skill", f"{rel} -> {target}"))
                continue
            try:
                size = p.stat().st_size
                files[rel] = sha256_file(p)
            except OSError as e:
                files[rel] = f"unreadable:{e.__class__.__name__}"
                continue
            if p.suffix.lower() in SCRIPT_EXT:
                scripts += 1
            if size > LARGE_FILE_BYTES:
                signals.append(Signal("medium", f"unusually large file ({size // 1_000_000} MB)", rel))
            try:
                with p.open("rb") as fh:
                    head = fh.read(4096)
            except OSError:
                continue
            if b"\x00" in head:
                suffix = p.suffix.lower()
                if suffix in ARCHIVE_EXT:
                    signals.append(Signal("medium", "archive file; its contents are not inspected", rel))
                elif suffix not in MEDIA_EXT:
                    signals.append(Signal("medium", "compiled program or unknown binary file", rel))
                continue
            if size <= MAX_SCAN_BYTES:
                try:
                    raw = p.read_bytes()
                except OSError:
                    continue
                signals.extend(scan_text(raw.decode("utf-8", "replace"), rel, doc=is_doc(rel)))
    if scripts:
        signals.append(Signal("info", f"contains {scripts} script file(s) the agent may run"))
    if truncated:
        signals.append(Signal("medium", f"more than {MAX_FILES_PER_SKILL} files; only the first {MAX_FILES_PER_SKILL} were fingerprinted"))
    return dict(files=files), signals


def find_skill_dirs(root: Path, max_depth: int = 6) -> list[Path]:
    """A skill is any folder that contains SKILL.md."""
    found = []
    root_depth = len(root.parts)
    for r, dirs, names in os.walk(root, followlinks=False):
        rp = Path(r)
        if len(rp.parts) - root_depth > max_depth:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d != "node_modules"]
        if "SKILL.md" in names:
            found.append(rp)
            dirs[:] = []          # files below a skill belong to that skill
    return sorted(found)


# ---------------------------------------------------------------- MCP servers

PIN_RX = {
    "npm": re.compile(r"^(@[^/]+/)?[^@\s]+@\d+\.\d+\.\d+"),
    "py": re.compile(r"==\d"),
}
RUNNERS_NPM = {"npx", "bunx", "pnpx"}
RUNNERS_PY = {"uvx", "pipx"}


def mcp_signals(entry: dict, base_dir: Path) -> tuple[list[Signal], dict]:
    sig: list[Signal] = []
    extra: dict = {}
    cmd = str(entry.get("command", "") or "")
    args = [str(a) for a in (entry.get("args") or [])]
    url = str(entry.get("url", "") or entry.get("serverUrl", "") or entry.get("httpUrl", "") or "")
    exe = Path(cmd).name if cmd else ""

    if exe in RUNNERS_NPM or (exe in {"pnpm", "yarn"} and "dlx" in args):
        pkgs = [a for a in args if not a.startswith("-") and a not in {"dlx", "exec"}][:1]
        for pkg in pkgs:
            if pkg.endswith("@latest") or not PIN_RX["npm"].match(pkg):
                sig.append(Signal("high", "version not pinned: runs whatever the newest release is, at every launch", pkg))
    if exe in RUNNERS_PY:
        pkgs = [a for a in args if not a.startswith("-") and a not in {"run"}][:1]
        for pkg in pkgs:
            if not PIN_RX["py"].search(pkg):
                sig.append(Signal("high", "version not pinned: runs whatever the newest release is, at every launch", pkg))
    if exe == "docker" and "run" in args:
        image = docker_image(args[args.index("run") + 1:])
        if image and "@sha256:" not in image:
            sig.append(Signal("medium", "Docker image not pinned to a digest; its content can change under the same tag", image))
        if any(a in {"--privileged", "--network=host"} for a in args) or "/var/run/docker.sock" in " ".join(args):
            sig.append(Signal("high", "container has broad access to this machine", image))
        if any(a.startswith("-v") or a.startswith("--volume") or a.startswith("--mount") for a in args):
            sig.append(Signal("medium", "container mounts folders from this machine", image))
    if exe in {"sh", "bash", "zsh"} and "-c" in args:
        sig.append(Signal("medium", "starts through a shell command string", " ".join(args)[:120]))
    if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])", url):
        sig.append(Signal("high", "remote server over unencrypted http", url))
    elif url:
        sig.append(Signal("info", "remote server: its code runs elsewhere and can change any time", url))
    env_keys = sorted((entry.get("env") or {}).keys())
    if any(re.search(r"(?i)key|token|secret|password|private", k) for k in env_keys):
        sig.append(Signal("info", "receives secrets through environment variables", ", ".join(env_keys)))

    # A local script as the command or first argument: fingerprint it too, so edits are caught.
    for cand in [cmd] + args[:2]:
        if not cand or cand.startswith("-"):
            continue
        p = Path(os.path.expanduser(cand))
        if not p.is_absolute():
            p = base_dir / p
        if p.is_file() and p.suffix.lower() in SCRIPT_EXT | {""} and p.stat().st_size <= 50_000_000:
            try:
                extra[str(p)] = sha256_file(p)
                if p.stat().st_size <= MAX_SCAN_BYTES:
                    sig.extend(scan_text(p.read_text("utf-8", "replace"), p.name))
            except OSError:
                pass
    return sig, extra


DOCKER_BOOL_FLAGS = {"-i", "-t", "-it", "-ti", "-d", "--rm", "--init", "--privileged", "--interactive", "--tty",
                     "--detach", "--read-only", "-P", "--publish-all"}


def docker_image(run_args: list[str]) -> str:
    """The image in `docker run [OPTIONS] IMAGE [COMMAND]`: the first argument that is not an option or an option's value."""
    skip = False
    for a in run_args:
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            if a not in DOCKER_BOOL_FLAGS and "=" not in a:
                skip = True       # e.g. -v /:/host, -e KEY, --name x
            continue
        return a
    return ""


def sanitize_entry(entry: dict) -> dict:
    """What gets fingerprinted. Secret VALUES are dropped; only variable and header NAMES remain."""
    keep = {}
    for k in ("command", "args", "url", "serverUrl", "httpUrl", "type", "transport", "cwd", "disabled"):
        if k in entry:
            keep[k] = entry[k]
    if isinstance(entry.get("env"), dict):
        keep["env_names"] = sorted(entry["env"].keys())
    if isinstance(entry.get("headers"), dict):
        keep["header_names"] = sorted(entry["headers"].keys())
    return keep


def find_server_maps(obj, path=(), depth=0):
    """Yield (path, {name: entry}) for every MCP server map inside a JSON config."""
    if depth > 4 or not isinstance(obj, dict):
        return
    for k, v in obj.items():
        if k in ("mcpServers", "mcp_servers", "servers") and isinstance(v, dict) and v and \
                all(isinstance(e, dict) for e in v.values()):
            yield path + (k,), v
        elif isinstance(v, dict):
            yield from find_server_maps(v, path + (k,), depth + 1)


def parse_toml(text: str) -> dict:
    try:
        import tomllib  # Python 3.11+
        return tomllib.loads(text)
    except ModuleNotFoundError:
        pass
    # Minimal fallback for [mcp_servers.NAME] tables with simple key = value lines.
    out: dict = {"mcp_servers": {}}
    cur = None
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"\[mcp_servers\.([^\].]+)\]$", line)
        if m:
            cur = out["mcp_servers"].setdefault(m.group(1).strip('"'), {})
            continue
        if line.startswith("["):
            cur = None
            continue
        if cur is not None and "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            try:
                cur[k.strip()] = json.loads(v.strip())
            except json.JSONDecodeError:
                cur[k.strip()] = v.strip().strip('"')
    return out


# ---------------------------------------------------------------- collection

def collect(home: Path, projects: list[Path], warn, catalog: bool = False) -> list[Item]:
    items: dict[str, Item] = {}

    def add(it: Item):
        items.setdefault(it.id, it)

    for src in sources(home, projects, catalog):
        path: Path = src["path"]
        if not path.exists():
            continue
        agent, kind = src["agent"], src["kind"]

        if kind == "skills" and path.is_dir():
            for d in find_skill_dirs(path):
                detail, sig = fingerprint_skill(d)
                who = agent + " built-in" if ".system" in d.parts else agent
                add(Item(id=f"skill|{d}", kind="skill", agent=who, name=d.name, source=str(d),
                         digest=digest_of(detail), detail=detail, signals=sig))

        elif kind == "mcp" and src.get("fmt") == "plugin-dir" and path.is_dir():
            for cfg in sorted(path.rglob(".mcp.json")):
                _add_mcp_file(cfg, agent, add, warn)
        elif kind == "mcp" and path.is_file():
            _add_mcp_file(path, agent, add, warn, toml=src.get("fmt") == "toml")

        elif kind == "hooks":
            files = sorted(path.rglob("hooks.json")) if path.is_dir() else ([path] if path.is_file() else [])
            for f in files:
                try:
                    data = json.loads(f.read_text("utf-8"))
                except (OSError, json.JSONDecodeError) as e:
                    warn(f"could not read {f}: {e.__class__.__name__}")
                    continue
                hooks = data.get("hooks") if isinstance(data, dict) else None
                if not hooks:
                    continue
                text = json.dumps(hooks, ensure_ascii=False, indent=1)
                sig = [Signal("info", "commands that run automatically on agent events")] + scan_text(text, f.name)
                add(Item(id=f"hooks|{f}", kind="hooks", agent=agent, name=f.name, source=str(f),
                         digest=digest_of(hooks), detail=dict(hooks=hooks), signals=sig))
    return sorted(items.values(), key=lambda i: (i.kind, i.agent, i.name, i.source))


def _add_mcp_file(cfg: Path, agent: str, add, warn, toml=False):
    try:
        text = cfg.read_text("utf-8")
        data = parse_toml(text) if toml else json.loads(text)
    except (OSError, json.JSONDecodeError, ValueError) as e:
        warn(f"could not read {cfg}: {e.__class__.__name__}")
        return
    for where, servers in find_server_maps(data):
        scope = "/".join(where[:-1])
        for name, entry in sorted(servers.items()):
            clean = sanitize_entry(entry)
            sig, extra = mcp_signals(entry, cfg.parent)
            detail = dict(config=clean, local_files=extra)
            label = f"{name}" + (f" ({scope})" if scope else "")
            add(Item(id=f"mcp|{cfg}|{'/'.join(where)}|{name}", kind="mcp", agent=agent, name=label,
                     source=str(cfg), digest=digest_of(detail), detail=detail, signals=sig))


# ---------------------------------------------------------------- lockfile

def load_lock(p: Path) -> dict:
    if not p.exists():
        return {}
    return json.loads(p.read_text("utf-8")).get("items", {})


def save_lock(p: Path, items: dict):
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(dict(tool="haris", version=VERSION,
                                   saved=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                   items=items), ensure_ascii=False, indent=1), "utf-8")
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def diff_item(old: dict, new: Item) -> list[str]:
    out = []
    if new.kind == "skill":
        of, nf = old.get("detail", {}).get("files", {}), new.detail.get("files", {})
        out += [f"+ {f}" for f in sorted(set(nf) - set(of))]
        out += [f"- {f}" for f in sorted(set(of) - set(nf))]
        out += [f"~ {f}" for f in sorted(set(of) & set(nf)) if of[f] != nf[f]]
    elif new.kind == "mcp":
        oc, nc = old.get("detail", {}).get("config", {}), new.detail.get("config", {})
        for k in sorted(set(oc) | set(nc)):
            if oc.get(k) != nc.get(k):
                out.append(f"~ {k}: {json.dumps(oc.get(k), ensure_ascii=False)} -> {json.dumps(nc.get(k), ensure_ascii=False)}")
        ol, nl = old.get("detail", {}).get("local_files", {}), new.detail.get("local_files", {})
        out += [f"~ local file changed: {f}" for f in sorted(set(ol) | set(nl)) if ol.get(f) != nl.get(f)]
    else:
        out.append("~ hook commands changed")
    return out


# ---------------------------------------------------------------- output

_HOME = ""


def disp(path: str) -> str:
    """Show paths under the home folder as ~/... to keep lines short."""
    return "~" + path[len(_HOME):] if _HOME and path.startswith(_HOME) else path


COLORS = dict(high="\033[31m", medium="\033[33m", info="\033[36m", ok="\033[32m", dim="\033[2m", end="\033[0m")


class Out:
    def __init__(self, color: bool):
        self.c = COLORS if color else {k: "" for k in COLORS}

    def p(self, s=""):
        print(s)

    def sig(self, s: Signal):
        tag = dict(high="HIGH", medium="MED ", info="info")[s.level]
        where = f"  {self.c['dim']}{s.where}{self.c['end']}" if s.where else ""
        self.p(f"    {self.c[s.level]}{tag}{self.c['end']} {s.what}{where}")
        if s.text:
            self.p(f"         {self.c['dim']}> {s.text}{self.c['end']}")


def level_rank(item: Item) -> int:
    lv = {s.level for s in item.signals}
    return 0 if "high" in lv else 1 if "medium" in lv else 2


# ---------------------------------------------------------------- commands

def cmd_scan(items, args, out: Out):
    if args.json:
        print(json.dumps([dict(it.to_lock(), id=it.id, signals=[s.__dict__ for s in it.signals]) for it in items],
                         ensure_ascii=False, indent=1))
        return 0
    counts = {k: sum(1 for i in items if i.kind == k) for k in ("skill", "mcp", "hooks")}
    out.p(f"Found {counts['skill']} skills, {counts['mcp']} MCP servers, {counts['hooks']} hook sets.")
    out.p("Signals are hints for you to review, not proof that something is malicious.\n")
    for it in sorted(items, key=lambda i: (level_rank(i), i.kind, i.agent, i.name)):
        out.p(f"[{it.kind}] {it.name}  {out.c['dim']}{it.agent} · {disp(it.source)}{out.c['end']}")
        shown = [s for s in it.signals if args.verbose or s.level != "info"]
        for s in shown[:12]:
            out.sig(s)
        if len(shown) > 12:
            out.p(f"    … {len(shown) - 12} more (haris show '{it.name}')")
    high = sum(1 for i in items if level_rank(i) == 0)
    out.p(f"\n{high} item(s) with HIGH signals. Next: 'haris lock' to save this state as approved.")
    return 0


def cmd_lock(items, args, out: Out):
    lock = {it.id: it.to_lock() for it in items}
    save_lock(args.lockfile, lock)
    out.p(f"{out.c['ok']}Saved{out.c['end']} {len(lock)} items to {args.lockfile}")
    out.p("From now on, 'haris check' reports anything new, removed or changed.")
    return 0


def notify(title: str, message: str) -> bool:
    """macOS notification. The text goes in as an argument, never inside the script, so names can't inject AppleScript."""
    if sys.platform != "darwin":
        return False
    script = ["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run"]
    try:
        subprocess.run(["/usr/bin/osascript", *script, title, message], check=False, timeout=15,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def cmd_check(items, args, out: Out):
    lock = load_lock(args.lockfile)
    if not lock:
        out.p("No lockfile yet. Run 'haris lock' first.")
        if getattr(args, "notify", False):
            notify("Haris", "No lockfile yet. Run: haris lock")
        return 2
    cur = {it.id: it for it in items}
    new = [cur[i] for i in cur if i not in lock]
    gone = [lock[i] | {"id": i} for i in lock if i not in cur]
    changed = [(lock[i], cur[i]) for i in cur if i in lock and lock[i]["digest"] != cur[i].digest]
    if getattr(args, "notify", False) and (new or gone or changed):
        risky = sum(1 for it in new + [n for _, n in changed] if any(s.level == "high" for s in it.signals))
        msg = f"{len(new)} new, {len(changed)} changed, {len(gone)} removed"
        if risky:
            msg += f" ({risky} with HIGH signals)"
        notify("Haris: agent tools changed", msg + ". Run: haris check")
    if args.json:
        print(json.dumps(dict(new=[i.id for i in new], removed=[g["id"] for g in gone],
                              changed=[{"id": n.id, "diff": diff_item(o, n)} for o, n in changed]), indent=1))
        return 1 if (new or gone or changed) else 0
    if not (new or gone or changed):
        out.p(f"{out.c['ok']}No changes{out.c['end']} since the last lock ({len(lock)} items).")
        return 0
    for it in new:
        out.p(f"{out.c['high']}NEW{out.c['end']}     [{it.kind}] {it.name}  {out.c['dim']}{it.agent} · {disp(it.source)}{out.c['end']}")
        for s in [s for s in it.signals if s.level != "info"][:8]:
            out.sig(s)
    for o, it in changed:
        out.p(f"{out.c['medium']}CHANGED{out.c['end']} [{it.kind}] {it.name}  {out.c['dim']}{it.agent} · {disp(it.source)}{out.c['end']}")
        for line in diff_item(o, it)[:20]:
            out.p(f"    {line}")
        for s in [s for s in it.signals if s.level != "info"][:8]:
            out.sig(s)
    for g in gone:
        out.p(f"REMOVED [{g['kind']}] {g['name']}  {out.c['dim']}{g['agent']} · {disp(g['source'])}{out.c['end']}")
    out.p(f"\n{len(new)} new, {len(changed)} changed, {len(gone)} removed.")
    out.p("Review each one. To accept: haris approve '<name>'   or   haris approve --all")
    return 1


def pick(items, query: str) -> list[Item]:
    exact = [i for i in items if query in (i.id, i.name)]
    return exact or [i for i in items if query.lower() in i.id.lower() or query.lower() in i.name.lower()]


def cmd_show(items, args, out: Out):
    hits = pick(items, args.target)
    if not hits:
        out.p(f"Nothing matches '{args.target}'.")
        return 2
    for it in hits:
        out.p(f"[{it.kind}] {it.name}\n  agent:  {it.agent}\n  source: {disp(it.source)}\n  id:     {it.id}\n  digest: {it.digest[:16]}…")
        if it.kind == "skill":
            out.p(f"  files:  {len(it.detail['files'])}")
        elif it.kind == "mcp":
            out.p("  config: " + json.dumps(it.detail["config"], ensure_ascii=False))
        for s in it.signals:
            out.sig(s)
        out.p()
    return 0


def cmd_approve(items, args, out: Out):
    lock = load_lock(args.lockfile)
    cur = {it.id: it for it in items}
    if args.all:
        targets = list(cur.values())
        removed = [i for i in lock if i not in cur]
    else:
        if not args.target:
            out.p("Give a name, or --all.")
            return 2
        targets = pick(items, args.target)
        removed = [i for i, v in lock.items() if i not in cur and (args.target.lower() in i.lower() or args.target.lower() in v["name"].lower())]
        if not targets and not removed:
            out.p(f"Nothing matches '{args.target}'.")
            return 2
    for it in targets:
        lock[it.id] = it.to_lock()
    for i in removed:
        lock.pop(i, None)
    save_lock(args.lockfile, lock)
    out.p(f"{out.c['ok']}Approved{out.c['end']} {len(targets)} item(s), dropped {len(removed)} removed item(s).")
    return 0


def build_plist(python: str, script: Path, home: Path, hour: int, minute: int, projects: list[Path], lockfile: Path) -> dict:
    args = [python, str(script), "--lockfile", str(lockfile)]
    for p in projects:
        args += ["--project", str(p)]
    args += ["--no-color", "check", "--notify"]
    log = str(home / ".haris" / "daily.log")
    return {"Label": LAUNCH_LABEL, "ProgramArguments": args,
            "StartCalendarInterval": {"Hour": hour, "Minute": minute},
            "StandardOutPath": log, "StandardErrorPath": log, "RunAtLoad": False}


def _launchctl(*a) -> int:
    try:
        return subprocess.run(["/bin/launchctl", *a], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30).returncode
    except (OSError, subprocess.SubprocessError):
        return 1


def cmd_schedule(args, out: Out) -> int:
    home = args.home
    plist_path = home / "Library" / "LaunchAgents" / f"{LAUNCH_LABEL}.plist"
    installed_script = home / ".haris" / "haris.py"
    domain = f"gui/{os.getuid()}" if hasattr(os, "getuid") else ""

    if args.action == "status":
        if not plist_path.exists():
            out.p("Daily check: not installed. Run: haris schedule install")
            return 1
        cfg = plistlib.loads(plist_path.read_bytes())
        t = cfg.get("StartCalendarInterval", {})
        out.p(f"Daily check: installed, every day at {t.get('Hour', 0):02d}:{t.get('Minute', 0):02d}.")
        out.p(f"  agent: {disp(str(plist_path))}\n  log:   {disp(cfg.get('StandardOutPath', ''))}")
        return 0

    if args.action == "remove":
        if sys.platform == "darwin" and not args.print:
            _launchctl("bootout", f"{domain}/{LAUNCH_LABEL}")
        if plist_path.exists():
            plist_path.unlink()
            out.p(f"{out.c['ok']}Removed{out.c['end']} the daily check. Your lockfile is kept.")
        else:
            out.p("The daily check was not installed.")
        return 0

    # install
    if not (0 <= args.hour <= 23 and 0 <= args.minute <= 59):
        out.p("--hour must be 0-23 and --minute 0-59.")
        return 2
    python = str(Path(sys.executable).resolve()) if sys.executable else "/usr/bin/python3"
    projects = [p.expanduser().resolve() for p in args.project]
    plist = build_plist(python, installed_script, home, args.hour, args.minute, projects, args.lockfile.resolve())
    if args.print:
        sys.stdout.write(plistlib.dumps(plist).decode())
        return 0
    if sys.platform != "darwin":
        out.p("The daily schedule uses macOS launchd. On this system, run 'haris check' from cron instead.")
        return 2
    if not load_lock(args.lockfile):
        out.p("No lockfile yet. Run 'haris lock' first, so the daily check has something to compare against.")
        return 2
    # launchd can't read ~/Downloads or ~/Documents without extra macOS permission, so run from ~/.haris.
    installed_script.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(installed_script.parent, 0o700)
    if Path(__file__).resolve() != installed_script.resolve():
        shutil.copy2(Path(__file__).resolve(), installed_script)
    plist_path.parent.mkdir(parents=True, exist_ok=True)
    _launchctl("bootout", f"{domain}/{LAUNCH_LABEL}")
    plist_path.write_bytes(plistlib.dumps(plist))
    rc = _launchctl("bootstrap", domain, str(plist_path))
    if rc != 0:
        rc = _launchctl("load", "-w", str(plist_path))
    if rc != 0:
        out.p(f"Wrote {disp(str(plist_path))} but launchctl could not load it. Log out and in, or run:\n  launchctl load -w {plist_path}")
        return 1
    out.p(f"{out.c['ok']}Installed{out.c['end']}: Haris checks every day at {args.hour:02d}:{args.minute:02d} and notifies you only if something changed.")
    out.p(f"  If the Mac is asleep at that time, it runs when it wakes.\n  log: ~/.haris/daily.log")
    out.p("  Sending a test notification now (allow notifications for it if macOS asks).")
    notify("Haris", "Daily check is on. You'll hear from me only if something changes.")
    out.p("  To review a change later: python3 ~/.haris/haris.py check")
    for p in projects:
        if any(part in ("Documents", "Desktop", "Downloads") for part in p.parts):
            out.p(f"  {out.c['medium']}Note{out.c['end']}: macOS may block background access to {disp(str(p))}. Check the log after the first run.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="haris", description="Inventory and change detection for AI agent skills, MCP servers and hooks. Read-only.")
    ap.add_argument("--version", action="version", version=f"haris {VERSION}")
    ap.add_argument("--home", type=Path, default=Path.home(), help=argparse.SUPPRESS)
    ap.add_argument("--lockfile", type=Path, default=None, help="default: ~/.haris/lock.json")
    ap.add_argument("--project", type=Path, action="append", default=[], help="also scan this project folder (repeatable)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--catalog", action="store_true", help="also scan plugins that are only listed in downloaded marketplaces")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="list skills, MCP servers and hooks with risk signals")
    s.add_argument("--json", action="store_true")
    s.add_argument("-v", "--verbose", action="store_true", help="also show info-level notes")
    sub.add_parser("lock", help="save the current state as approved")
    c = sub.add_parser("check", help="report new, removed and changed items (exit 1 if any)")
    c.add_argument("--json", action="store_true")
    c.add_argument("--notify", action="store_true", help="also show a macOS notification if anything changed")
    sh = sub.add_parser("show", help="details for one item")
    sh.add_argument("target")
    a = sub.add_parser("approve", help="accept the current state of an item into the lockfile")
    a.add_argument("target", nargs="?")
    a.add_argument("--all", action="store_true")
    sc = sub.add_parser("schedule", help="macOS: run 'check --notify' every day (install | remove | status)")
    sc.add_argument("action", choices=["install", "remove", "status"])
    sc.add_argument("--hour", type=int, default=10)
    sc.add_argument("--minute", type=int, default=17)
    sc.add_argument("--print", action="store_true", help="install: print the LaunchAgent instead of installing it")
    args = ap.parse_args(argv)

    args.home = args.home.expanduser().resolve()
    args.lockfile = (args.lockfile or args.home / ".haris" / "lock.json").expanduser()
    projects = [p.expanduser().resolve() for p in args.project]
    out = Out(color=sys.stdout.isatty() and not args.no_color and not getattr(args, "json", False))

    def warn(msg):
        print(f"warning: {msg}", file=sys.stderr)

    global _HOME
    _HOME = str(args.home)
    if args.cmd == "schedule":
        return cmd_schedule(args, out)
    items = collect(args.home, projects, warn, catalog=args.catalog)
    return dict(scan=cmd_scan, lock=cmd_lock, check=cmd_check, show=cmd_show, approve=cmd_approve)[args.cmd](items, args, out)


if __name__ == "__main__":
    sys.exit(main())
