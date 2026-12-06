"""Install each 'keep' server from servers_final.csv in Docker, run the MCP handshake over stdio and
save its tools / prompts / resources.

  python src/extract.py --only 11            # one server
  python src/extract.py --limit 10           # first 10
  python src/extract.py --eco npm            # only npm servers
  python src/extract.py                      # all (skips servers that already have a result)
  python src/extract.py --retry-failed       # also retry failed ones
  python src/extract.py --only 11 --force    # rerun even if it succeeded
  python src/extract.py --download-only      # only download sources into work/ (no Docker)
  python src/extract.py --summary            # rebuild extraction_summary.csv

Outputs:
  work/<id>/            source at pinned_sha (kept for later static analysis)
  logs/<id>_build.log   build output
  results/<id>.json     MCP output + status
  extraction_summary.csv

Isolation:
  - The build runs inside a container (network on; the source is mounted read-only).
  - The server runs with no network (--network none) and limited memory / CPU / pids.
  - No real credentials: secret-looking variables from .env.example get dummy values.

Per-server fixes go in overrides.json (see examples/overrides.example.json). Supported keys:
  skip, ecosystem, subdir, install, build, cmd, extra_args, env, image, build_memory, run_dir
"""
import argparse
import hashlib
import io
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
from collections import Counter
from pathlib import Path

from common import github_headers, http_get, read_csv, setup_console, write_csv

WORK, RESULTS, LOGS = Path("work"), Path("results"), Path("logs")
IMAGES = {
    "npm": "node:22-bookworm",
    "python": "python:3.12-bookworm",
    "go": "golang:1.24-bookworm",
    "rust": "rust:1-bookworm",
}
SKIP_DIRS = {"node_modules", ".git", "test", "tests", "examples", "example", "docs",
             "__pycache__", "dist", "build", "vendor", "target", ".venv", "venv"}
SDK_RE = {
    "npm": re.compile(r'@modelcontextprotocol/|"fastmcp"|"mcp-framework"'),
    "python": re.compile(r'["\'\s](mcp|fastmcp)\s*(\[|>|=|<|~|!|["\']|$)|^\s*(mcp|fastmcp)\b', re.M | re.I),
    "go": re.compile(r"modelcontextprotocol/go-sdk|mcp-go|mcp-golang"),
    "rust": re.compile(r"^\s*(rmcp|mcp[-_\w]*)\s*=", re.M),
}
MANIFEST_ECO = {"package.json": "npm", "pyproject.toml": "python", "requirements.txt": "python",
                "setup.py": "python", "go.mod": "go", "Cargo.toml": "rust"}
SECRET_RE = re.compile(r"KEY|TOKEN|SECRET|PASS|AUTH|CRED|PRIVATE|SESSION|COOKIE", re.I)
PROTOCOL = "2025-06-18"
PY_VERSIONS = ["3.12", "3.13", "3.11", "3.14", "3.10"]  # preference order
OVERRIDE_PLAN_KEYS = ("install", "build", "cmd", "image", "build_memory", "run_dir")


def log(msg):
    print(msg, flush=True)


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def iter_files(root, maxdepth=3):
    root = Path(root)
    for dirpath, dirnames, filenames in os.walk(root):
        rel = Path(dirpath).relative_to(root)
        if len(rel.parts) >= maxdepth:
            dirnames[:] = []
        else:
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for f in filenames:
            yield rel / f


def posix(p):
    s = Path(p).as_posix()
    return "" if s == "." else s


def shell_quote(s):
    return "'" + str(s).replace("'", "'\"'\"'") + "'"


# ---------------------------------------------------------------- download

def download(owner, repo, sha, dest):
    """Fetch the repo at pinned_sha. Symlinks, devices and paths escaping dest are skipped."""
    if dest.exists() and any(dest.iterdir()):
        return
    status, data, _ = http_get(f"https://api.github.com/repos/{owner}/{repo}/tarball/{sha}",
                               github_headers(), timeout=300)
    if status != 200:
        raise RuntimeError(f"HTTP {status}")
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for m in tf.getmembers():
            parts = m.name.split("/", 1)
            if len(parts) < 2 or not parts[1] or m.issym() or m.islnk() or m.isdev():
                continue
            rel = Path(parts[1])
            if rel.is_absolute() or ".." in rel.parts:
                continue
            target = dest / rel
            try:
                if m.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif m.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with tf.extractfile(m) as src, open(target, "wb") as out:
                        shutil.copyfileobj(src, out)
            except OSError:
                pass  # e.g. file names that are invalid on Windows


# ---------------------------------------------------------------- build plan

def find_manifests(root):
    found = []
    for rel in iter_files(root, maxdepth=4):
        eco = MANIFEST_ECO.get(rel.name)
        if eco:
            found.append({"eco": eco, "dir": posix(rel.parent), "file": rel.name,
                          "sdk": bool(SDK_RE[eco].search(read_text(root / rel))), "depth": len(rel.parts)})
    return found


def choose_target(manifests):
    """Prefer the shallowest manifest that depends on an MCP SDK, then a top-level manifest."""
    with_sdk = sorted([m for m in manifests if m["sdk"]], key=lambda m: m["depth"])
    if with_sdk:
        return with_sdk[0]["eco"], with_sdk[0]["dir"]
    for eco in ("npm", "python", "go", "rust"):
        if any(m["eco"] == eco and m["dir"] == "" for m in manifests):
            return eco, ""
    if manifests:
        m = min(manifests, key=lambda m: m["depth"])
        return m["eco"], m["dir"]
    return None, None


def _load_json(path):
    try:
        return json.loads(read_text(path) or "{}")
    except json.JSONDecodeError:
        return {}


def plan_npm(root, sub):
    d = root / sub
    pkg, rootpkg = _load_json(d / "package.json"), _load_json(root / "package.json")
    workspace = sub and ((root / "pnpm-workspace.yaml").exists() or "workspaces" in rootpkg)
    install_dir = "" if workspace else sub

    def has(f):
        return (root / install_dir / f).exists() or (root / f).exists()

    if has("pnpm-lock.yaml") or (root / "pnpm-workspace.yaml").exists():
        pm, install = "pnpm", "corepack enable && pnpm install --no-frozen-lockfile"
    elif has("yarn.lock"):
        pm, install = "yarn", "corepack enable && yarn install"
    elif has("package-lock.json"):
        pm, install = "npm", "npm ci || npm install"
    else:
        pm, install = "npm", "npm install"

    build, build_dir = None, sub
    if workspace and "build" in rootpkg.get("scripts", {}):
        build, build_dir = f"{pm} run build", ""
    elif "build" in pkg.get("scripts", {}):
        build = f"{pm} run build"

    cmd = None
    b = pkg.get("bin")
    entry = (list(b.values())[0] if isinstance(b, dict) and b else b) or pkg.get("main")
    if entry:
        entry = entry.lstrip("./")
        cmd = f"npx --no-install tsx {shell_quote(entry)}" if entry.endswith(".ts") else f"node {shell_quote(entry)}"
    elif "start" in pkg.get("scripts", {}):
        cmd = "npm start --silent"
    else:
        # no entry point declared: guess, trusting dist/ and build/ only if there is a build step
        for c in ("dist/index.js", "build/index.js", "index.js", "src/index.js", "server.js"):
            if (d / c).exists() or (build and c.startswith(("dist", "build"))):
                cmd = f"node {c}"
                break
    return {"install_dir": install_dir, "install": install, "build": build,
            "build_dir": build_dir, "run_dir": sub, "cmd": cmd}


def _toml_scripts(text):
    try:
        import tomllib
        data = tomllib.loads(text)
        s = data.get("project", {}).get("scripts") or data.get("tool", {}).get("poetry", {}).get("scripts") or {}
        return list(s.keys())
    except Exception:  # Python < 3.11 or invalid TOML
        m = re.search(r"^\[(project\.scripts|tool\.poetry\.scripts)\]\s*$(.*?)(^\[|\Z)", text, re.M | re.S)
        return re.findall(r'^\s*"?([\w.-]+)"?\s*=', m.group(2), re.M) if m else []


def pick_python(text):
    """Pick a Python version that satisfies requires-python / python_requires (default 3.12)."""
    m = (re.search(r"requires-python\s*=\s*[\"']([^\"']+)[\"']", text)
         or re.search(r"python_requires\s*=\s*[\"']([^\"']+)[\"']", text))
    if not m:
        return "3.12"
    spec = m.group(1)

    def v(x):
        return tuple(int(p) for p in x.split(".")[:2])

    def satisfies(cand):
        c = v(cand)
        for op, ver in re.findall(r"(>=|<=|==|~=|!=|>|<)\s*([0-9]+(?:\.[0-9]+)?)", spec):
            t = v(ver if "." in ver else ver + ".0")
            if ((op == ">=" and c < t) or (op == ">" and c <= t) or (op == "<" and c >= t)
                    or (op == "<=" and c > t) or (op == "~=" and c < t) or (op == "==" and c != t)
                    or (op == "!=" and c == t)):
                return False
        return True

    return next((c for c in PY_VERSIONS if satisfies(c)), "3.12")


def plan_python(root, sub):
    d = root / sub
    has_project = (d / "pyproject.toml").exists() or (d / "setup.py").exists()
    has_req = (d / "requirements.txt").exists()
    if has_project:
        base = "pip install --no-cache-dir ."
        if has_req:
            base += " && (pip install --no-cache-dir -r requirements.txt || true)"
    elif has_req:
        base = "pip install --no-cache-dir -r requirements.txt"
    else:
        base = "pip install --no-cache-dir mcp"
    # mcp 2.x removed the old FastMCP API and breaks servers that do not pin a version.
    # Try with mcp<2 first, fall back to an unconstrained install if the server really needs 2.x.
    install = ("echo 'mcp<2' > /tmp/mcp1.txt && "
               f"(PIP_CONSTRAINT=/tmp/mcp1.txt sh -c {shell_quote(base)} || sh -c {shell_quote(base)})")

    cmd = None
    scripts = _toml_scripts(read_text(d / "pyproject.toml"))
    if scripts:
        cmd = ([s for s in scripts if re.search(r"mcp|server", s, re.I)] or scripts)[0]
    else:
        best, best_score = None, float("-inf")
        for rel in iter_files(d, maxdepth=5):
            if rel.suffix != ".py":
                continue
            t = read_text(d / rel)
            if not re.search(r"FastMCP\(|MCPServer\(|McpServer|mcp\.server|stdio_server|"
                             r"^\s*from mcp\b|^\s*import mcp\b|from fastmcp|@mcp\.tool", t, re.M):
                continue
            score = (2 if re.search(r"\.run\(|stdio_server|if __name__", t) else 0) \
                + {"server.py": 3, "main.py": 2, "__main__.py": 2, "app.py": 1}.get(rel.name, 0) - len(rel.parts)
            if score > best_score:
                best, best_score = rel, score
        if best:
            text = read_text(d / best)
            in_pkg = (d / best.parent / "__init__.py").exists()
            rel_import = re.search(r"^\s*from \.", text, re.M)
            if rel_import and len(best.parts) == 1:
                # top-level file with relative imports: the project root is meant to be a package,
                # so run /app/<sub> as a package from one directory up
                pkg = ".".join(["app"] + [p for p in sub.split("/") if p])
                cmd = f"cd / && python -m {pkg}.{best.stem}"
            elif in_pkg or rel_import:
                parts = list(best.with_suffix("").parts)
                if parts and parts[0] == "src":
                    parts = parts[1:]
                if parts[-1] == "__main__":
                    parts = parts[:-1]
                cmd = "python -m " + ".".join(parts)
            else:
                cmd = f"python {shell_quote(best.as_posix())}"
    pyver = pick_python(read_text(d / "pyproject.toml") + read_text(d / "setup.py"))
    return {"install_dir": sub, "install": install, "build": None, "build_dir": sub,
            "run_dir": sub, "cmd": cmd, "image": f"python:{pyver}-bookworm"}


def plan_go(root, sub):
    d = root / sub
    mains = {}
    for rel in iter_files(d, maxdepth=4):
        if rel.suffix == ".go" and not rel.name.endswith("_test.go"):
            t = read_text(d / rel)
            if re.search(r"^package main\b", t, re.M):
                mains[posix(rel.parent)] = mains.get(posix(rel.parent), "") + t
    # GOTOOLCHAIN=auto lets go.mod request a newer Go than the image ships (network is on during build)
    install = "export GOTOOLCHAIN=auto && go mod download"
    if not mains:
        return {"install_dir": sub, "install": install, "build": None, "build_dir": sub, "run_dir": sub, "cmd": None}

    def score(p):
        return (3 if re.search(r"mcp", p, re.I) else 0) + (2 if "server" in p else 0) \
            + (1 if p.startswith("cmd") else 0) + (1 if p == "" else 0)

    pkg = sorted(mains, key=score, reverse=True)[0]
    args = " stdio" if re.search(r'Use:\s*"stdio"', mains[pkg]) else ""
    target = "./" + pkg if pkg else "."
    return {"install_dir": sub, "install": install, "build": f"go build -o /usr/local/bin/mcpserver {target}",
            "build_dir": sub, "run_dir": sub, "cmd": "mcpserver" + args}


def plan_rust(root, sub):
    d = root / sub
    text = read_text(d / "Cargo.toml")
    m = (re.search(r"^\[\[bin\]\][^\[]*?^name\s*=\s*\"([^\"]+)\"", text, re.M | re.S)
         or re.search(r"^\[package\][^\[]*?^name\s*=\s*\"([^\"]+)\"", text, re.M | re.S))
    name = m.group(1) if m else None
    if not name:  # workspace: pick the member that depends on an MCP crate
        for rel in iter_files(d, maxdepth=3):
            if rel.name == "Cargo.toml" and rel != Path("Cargo.toml"):
                t = read_text(d / rel)
                if SDK_RE["rust"].search(t):
                    mm = re.search(r"^\[package\][^\[]*?^name\s*=\s*\"([^\"]+)\"", t, re.M | re.S)
                    if mm:
                        name = mm.group(1)
                        break
    cmd = f"$(find /app -path '*/target/release/{name}' -type f | head -1)" if name else None
    return {"install_dir": sub, "install": "cargo fetch", "build": "cargo build --release",
            "build_dir": sub, "run_dir": sub, "cmd": cmd}


PLANNERS = {"npm": plan_npm, "python": plan_python, "go": plan_go, "rust": plan_rust}


def dummy_env(root):
    """Variables from .env.example-like files; secret-looking or placeholder values become dummies."""
    env = {}
    for rel in iter_files(root, maxdepth=3):
        if rel.name in (".env.example", ".env.sample", ".env.template", "env.example"):
            for line in read_text(root / rel).splitlines():
                m = re.match(r"\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*)", line)
                if not m:
                    continue
                k, v = m.group(1), m.group(2).strip().strip('"\'')
                env[k] = v if (v and not SECRET_RE.search(k) and "<" not in v) else f"dummy-{k.lower()}"
    return env


# ---------------------------------------------------------------- docker

def docker(args, timeout=None, logf=None):
    r = subprocess.run(["docker", *args], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    if logf:
        logf.write(f"$ docker {' '.join(args[:6])} ...\n{r.stdout}\n{r.stderr}\n")
    return r


def build_image(sid, eco, plan, src, timeout):
    """Run install (+ build) in a fresh container and commit it as mcpaudit:<id>."""
    name, tag = f"mcpb_{sid}", f"mcpaudit:{sid}"
    steps = ["mkdir -p /app", "cp -a /src/. /app/", f"cd /app/{plan['install_dir']}", plan["install"]]
    if plan.get("build"):
        steps += [f"cd /app/{plan['build_dir']}", plan["build"]]
    script = "set -e; " + " && ".join(steps)
    LOGS.mkdir(exist_ok=True)
    with open(LOGS / f"{sid}_build.log", "w", encoding="utf-8") as lf:
        lf.write(f"ECO={eco}\nPLAN={json.dumps(plan, indent=1)}\n\n")
        docker(["rm", "-f", name])
        try:
            r = docker(["run", "--name", name, "--memory", plan.get("build_memory") or "4g",
                        "-v", f"{src.resolve()}:/src:ro", plan.get("image") or IMAGES[eco],
                        "sh", "-c", script], timeout=timeout, logf=lf)
        except subprocess.TimeoutExpired:
            docker(["rm", "-f", name])
            return None, "build_timeout"
        if r.returncode != 0:
            docker(["rm", "-f", name])
            return None, "build_failed"
        docker(["commit", name, tag], logf=lf)
        docker(["rm", "-f", name])
    return tag, None


# ---------------------------------------------------------------- minimal MCP client

class Session:
    """JSON-RPC over the server's stdin/stdout. Non-protocol stdout lines are kept as 'noise'."""

    def __init__(self, argv):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.q, self.noise, self.err, self.notes = queue.Queue(), [], [], []
        self.eof = threading.Event()
        self.nid = 0
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self):
        for raw in self.p.stdout:
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
                if isinstance(msg, dict):
                    self.q.put(msg)
                    continue
            except json.JSONDecodeError:
                pass
            if len(self.noise) < 200:
                self.noise.append(line[:500])
        self.eof.set()

    def _read_stderr(self):
        for raw in self.p.stderr:
            self.err.append(raw.decode("utf-8", "replace").rstrip()[:500])
            if len(self.err) > 400:
                del self.err[:100]

    def send(self, obj):
        self.p.stdin.write((json.dumps(obj) + "\n").encode())
        self.p.stdin.flush()

    def request(self, method, params, timeout):
        self.nid += 1
        rid = self.nid
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.time() + timeout
        while True:
            left = deadline - time.time()
            if left <= 0:
                raise TimeoutError(method)
            if self.eof.is_set() and self.q.empty():
                raise EOFError(f"process exited (rc={self.p.poll()})")
            try:
                msg = self.q.get(timeout=min(left, 0.5))
            except queue.Empty:
                continue
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                return msg
            if "method" in msg and "id" in msg:  # server -> client request (roots/list, sampling, ...)
                if msg["method"] == "ping":
                    self.send({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
                else:
                    self.send({"jsonrpc": "2.0", "id": msg["id"],
                               "error": {"code": -32601, "message": "not supported by audit client"}})
                self.notes.append({"server_request": msg.get("method")})
            elif len(self.notes) < 100:
                self.notes.append(msg)

    def close(self):
        try:
            self.p.stdin.close()
        except Exception:
            pass
        try:
            self.p.terminate()
            self.p.wait(5)
        except Exception:
            self.p.kill()


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def run_mcp(argv, init_timeout):
    s = Session(argv)
    out = {"status": "ok"}
    try:
        r = s.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                     "clientInfo": {"name": "mcp-poison-audit", "version": "0.1"}}, init_timeout)
        if "error" in r:
            out.update(status="init_error", init_error=r["error"])
            return out
        res = r["result"]
        out.update(protocolVersion=res.get("protocolVersion"), serverInfo=res.get("serverInfo"),
                   capabilities=res.get("capabilities"), instructions=res.get("instructions"))
        s.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        for key, method, field in [("tools", "tools/list", "tools"),
                                   ("prompts", "prompts/list", "prompts"),
                                   ("resources", "resources/list", "resources"),
                                   ("resource_templates", "resources/templates/list", "resourceTemplates")]:
            items, cursor = [], None
            for _ in range(20):  # pagination
                try:
                    r = s.request(method, {"cursor": cursor} if cursor else {}, 30)
                except (TimeoutError, EOFError) as e:
                    out[key + "_error"] = str(e)
                    break
                if "error" in r:
                    out[key + "_error"] = r["error"]
                    break
                items += r["result"].get(field, []) or []
                cursor = r["result"].get("nextCursor")
                if not cursor:
                    break
            out[key] = items
        out["tools_sha256"] = digest(out["tools"])
        try:  # second tools/list in the same session: early rug-pull check
            r2 = s.request("tools/list", {}, 30)
            first = r2.get("result", {}).get("tools", [])
            out["tools_repeat_same"] = digest(first) == digest(out["tools"][:len(first)])
        except Exception:
            out["tools_repeat_same"] = None
        if out.get("tools_error") and not out["tools"]:
            out["status"] = "tools_error"
    except TimeoutError:
        out["status"] = "init_timeout"
    except EOFError as e:
        out.update(status="start_failed", exit=str(e))
    finally:
        s.close()
        out["stdout_noise"] = s.noise
        out["stderr_tail"] = s.err[-60:]
        out["notifications"] = s.notes[:50]
    return out


# ---------------------------------------------------------------- main flow

def process(row, ov, args):
    sid = row["id"]
    res = {"id": sid, "repo": f"{row['owner']}/{row['repo']}", "full_name": row.get("full_name"),
           "pinned_sha": row.get("pinned_sha"), "started": time.strftime("%Y-%m-%d %H:%M:%S")}
    if ov.get("skip"):
        res.update(status="skipped", note=ov["skip"])
        return res
    owner, repo = (row.get("full_name") or f"{row['owner']}/{row['repo']}").split("/")
    src = WORK / sid
    try:
        download(owner, repo, row["pinned_sha"], src)
    except Exception as e:
        res.update(status="download_failed", error=str(e))
        return res

    # registry entries may name a monorepo subfolder: search there first
    reg_sub = (row.get("subfolder") or "").strip("/")
    base = src / reg_sub if reg_sub and (src / reg_sub).is_dir() else src
    manifests = find_manifests(base)
    eco, sub = choose_target(manifests)
    if base != src:
        sub = posix(Path(reg_sub) / sub) if sub else reg_sub
    eco, sub = ov.get("ecosystem", eco), ov.get("subdir", sub)
    res["manifests"] = manifests[:15]
    if eco not in PLANNERS:
        res.update(status="unsupported", ecosystem=eco)
        return res

    plan = PLANNERS[eco](src, sub)
    plan.update({k: ov[k] for k in OVERRIDE_PLAN_KEYS if k in ov})
    if ov.get("extra_args") and plan.get("cmd"):
        plan["cmd"] += " " + ov["extra_args"]
    env = {**dummy_env(src), **ov.get("env", {})}
    res.update(ecosystem=eco, plan=plan, env_keys=sorted(env))
    if not plan.get("cmd"):
        res["status"] = "no_entrypoint"
        return res

    t0 = time.time()
    tag, err = build_image(sid, eco, plan, src, args.build_timeout)
    res["build_seconds"] = round(time.time() - t0)
    if err:
        res.update(status=err, build_log_tail=read_text(LOGS / f"{sid}_build.log").splitlines()[-40:])
        return res

    argv = ["docker", "run", "-i", "--rm", "--name", f"mcpr_{sid}", "--network", "none",
            "--memory", "2g", "--cpus", "1", "--pids-limit", "512",
            "-w", f"/app/{plan['run_dir']}".rstrip("/")]
    for k, v in env.items():
        argv += ["-e", f"{k}={v}"]
    argv += [tag, "sh", "-c", plan["cmd"]]
    t0 = time.time()
    res.update(run_mcp(argv, args.init_timeout))
    res["run_seconds"] = round(time.time() - t0)
    docker(["rm", "-f", f"mcpr_{sid}"])
    if not args.keep_images:
        docker(["rmi", "-f", tag])
    return res


def write_summary():
    rows = []
    for f in sorted(RESULTS.glob("*.json"), key=lambda p: int(p.stem) if p.stem.isdigit() else 0):
        r = json.loads(f.read_text(encoding="utf-8"))
        rows.append({"id": r["id"], "repo": r["repo"], "status": r.get("status"),
                     "ecosystem": r.get("ecosystem"), "server_name": (r.get("serverInfo") or {}).get("name"),
                     "tools": len(r.get("tools") or []), "prompts": len(r.get("prompts") or []),
                     "resources": len(r.get("resources") or []),
                     "has_instructions": bool(r.get("instructions")),
                     "stdout_noise_lines": len(r.get("stdout_noise") or []),
                     "tools_repeat_same": r.get("tools_repeat_same"),
                     "build_s": r.get("build_seconds"), "run_s": r.get("run_seconds"),
                     "note": r.get("note") or r.get("exit") or ""})
    if rows:
        write_csv("extraction_summary.csv", rows)
    log("\nStatus:")
    for k, v in Counter(r["status"] for r in rows).most_common():
        log(f"  {k:16} {v}")
    log(f"Total tools: {sum(r['tools'] for r in rows)}  |  summary: extraction_summary.csv")


def keep_rows(args):
    rows = [r for r in read_csv(args.csv) if r.get("final_status") == "keep"]
    if args.only:
        ids = set(args.only.split(","))
        rows = [r for r in rows if r["id"] in ids]
    if args.eco:
        rows = [r for r in rows if args.eco in (r.get("ecosystems") or "")]
    return rows


def download_only(rows):
    ok = 0
    for i, r in enumerate(rows, 1):
        dest = WORK / r["id"]
        if dest.exists() and any(dest.iterdir()):
            ok += 1
            continue
        owner, repo = (r.get("full_name") or f"{r['owner']}/{r['repo']}").split("/")
        t0 = time.time()
        try:
            download(owner, repo, r["pinned_sha"], dest)
            ok += 1
            size = sum(f.stat().st_size for f in dest.rglob("*") if f.is_file()) / 1e6
            log(f"[{i}/{len(rows)}] {r['id']:>4} {owner}/{repo}  {size:.1f} MB  {time.time() - t0:.0f}s")
        except KeyboardInterrupt:
            log("Stopped.")
            break
        except Exception as e:
            shutil.rmtree(dest, ignore_errors=True)
            log(f"[{i}/{len(rows)}] {r['id']:>4} {owner}/{repo}  ERROR: {e}")
    log(f"\n{ok}/{len(rows)} repos ready in work/.")


def main():
    setup_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", default="servers_final.csv")
    ap.add_argument("--overrides", default="overrides.json")
    ap.add_argument("--only", help="comma-separated ids, e.g. 11,33")
    ap.add_argument("--eco", help="npm | python | go | rust (ecosystem detected by enrich.py)")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--force", action="store_true", help="rerun servers that already have a result")
    ap.add_argument("--retry-failed", action="store_true", help="rerun servers whose last run failed")
    ap.add_argument("--keep-images", action="store_true")
    ap.add_argument("--build-timeout", type=int, default=1200)
    ap.add_argument("--init-timeout", type=int, default=90)
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--download-only", action="store_true", help="only download sources (no Docker)")
    args = ap.parse_args()

    for d in (WORK, RESULTS, LOGS):
        d.mkdir(exist_ok=True)
    if args.summary:
        return write_summary()
    if args.download_only:
        return download_only(keep_rows(args))
    if shutil.which("docker") is None:
        sys.exit("docker not found. Is Docker Desktop running?")

    overrides = json.loads(read_text(args.overrides) or "{}")
    todo = []
    for r in keep_rows(args):
        out = RESULTS / f"{r['id']}.json"
        if out.exists() and not args.force:
            status = json.loads(out.read_text(encoding="utf-8")).get("status")
            if status == "ok" or not args.retry_failed:
                continue
        todo.append(r)
    if args.limit:
        todo = todo[:args.limit]
    log(f"{len(todo)} servers to process.\n")

    for i, r in enumerate(todo, 1):
        log(f"[{i}/{len(todo)}] {r['id']:>4} {r['owner']}/{r['repo']}")
        try:
            res = process(r, overrides.get(r["id"], {}), args)
        except KeyboardInterrupt:
            log("Stopped.")
            break
        except Exception as e:
            res = {"id": r["id"], "repo": f"{r['owner']}/{r['repo']}", "status": "error", "error": repr(e)}
        (RESULTS / f"{r['id']}.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
        log(f"        -> {res.get('status')}  eco={res.get('ecosystem')}  tools={len(res.get('tools') or [])}"
            f"  {res.get('note') or res.get('exit') or ''}")
    write_summary()


if __name__ == "__main__":
    main()
