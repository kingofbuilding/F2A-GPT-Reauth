"""Chrome 生命周期管理：CDP 实例由应用负责拉起，不让用户手动开窗口。

为什么要专门处理「拉起后很快退出」：
我们是从工具调用里启动 Chrome 的，子进程落在同一个 Job Object 里，宿主一结束
就被一起回收（观察到的现象：拉起后 10~20 秒端口消失）。所以这里用 **WMI
Win32_Process.Create** 让 WMI 服务去创建进程，脱离当前 Job，窗口能一直留着。

能力：
  cdp_alive(url)     探测 /json/version
  find_chrome()      定位 chrome.exe（环境变量优先）
  ensure_chrome()    不在就拉起，等端口就绪
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import time
import urllib.request
from typing import Any

CHROME_CANDIDATES = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
)


def default_profile() -> str:
    """用户自己的 Chrome profile（Windows 默认位置）。"""
    local = os.getenv("LOCALAPPDATA") or str(pathlib.Path.home() / "AppData" / "Local")
    return str(pathlib.Path(local) / "Google" / "Chrome" / "User Data")


def chrome_process_count() -> int:
    if os.name != "nt":
        return 0
    try:
        raw = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq chrome.exe", "/NH"],
            capture_output=True, timeout=10,
        ).stdout or b""
    except Exception:  # noqa: BLE001
        return 0
    # 中文 Windows 的 tasklist 输出是 GBK，text=True 会直接解码失败并让 stdout 变 None
    text = raw.decode("gbk", "ignore") or raw.decode("utf-8", "ignore")
    return text.lower().count("chrome.exe")


def find_chrome() -> str:
    explicit = str(os.getenv("REAUTH_CHROME_PATH", "") or "").strip()
    if explicit and pathlib.Path(explicit).exists():
        return explicit
    for path in CHROME_CANDIDATES:
        if pathlib.Path(path).exists():
            return path
    return ""


def cdp_alive(cdp_url: str, timeout: float = 2.0) -> bool:
    url = f"{str(cdp_url).rstrip('/')}/json/version"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            data = json.loads(response.read())
        return bool(data.get("Browser"))
    except Exception:  # noqa: BLE001
        return False


def _port_of(cdp_url: str) -> str:
    tail = str(cdp_url).rstrip("/").rsplit(":", 1)
    return tail[1] if len(tail) == 2 else "9222"


def _launch_detached_windows(binary: str, args: list[str]) -> bool:
    """用 WMI 创建进程，脱离当前 Job Object，宿主退出后仍存活。"""
    command_line = '"' + binary + '" ' + " ".join(f'"{a}"' if " " in a else a for a in args)
    script = (
        "$ErrorActionPreference='Stop';"
        "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
        "-Arguments @{CommandLine='" + command_line.replace("'", "''") + "'};"
        "if ($r.ReturnValue -ne 0) { exit 2 }; $r.ProcessId"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            timeout=25,
        )
    except Exception:  # noqa: BLE001
        return False
    stdout = (result.stdout or b"").decode("utf-8", "ignore").strip()
    return result.returncode == 0 and bool(stdout)


def _launch_detached_posix(binary: str, args: list[str]) -> bool:
    try:
        subprocess.Popen(
            [binary, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True
    except Exception:  # noqa: BLE001
        return False


def ensure_chrome(
    cdp_url: str,
    profile_dir: str,
    start_url: str = "https://chatgpt.com/",
    wait_seconds: float = 12.0,
    proxy: str = "",
) -> tuple[bool, str]:
    """确保 CDP 可用；返回 (是否可用, 说明)。已经活着就直接返回，不重复开窗口。"""
    if cdp_alive(cdp_url):
        return True, "already-running"

    if path_is_default := (str(profile_dir) == default_profile()):
        if chrome_process_count() > 0:
            return False, "Chrome 正在运行，默认 profile 被占用（需完全退出 Chrome，或改用专用 profile）"

    binary = find_chrome()
    if not binary:
        return False, "找不到 chrome.exe：设置 REAUTH_CHROME_PATH 指向浏览器可执行文件"

    path = pathlib.Path(profile_dir).expanduser()
    path.mkdir(parents=True, exist_ok=True)
    args = [
        f"--remote-debugging-port={_port_of(cdp_url)}",
        f"--user-data-dir={path}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-features=Translate",
    ]
    if proxy:
        # 显式指定出口：不依赖系统代理，也避免 Chrome 走直连时被墙/超时
        args.append(f"--proxy-server={proxy}")
        args.append("--proxy-bypass-list=<-loopback>")
    args += ["--new-window", start_url]

    launched = (
        _launch_detached_windows(binary, args)
        if os.name == "nt"
        else _launch_detached_posix(binary, args)
    )
    if not launched:
        return False, "启动浏览器失败（WMI CreateProcess 返回非 0）"

    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        if cdp_alive(cdp_url, timeout=0.6):
            return True, "launched"
        time.sleep(0.25)

    if path == pathlib.Path(default_profile()):
        return False, (
            "用你自己的 Chrome profile 启动失败：Chrome 可能正在运行并占用了 profile。"
            "请完全退出 Chrome（含托盘）后重试；或改用专用 profile："
            "REAUTH_CHROME_PROFILE=D:////chrome-profile"
        )
    return False, "浏览器已启动但调试端口未就绪（可能被杀软/策略拦截）"


def status(cdp_url: str) -> dict[str, Any]:
    alive = cdp_alive(cdp_url)
    binary = find_chrome()
    detail: dict[str, Any] = {
        "cdp": cdp_url,
        "alive": alive,
        "chrome": binary or "",
    }
    if alive:
        try:
            with urllib.request.urlopen(f"{str(cdp_url).rstrip('/')}/json/version", timeout=3) as response:
                detail["browser"] = json.loads(response.read()).get("Browser", "")
        except Exception:  # noqa: BLE001
            pass
    return detail
