#!/usr/bin/env python3
"""
Browser session: real browser hands for Argus.

Backend chain (first working wins):
1. Selenium + Chromium (full DOM interaction, screenshots, cookies)
2. HTTP session fallback (requests) for environments without a working browser

Security model:
- Read-only actions (open / text / links / screenshot / cookies read) run freely.
- State-changing actions (click / type / submit / evaluate) need approval.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from .evidence import EvidenceStore
from .protocol import Result, Task
from .safety import requires_approval, safe_slug

READ_ONLY_ACTIONS = {"browser_open", "browser_text", "browser_links", "browser_screenshot", "browser_cookies"}


def _sandbox_args() -> list:
    """--no-sandbox only when root (can't sandbox) or explicitly opted in."""
    import os as _os
    if _os.environ.get("ARGUS_BROWSER_NO_SANDBOX") == "1":
        return ["--no-sandbox"]
    if hasattr(_os, "geteuid") and _os.geteuid() == 0:
        return ["--no-sandbox"]
    return []

class BrowserSession:
    """One browser instance shared across a whole agent run."""

    def __init__(
        self,
        store: EvidenceStore,
        profile_dir: Optional[Path] = None,
        headless: bool = True,
        approved: bool = False,
    ):
        self.store = store
        self.profile_dir = Path(profile_dir) if profile_dir else store.base_dir / "browser_profile"
        self.headless = headless
        self.approved = approved
        self._driver = None
        self._http = None
        self.backend = "none"

    # -------------------------------------------------------------- lifecycle
    def open(self) -> None:
        if self._driver is not None or self._http is not None:
            return

        # 1) Selenium + Chromium
        try:
            from selenium import webdriver
            from selenium.webdriver.chrome.options import Options
            from selenium.webdriver.chrome.service import Service

            self.profile_dir.mkdir(parents=True, exist_ok=True)
            opts = Options()
            if self.headless:
                opts.add_argument("--headless=new")
            for _a in _sandbox_args():
                opts.add_argument(_a)
            opts.add_argument("--disable-gpu")
            opts.add_argument("--disable-dev-shm-usage")
            opts.add_argument("--window-size=1366,900")
            opts.add_argument(f"--user-data-dir={self.profile_dir}")
            service = Service("/usr/bin/chromedriver") if Path("/usr/bin/chromedriver").exists() else None
            driver = webdriver.Chrome(service=service, options=opts) if service else webdriver.Chrome(options=opts)
            driver.set_page_load_timeout(30)
            # Smoke test: if the renderer is broken, fall back instead of failing later.
            driver.get("data:text/html,<title>argus-ok</title>")
            if driver.title != "argus-ok":
                raise RuntimeError("chromium renderer smoke test failed")
            self._driver = driver
            self.backend = "selenium"
            return
        except Exception:
            try:
                if "driver" in locals() and driver is not None:
                    driver.quit()
            except Exception:
                pass
            self._driver = None

        # 2) HTTP fallback
        import requests

        self._http = requests.Session()
        self._http.headers.update({"User-Agent": "Argus/2.0 (pentest-argus)"})
        self.backend = "http"

    def close(self) -> None:
        if self._driver is not None:
            try:
                self._driver.quit()
            except Exception:
                pass
        self._driver = None
        self._http = None
        self.backend = "none"

    def __enter__(self) -> "BrowserSession":
        self.open()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---------------------------------------------------------------- helpers
    def _task(self, action: str, target: str = "", params: Optional[Dict[str, Any]] = None) -> Task:
        task = Task.new(action=action, target=target, params=params or {})
        self.store.save_task(task)
        return task

    def _finish(self, result: Result) -> Result:
        self.store.save_result(result)
        return result

    def _guard(self, task: Task, approved: bool) -> Optional[Result]:
        if requires_approval(task.action) and not (approved or self.approved):
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status="needs_approval",
                    summary=f"APPROVE required: {task.action} ({task.target or 'page'})",
                    data={"requires_approval": True},
                )
            )
        return None

    def _current_url(self) -> str:
        if self._driver is not None:
            return self._driver.current_url
        return getattr(self._http, "_argus_url", "")

    def _body_text(self) -> str:
        if self._driver is not None:
            from selenium.webdriver.common.by import By

            return self._driver.find_element(By.TAG_NAME, "body").text
        resp = self._http.get(self._current_url(), timeout=20) if self._current_url() else None
        if resp is None:
            return ""
        resp.encoding = resp.apparent_encoding or resp.encoding
        return resp.text

    # ----------------------------------------------------------------- actions
    def goto(self, url: str) -> Result:
        task = self._task("browser_open", url, {"url": url})
        self.open()
        try:
            if self._driver is not None:
                self._driver.get(url)
                title = self._driver.title
                status = 200
            else:
                resp = self._http.get(url, timeout=20)
                self._http._argus_url = resp.url
                title = ""
                status = resp.status_code
                if "<title>" in resp.text.lower():
                    import re

                    m = re.search(r"(?is)<title>(.*?)</title>", resp.text)
                    title = m.group(1).strip() if m else ""
            text = self._body_text()[:6000]
            log = self.store.save_log(f"browser_{safe_slug(url)}", text)
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status="success",
                    summary=f"Opened {url} (HTTP {status}) title={title!r} via {self.backend}",
                    data={"url": url, "title": title, "http_status": status, "text": text, "text_file": str(log)},
                    evidence_files=[str(log)],
                )
            )
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Browser open failed: {e}"))

    def text(self, url: Optional[str] = None) -> Result:
        task = self._task("browser_text", url or "current", {"url": url})
        self.open()
        try:
            if url:
                res = self.goto(url)
                if res.status != "success":
                    return res
            body = self._body_text()
            log = self.store.save_log("browser_text", body)
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status="success",
                    summary=f"Read {len(body)} chars from {self._current_url()}",
                    data={"url": self._current_url(), "text": body[:6000], "text_file": str(log)},
                    evidence_files=[str(log)],
                )
            )
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Browser read failed: {e}"))

    def links(self) -> Result:
        task = self._task("browser_links", self._current_url())
        self.open()
        try:
            hrefs: List[str] = []
            forms: List[Dict[str, Any]] = []
            if self._driver is not None:
                from selenium.webdriver.common.by import By

                base = self._driver.current_url
                for a in self._driver.find_elements(By.CSS_SELECTOR, "a[href]"):
                    hrefs.append(urljoin(base, a.get_attribute("href") or ""))
                for f in self._driver.find_elements(By.TAG_NAME, "form"):
                    inputs = []
                    for i in f.find_elements(By.CSS_SELECTOR, "input, select, textarea, button"):
                        inputs.append({"tag": i.tag_name, "name": i.get_attribute("name"), "type": i.get_attribute("type"), "id": i.get_attribute("id")})
                    forms.append({"action": f.get_attribute("action"), "method": f.get_attribute("method"), "inputs": inputs})
            else:
                from bs4 import BeautifulSoup

                resp = self._http.get(self._current_url(), timeout=20)
                soup = BeautifulSoup(resp.text, "html.parser")
                hrefs = [urljoin(resp.url, a.get("href", "")) for a in soup.find_all("a", href=True)]
                for f in soup.find_all("form"):
                    inputs = [
                        {"tag": i.name, "name": i.get("name"), "type": i.get("type"), "id": i.get("id")}
                        for i in f.find_all(["input", "select", "textarea", "button"])
                    ]
                    forms.append({"action": f.get("action"), "method": f.get("method"), "inputs": inputs})
            data = {"links": hrefs, "forms": forms}
            log = self.store.save_log("browser_links", json.dumps(data, indent=2, default=str))
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status="success",
                    summary=f"Found {len(hrefs)} links, {len(forms)} forms.",
                    data=data,
                    evidence_files=[str(log)],
                )
            )
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Browser links failed: {e}"))

    def screenshot(self, label: str = "page") -> Result:
        task = self._task("browser_screenshot", label)
        self.open()
        out = self.store.screenshot_path(f"page_{safe_slug(label)}")
        try:
            if self._driver is not None:
                self._driver.save_screenshot(str(out))
                return self._finish(
                    Result(task_id=task.task_id, status="success", summary=f"Screenshot saved: {out}", evidence_files=[str(out)])
                )
            return self._finish(
                Result(task_id=task.task_id, status="failed", summary="Screenshot needs the Selenium backend (HTTP fallback active).")
            )
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Screenshot failed: {e}"))

    def click(self, selector: str, approved: bool = False) -> Result:
        task = self._task("browser_click", selector, {"selector": selector})
        blocked = self._guard(task, approved)
        if blocked:
            return blocked
        self.open()
        try:
            if self._driver is not None:
                from selenium.webdriver.common.by import By

                self._driver.find_element(By.CSS_SELECTOR, selector).click()
                return self._finish(
                    Result(task_id=task.task_id, status="success", summary=f"Clicked {selector} -> {self._driver.current_url}", data={"url": self._driver.current_url})
                )
            # HTTP fallback: follow the first matching link
            from bs4 import BeautifulSoup

            resp = self._http.get(self._current_url(), timeout=20)
            soup = BeautifulSoup(resp.text, "html.parser")
            node = soup.select_one(selector)
            if node is None or node.name != "a" or not node.get("href"):
                return self._finish(Result(task_id=task.task_id, status="failed", summary=f"HTTP fallback cannot click {selector}"))
            target = urljoin(resp.url, node["href"])
            resp = self._http.get(target, timeout=20)
            self._http._argus_url = resp.url
            return self._finish(
                Result(task_id=task.task_id, status="success", summary=f"Followed {selector} -> {resp.url}", data={"url": resp.url})
            )
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Click failed: {e}"))

    def fill(self, selector: str, value: str, approved: bool = False) -> Result:
        task = self._task("browser_type", selector, {"selector": selector, "value_len": len(value)})
        blocked = self._guard(task, approved)
        if blocked:
            return blocked
        self.open()
        try:
            if self._driver is not None:
                from selenium.webdriver.common.by import By

                el = self._driver.find_element(By.CSS_SELECTOR, selector)
                el.clear()
                el.send_keys(value)
                return self._finish(Result(task_id=task.task_id, status="success", summary=f"Filled {selector} ({len(value)} chars)."))
            return self._finish(Result(task_id=task.task_id, status="failed", summary="HTTP fallback cannot fill fields; use form POST params."))
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Fill failed: {e}"))

    def submit(self, selector: str = "form", approved: bool = False) -> Result:
        task = self._task("browser_submit", selector, {"selector": selector})
        blocked = self._guard(task, approved)
        if blocked:
            return blocked
        self.open()
        try:
            if self._driver is not None:
                from selenium.webdriver.common.by import By

                form = self._driver.find_element(By.CSS_SELECTOR, selector)
                self._driver.execute_script("arguments[0].submit();", form)
                return self._finish(
                    Result(task_id=task.task_id, status="success", summary=f"Submitted form -> {self._driver.current_url}", data={"url": self._driver.current_url})
                )
            return self._finish(Result(task_id=task.task_id, status="failed", summary="HTTP fallback cannot submit forms; use requests POST."))
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Submit failed: {e}"))

    def cookies(self) -> Result:
        task = self._task("browser_cookies", self._current_url())
        self.open()
        try:
            if self._driver is not None:
                data = [{"name": c["name"], "value": c["value"][:200], "domain": c.get("domain", "")} for c in self._driver.get_cookies()]
            else:
                data = [{"name": c.name, "value": c.value[:200], "domain": c.domain} for c in self._http.cookies]
            log = self.store.save_log("browser_cookies", json.dumps(data, indent=2))
            return self._finish(
                Result(task_id=task.task_id, status="success", summary=f"{len(data)} cookies.", data={"cookies": data}, evidence_files=[str(log)])
            )
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Cookie read failed: {e}"))

    def set_cookie(self, name: str, value: str, domain: str, approved: bool = False) -> Result:
        task = self._task("browser_cookie_set", domain, {"name": name})
        blocked = self._guard(task, approved)
        if blocked:
            return blocked
        self.open()
        try:
            if self._driver is not None:
                self._driver.add_cookie({"name": name, "value": value, "domain": domain, "path": "/"})
            else:
                self._http.cookies.set(name, value, domain=domain)
            return self._finish(Result(task_id=task.task_id, status="success", summary=f"Set cookie {name}."))
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Set cookie failed: {e}"))

    def evaluate(self, js: str, approved: bool = False) -> Result:
        task = self._task("browser_evaluate", self._current_url(), {"js_len": len(js)})
        blocked = self._guard(task, approved)
        if blocked:
            return blocked
        self.open()
        try:
            if self._driver is None:
                return self._finish(Result(task_id=task.task_id, status="failed", summary="Evaluate needs the Selenium backend."))
            out = self._driver.execute_script(js)
            return self._finish(Result(task_id=task.task_id, status="success", summary="JS evaluated.", data={"result": str(out)[:4000]}))
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Evaluate failed: {e}"))
