# -*- coding: utf-8 -*-
"""STA 探针自动化：登录 + 页面结构侦察（Playwright/Edge，ignore cert）。
用法：
    python scripts/pw_sta.py recon          # 登录并dump导航/按钮
    python scripts/pw_sta.py poc            # 开启一键POC模式
    python scripts/pw_sta.py replay <zip>   # 包回放
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from playwright.sync_api import sync_playwright

BASE = os.environ.get("STA_BASE_URL", "https://STA_HOST:STA_PORT")
USER = os.environ.get("STA_USER", "admin")
PWD = os.environ.get("STA_PASSWORD", "")
PROFILE = os.path.join(os.path.dirname(__file__), "..", ".pw-sta-profile")


def get_page(p):
    ctx = p.chromium.launch_persistent_context(
        PROFILE, channel="msedge", headless=True, ignore_https_errors=True,
        viewport={"width": 1600, "height": 900}, args=["--ignore-certificate-errors"])
    page = ctx.pages[0] if ctx.pages else ctx.new_page()
    return ctx, page


def login(page) -> bool:
    import ddddocr
    ocr = ddddocr.DdddOcr(show_ad=False)
    for i in range(10):
        page.goto(BASE + "/", wait_until="domcontentloaded")
        page.wait_for_timeout(2500)
        try:
            page.fill('input[name="user"]', USER, timeout=3000)
        except Exception:
            return False
        page.fill('input[name="password"]', PWD, timeout=3000)
        code = ""
        img = page.query_selector("img.uedc-ppkg-login_captcha")
        if img:
            img.screenshot(path="logs/sta_captcha.png")
            with open("logs/sta_captcha.png", "rb") as f:
                code = ocr.classification(f.read())
        print(f"  try{i+1} captcha={code!r}")
        page.fill('input[name="captcha"]', code, timeout=3000)
        try:
            cb = page.query_selector('input[type="checkbox"]')
            if cb and not cb.is_checked():
                cb.check(timeout=1500)
        except Exception:
            pass
        try:
            page.click('button.uedc-ppkg-login_product-submit', timeout=2500)
        except Exception:
            page.keyboard.press("Enter")
        page.wait_for_timeout(3000)
        if page.locator('input[type="password"]').count() == 0:
            print("  STA LOGIN OK →", page.url[:90])
            return True
    return False


def dump(page, tag):
    print(f"---- {tag} URL:", page.url)
    links = page.eval_on_selector_all("a", "els => els.map(e => (e.innerText||'').trim()).filter(t => t && t.length < 20)")
    seen = []
    for l in links:
        if l not in seen:
            seen.append(l)
    print("导航/链接:", seen[:60])
    btns = page.eval_on_selector_all("button, .btn", "els => els.map(e => (e.innerText||'').trim()).filter(t => t && t.length < 20)")
    print("按钮:", sorted(set(btns))[:40])
    page.screenshot(path=f"logs/sta_{tag}.png")
    print(f"截图 logs/sta_{tag}.png")


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "recon"
    os.makedirs("logs", exist_ok=True)
    with sync_playwright() as p:
        ctx, page = get_page(p)
        page.goto(BASE + "/", wait_until="domcontentloaded")
        page.wait_for_timeout(3000)
        if page.locator('input[type="password"]').count() > 0:
            print("未登录，登录 STA…")
            if not login(page):
                print("STA LOGIN FAILED")
                page.screenshot(path="logs/sta_loginfail.png")
                sys.exit(1)
        dump(page, "home")
        if mode == "recon":
            # 尝试直达常用页面
            for path in ["/html/vulnerabilitystrategy.html", "/index.html", "/html/systemmaintain.html"]:
                try:
                    page.goto(BASE + path, wait_until="domcontentloaded", timeout=10000)
                    page.wait_for_timeout(1500)
                    dump(page, path.split("/")[-1])
                except Exception as e:
                    print(path, "ERR", str(e)[:80])
        ctx.close()


if __name__ == "__main__":
    main()
