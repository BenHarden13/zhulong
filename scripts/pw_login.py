# -*- coding: utf-8 -*-
"""Playwright 辅助：登录 XDR 并直达目标路由（会话持久化到 .pw-profile）。
用法：
    python scripts/pw_login.py <目标路由> <截图文件名>
例：
    python scripts/pw_login.py /apex-business/settings/open-auth-code logs/pw_authcode.png
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from playwright.sync_api import sync_playwright

BASE = os.environ.get("XDR_BASE_URL", "https://XDR_HOST:XDR_PORT")
USER = os.environ.get("XDR_USER", "admin")
PWD = os.environ.get("XDR_PASSWORD", "")
PROFILE = os.path.join(os.path.dirname(__file__), "..", ".pw-profile")


def login_flow(page) -> bool:
    """识别登录表单并提交（ddddocr 识别验证码，最多 10 轮）。"""
    import ddddocr
    ocr = ddddocr.DdddOcr(show_ad=False)
    for i in range(10):
        page.goto(BASE + "/", wait_until="domcontentloaded")
        page.wait_for_timeout(2500)
        try:
            page.fill('input[name="user"]', USER, timeout=3000)
        except Exception:
            return False  # 不是登录页
        page.fill('input[name="password"]', PWD, timeout=3000)
        img = page.query_selector("img.uedc-ppkg-login_captcha")
        code = ""
        if img:
            img.screenshot(path="logs/pw_captcha.png")
            with open("logs/pw_captcha.png", "rb") as f:
                code = ocr.classification(f.read())
        print(f"  try{i+1} captcha={code!r}")
        page.fill('input[name="captcha"]', code, timeout=3000)
        try:  # 勾选用户协议
            cb = page.query_selector('input[type="checkbox"]')
            if cb and not cb.is_checked():
                cb.check(timeout=1500)
        except Exception:
            pass
        try:
            page.click('button:has-text("立即登录")', timeout=2500)
        except Exception:
            page.click('button[type="submit"]', timeout=2000)
        page.wait_for_timeout(3000)
        if page.locator('input[type="password"]').count() == 0:
            print("  LOGIN OK →", page.url[:80])
            return True
    return False


def main():
    route = sys.argv[1] if len(sys.argv) > 1 else "apex-business/settings/open-auth-code"
    route = "/" + route.lstrip("/").replace("C:/Program Files/Git/", "")
    shot = sys.argv[2] if len(sys.argv) > 2 else "logs/pw_page.png"
    os.makedirs("logs", exist_ok=True)
    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            PROFILE, channel="msedge", headless=True,
            ignore_https_errors=True,
            viewport={"width": 1600, "height": 900},
            args=["--ignore-certificate-errors"])
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        # 先直接访问目标路由：已有会话则直达
        page.goto(BASE + "/", wait_until="domcontentloaded")
        page.wait_for_timeout(3000)
        if page.locator('input[type="password"]').count() > 0:
            print("未登录，执行登录流程")
            if not login_flow(page):
                print("LOGIN FAILED")
                page.screenshot(path="logs/pw_loginfail.png")
                sys.exit(1)
        # 前端路由跳转（SPA 服务端不认深链）
        page.evaluate(f"window.history.pushState({{}}, '', '{route}');"
                      f"window.dispatchEvent(new PopStateEvent('popstate'))")
        page.wait_for_timeout(3000)
        # 处理首次登录向导：优先跳过，否则连点下一步
        for _ in range(12):
            skipped = False
            for sel in ['button:has-text("跳过")', 'button:has-text("跳过引导")', 'button:has-text("不再提示")',
                        '.wizard-close', 'button[aria-label="Close"]', 'button:has-text("完成")']:
                try:
                    page.click(sel, timeout=1000)
                    skipped = True
                    break
                except Exception:
                    continue
            if skipped:
                page.wait_for_timeout(1200)
                continue
            try:
                page.click('button:has-text("下一步")', timeout=1200)
                page.wait_for_timeout(800)
            except Exception:
                break
        page.wait_for_timeout(2000)
        page.screenshot(path=shot, full_page=False)
        print("URL:", page.url)
        print("SHOT:", shot)
        body = page.inner_text("body")[:3000]
        print("----PAGE TEXT----")
        print(body)
        ctx.close()


if __name__ == "__main__":
    main()
