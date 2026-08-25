"""
Use Playwright to capture the real block IP API request from the XDR console.
Navigate to the response/block page, create a block rule, and capture the network request.
"""
import sys, os, json, time, asyncio
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zhulong.config import load_config

cfg = load_config()

async def capture_block_api():
    from playwright.async_api import async_playwright
    
    captured_requests = []
    
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context(
            ignore_https_errors=True,
            viewport={"width": 1920, "height": 1080}
        )
        page = await context.new_page()
        
        # Capture all API requests
        async def on_request(request):
            url = request.url
            if "blockiprule" in url or "response" in url.lower() or "device" in url.lower():
                captured_requests.append({
                    "url": url,
                    "method": request.method,
                    "headers": dict(request.headers),
                    "post_data": request.post_data,
                })
        
        page.on("request", on_request)
        
        # Login
        print("=== Logging in ===")
        await page.goto(cfg.xdr.base_url + "/login", wait_until="networkidle", timeout=60000)
        await asyncio.sleep(3)
        
        # Fill login form
        try:
            await page.fill('input[placeholder*="用户"]', cfg.xdr.username)
            await page.fill('input[placeholder*="密码"]', cfg.xdr.password)
            await asyncio.sleep(1)
            await page.click('button:has-text("登录")')
            await asyncio.sleep(5)
        except Exception as e:
            print(f"  Login form error: {e}")
        
        print(f"  Current URL: {page.url}")
        
        # Navigate to response management page
        print("\n=== Navigating to response/block page ===")
        # Try different URL patterns for the response/block page
        for path in [
            "/apex-business/response/block-ip",
            "/apex-business/response",
            "/apex-business/#/response",
            "/apex-business/#/response/block-ip",
            "/apex-business/response",
        ]:
            try:
                await page.goto(cfg.xdr.base_url + path, wait_until="networkidle", timeout=15000)
                await asyncio.sleep(2)
                if "login" not in page.url.lower():
                    print(f"  Found page: {path}")
                    break
            except:
                pass
        
        print(f"  Current URL: {page.url}")
        
        # Take screenshot
        await page.screenshot(path="logs/block_page.png")
        
        # Try to find and click on block IP related elements
        print("\n=== Looking for block IP elements ===")
        try:
            # Look for buttons or links related to blocking
            elements = await page.query_selector_all('button, a, [role="button"]')
            for el in elements[:30]:
                text = await el.text_content()
                if text and any(kw in text for kw in ["封禁", "阻断", "新增", "添加", "block", "响应"]):
                    print(f"  Found: '{text.strip()}'")
        except Exception as e:
            print(f"  Error: {e}")
        
        # Print all captured requests
        print(f"\n=== Captured {len(captured_requests)} requests ===")
        for req in captured_requests:
            print(f"\n  {req['method']} {req['url']}")
            if req['post_data']:
                print(f"  Body: {req['post_data'][:300]}")
        
        await browser.close()

asyncio.run(capture_block_api())
