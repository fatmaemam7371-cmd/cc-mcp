"""خادم MCP (قراءة فقط) لموقع محكمة النقض، للاستخدام الشخصي بحساب المشترك."""
import asyncio
import os
import secrets
import time
from urllib.parse import urljoin

import httpx
import uvicorn
from bs4 import BeautifulSoup
from mcp.server.mcpserver import MCPServer
from starlette.responses import JSONResponse

BASE_URL = os.getenv("CC_BASE_URL", "https://cc.gov.eg")
LOGIN_URL = os.getenv("CC_LOGIN_URL", "https://cc.gov.eg/login")
EMAIL = os.getenv("CC_EMAIL", "")
PASSWORD = os.getenv("CC_PASSWORD", "")
MCP_AUTH_TOKEN = os.getenv("MCP_AUTH_TOKEN", "")
DELAY = float(os.getenv("CC_DELAY", "3"))        # ثوانٍ بين الطلبات

ALLOWED = {httpx.URL(BASE_URL).host, httpx.URL(LOGIN_URL).host}
mcp = MCPServer("cc-eg")
lock = asyncio.Lock()
client: httpx.AsyncClient | None = None
last_request = 0.0


async def guard(request: httpx.Request):
    """يمنع إرسال أي طلب (ومنه التحويلات) خارج الموقع، ويبطئ المعدل."""
    global last_request
    if request.url.host not in ALLOWED or request.url.scheme != httpx.URL(BASE_URL).scheme:
        raise ValueError("رابط خارج الموقع المسموح")
    await asyncio.sleep(max(0, last_request + DELAY - time.monotonic()))
    last_request = time.monotonic()


def needs_login(response: httpx.Response) -> bool:
    soup = BeautifulSoup(response.text, "html.parser")
    return "/login" in response.url.path or bool(soup.select_one("input[type=password]"))


async def login():
    if not EMAIL or not PASSWORD:
        raise ValueError("اضبط CC_EMAIL و CC_PASSWORD")
    page = await client.get(LOGIN_URL)
    page.raise_for_status()
    field = BeautifulSoup(page.text, "html.parser").select_one("input[type=password]")
    form = field.find_parent("form") if field else None
    if form is None:
        raise ValueError("لم يُعثر على نموذج دخول عادي (قد يعتمد على JavaScript)")
    data = {i["name"]: i.get("value", "") for i in form.select("input[type=hidden][name]")}
    email_field = form.select_one("input[type=email][name], input[type=text][name]")
    data[email_field["name"] if email_field else "email"] = EMAIL
    data[field.get("name", "password")] = PASSWORD
    result = await client.post(urljoin(str(page.url), form.get("action") or str(page.url)), data=data)
    result.raise_for_status()
    if needs_login(result):
        raise ValueError("فشل تسجيل الدخول: راجع البيانات أو خطوة التحقق في الموقع")


async def get(url: str, params: dict | None = None) -> httpx.Response:
    global client
    async with lock:
        try:
            if client is None:
                client = httpx.AsyncClient(timeout=30, follow_redirects=True,
                                           event_hooks={"request": [guard]})
                try:
                    await login()
                except Exception:
                    await client.aclose()
                    client = None
                    raise
            response = await client.get(url, params=params)
            if needs_login(response):  # انتهت الجلسة
                await login()
                response = await client.get(url, params=params)
            response.raise_for_status()
        except httpx.HTTPError as e:
            raise ValueError(f"تعذر الوصول إلى الموقع: {type(e).__name__}") from e
    if needs_login(response):
        raise ValueError("الصفحة تطلب تسجيل الدخول")
    return response


async def fetch(url: str, params: dict | None = None) -> dict:
    response = await get(url, params)
    soup = BeautifulSoup(response.text, "html.parser")
    for tag in soup(["script", "style", "nav", "header", "footer", "form"]):
        tag.decompose()
    body = soup.select_one("main") or soup.body or soup
    links = {urljoin(str(response.url), a["href"]): a.get_text(" ", strip=True)
             for a in body.select("a[href]")}
    return {
        "url": str(response.url),
        "text": body.get_text("\n", strip=True)[:20000],
        "links": [{"url": u, "title": t} for u, t in links.items()
                  if t and httpx.URL(u).host in ALLOWED][:50],
    }


@mcp.tool()
async def get_search_forms(url: str = "/judgments_search") -> dict:
    """يعرض نماذج البحث وحقولها وروابط الصفحة. جرّب أيضاً /advanced_search.
    استخدمها قبل search لمعرفة المسار وأسماء الحقول."""
    response = await get(urljoin(BASE_URL, url))
    soup = BeautifulSoup(response.text, "html.parser")
    forms = []
    for form in soup.select("form"):
        fields = []
        for f in form.select("input[name], select[name], textarea[name]"):
            if f["name"] == "_token":
                continue
            item = {"name": f["name"], "label": f.get("placeholder", "")}
            if f.name == "select":
                item["options"] = {o.get("value", ""): o.get_text(strip=True)
                                   for o in f.select("option")[:60]}
            fields.append(item)
        forms.append({"path": urljoin(str(response.url), form.get("action") or str(response.url)),
                      "method": form.get("method", "get").lower(), "fields": fields})
    links = {urljoin(str(response.url), a["href"]): a.get_text(" ", strip=True)
             for a in soup.select("a[href*=search]")}
    return {"forms": forms, "search_links": links}


@mcp.tool()
async def search(path: str, params: dict[str, str]) -> dict:
    """تنفيذ بحث (GET) بالمسار وأسماء الحقول التي أعادتها get_search_forms."""
    return await fetch(urljoin(BASE_URL, path), params)


@mcp.tool()
async def read_page(url: str) -> dict:
    """قراءة صفحة واحدة (مبدأ أو حكم) من موقع محكمة النقض."""
    return await fetch(urljoin(BASE_URL, url))


class BearerAuth:
    def __init__(self, app, token: str):
        self.app = app
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            given = dict(scope["headers"]).get(b"authorization", b"")
            if not secrets.compare_digest(given, self.expected):
                await JSONResponse({"error": "unauthorized"}, status_code=401)(scope, receive, send)
                return
        await self.app(scope, receive, send)


if __name__ == "__main__":
    if not MCP_AUTH_TOKEN:
        raise SystemExit("Set MCP_AUTH_TOKEN first")
    app = mcp.streamable_http_app(host="0.0.0.0", stateless_http=True)
    uvicorn.run(BearerAuth(app, MCP_AUTH_TOKEN), host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
