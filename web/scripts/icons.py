"""Render the app icons and the social preview from public/favicon.svg with headless Chromium.
Usage (from web/): python scripts/icons.py   (needs `pip install playwright` + `playwright install chromium`)
Writes public/icon-32.png, apple-touch-icon.png (180), icon-192.png, icon-512.png, icon-maskable-512.png, og.png (1280x640).
"""
import asyncio, pathlib, tempfile
from playwright.async_api import async_playwright

WEB = pathlib.Path(__file__).resolve().parent.parent
PUB = WEB / "public"
SVG = (PUB / "favicon.svg").read_text(encoding="utf8")
FONT = (WEB / "node_modules/@fontsource-variable/source-serif-4/files/source-serif-4-latin-opsz-normal.woff2").as_uri()
FONT_I = (WEB / "node_modules/@fontsource-variable/source-serif-4/files/source-serif-4-latin-opsz-italic.woff2").as_uri()

ICONS = [("icon-32.png", 32, False), ("apple-touch-icon.png", 180, False), ("icon-192.png", 192, False),
         ("icon-512.png", 512, False), ("icon-maskable-512.png", 512, True)]


def icon_html(size, maskable):
    # maskable: full-bleed ink, the mark inside the 80% safe zone; others: the rounded tile itself
    inner = SVG.replace('<rect width="64" height="64" rx="14" fill="#0F1A2A"/>', "") if maskable else SVG
    pad = round(size * 0.16) if maskable else 0
    return (f'<html><body style="margin:0;background:{"#0F1A2A" if maskable else "transparent"}">'
            f'<div style="width:{size}px;height:{size}px;box-sizing:border-box;padding:{pad}px">'
            f'{inner.replace("<svg ", f"<svg width=\"{size - 2 * pad}\" height=\"{size - 2 * pad}\" ", 1)}</div></body></html>')


PATTERN = (PUB / "pattern.svg").as_uri()

# social preview: navy plate, the converging-arrows lattice dissolving from the right, mark + wordmark, red rule
OG = f"""<html><head><style>
@font-face {{ font-family: S; src: url({FONT}) format('woff2'); font-style: normal; font-weight: 200 900; }}
@font-face {{ font-family: S; src: url({FONT_I}) format('woff2'); font-style: italic; font-weight: 200 900; }}
body {{ margin: 0; width: 1280px; height: 640px; background: #0F1A2A; font-family: S, Georgia, serif; color: #F2F5F9; overflow: hidden; position: relative; }}
.lattice {{ position: absolute; right: -40px; top: -60px; width: 720px; height: 760px; background: url({PATTERN}) 0 0 / 160px 160px;
  opacity: .55; -webkit-mask-image: linear-gradient(to right, transparent 0%, #000 70%); mask-image: linear-gradient(to right, transparent 0%, #000 70%); }}
.rule {{ position: absolute; left: 0; right: 0; bottom: 0; height: 10px; background: #E2363C; }}
.txt {{ position: absolute; left: 96px; top: 92px; width: 660px; }}
.brand {{ display: flex; gap: 22px; align-items: center; }}
.brand span {{ font-size: 26px; color: #A9B6C8; font-style: italic; }}
h1 {{ font-size: 104px; line-height: 1; margin: 40px 0 26px; letter-spacing: -.015em; font-weight: 700; }}
p {{ font-size: 32px; line-height: 44px; margin: 0; color: #D5DDE8; }}
.chains {{ position: absolute; left: 96px; bottom: 64px; font-size: 24px; color: #A9B6C8; font-style: italic; }}
.chains b {{ color: #E2363C; font-style: normal; }}
</style></head><body><div class="lattice"></div>
<div class="txt"><div class="brand">{SVG.replace('<svg ', '<svg width="84" height="84" ', 1)}<span>public case files, updated every few minutes</span></div>
<h1>Drainer Watch</h1><p>Wallet drainers caught on chain: who took the money, where it went, and what can still be frozen.</p></div>
<div class="chains"><b>●</b> Ethereum · BNB Chain · Base · TRON</div><div class="rule"></div>
</body></html>"""


async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch()
        for name, size, mask in ICONS:
            pg = await b.new_page(viewport={"width": size, "height": size})
            await pg.set_content(icon_html(size, mask))
            await pg.screenshot(path=str(PUB / name), omit_background=not mask)
            await pg.close()
        pg = await b.new_page(viewport={"width": 1280, "height": 640})
        with tempfile.TemporaryDirectory() as d:  # a file page so the local font loads
            f = pathlib.Path(d) / "og.html"
            f.write_text(OG, encoding="utf8")
            await pg.goto(f.as_uri())
            await pg.evaluate("document.fonts.ready")
            await pg.wait_for_timeout(300)
            await pg.screenshot(path=str(PUB / "og.png"))
        await b.close()
    print("wrote", ", ".join(n for n, *_ in ICONS), "og.png")

asyncio.run(main())
