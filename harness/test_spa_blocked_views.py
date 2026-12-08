"""VG-5: a declared view answered by a WAF block page is labelled blocked, not guarded."""
import asyncio
import unittest

from harness.spa_navigation import crawl_views
from harness.test_intermediary_block import CLOUDFLARE_BLOCK
from harness.test_spa_declared_views import _FakeApp, view_key


class _TextApp(_FakeApp):
    """_FakeApp plus the page text a view shows (`texts`: view key -> text)."""

    def __init__(self, *a, texts=None, **kw):
        super().__init__(*a, **kw)
        self.texts = texts or {}

    async def text(self):
        return self.texts.get(view_key(self.cur), "")


class BlockedViewLabelTests(unittest.TestCase):
    def _crawl(self, text):
        views = {"/": (["/about"], []), "/about": ([], []), "/reports": ([], [])}
        app = _TextApp(views, "[{path: 'about'}, {path: 'reports'}]",
                       statuses={"/reports": 403}, texts={"/reports": text})
        return asyncio.run(crawl_views(app, "http://desk.test/",
                                       in_scope=lambda u: "desk.test" in u, declared_views=5))

    def test_a_waf_block_page_is_labelled_blocked_not_guarded_by_the_app(self):
        res = self._crawl(CLOUDFLARE_BLOCK)
        self.assertEqual(res.guarded, ["/reports -> blocked by Cloudflare (status 403)"])
        self.assertEqual(res.declared, [])

    def test_an_app_403_keeps_the_status_label(self):
        # Negative control: the application's own 403 is labelled as before.
        res = self._crawl("<h1>Forbidden</h1>")
        self.assertEqual(res.guarded, ["/reports -> status 403"])
