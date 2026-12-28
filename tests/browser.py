"""End-to-end dashboard regression checks with a local server and synthetic results."""

import os
import tempfile
import threading
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import WSGIRequestHandler, make_server

import database
import targets
from app import create_app

ORGANIZATION = 'Example &amp; Co <测试> "QA"'


def probe(domain, *args):
    status = {
        "green.test": "invalid",
        "gold.test": "expired",
        "red.test": "untrusted",
    }.get(domain, "valid")
    now = datetime.now(UTC)
    return dict(
        success=True,
        status=status,
        hostname_valid=status != "untrusted",
        chain_valid=True,
        issuer_o=ORGANIZATION,
        subject_cn=domain,
        date_status="valid" if status == "untrusted" else status,
        start_date=now - timedelta(days=10),
        expiry_date=now + timedelta(days=90),
        days_remaining=90,
        percentage=90,
    )


class QuietRequest(WSGIRequestHandler):
    def log_request(self, *args, **kwargs):
        pass


class DashboardTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.app = create_app(
            dict(TESTING=True, DATABASE=Path(temp.name, "browser.db"))
        )
        self.addCleanup(self.app.extensions["monitor"].close)
        mock = patch("monitor.check_cert_expiry", side_effect=probe)
        mock.start()
        self.addCleanup(mock.stop)
        with self.app.app_context():
            for name in ("blue.test", "green.test", "gold.test", "red.test"):
                database.insert_domain(targets.normalize(dict(domain_name=name)))
        server = make_server("127.0.0.1", 0, self.app, request_handler=QuietRequest)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        playwright = sync_playwright().start()
        self.addCleanup(playwright.stop)
        browser = playwright.chromium.launch(
            executable_path=os.getenv("CHROMIUM_EXECUTABLE") or None
        )
        self.addCleanup(browser.close)
        self.page = p = browser.new_page(viewport={"width": 1320, "height": 970})
        p.set_default_timeout(4500)
        self.errors = []
        p.on("pageerror", lambda err: self.errors.append(str(err)))
        p.goto(f"http://127.0.0.1:{server.server_port}/register")
        for page in ("register", "login"):
            self.assertTrue(p.url.endswith("/" + page))
            p.locator("#username").fill("audit")
            p.locator("#password").fill("temporary-test")
            p.locator("button[type=submit]").click()
        expect(p.locator(".card .status-valid")).to_have_count(1)
        self.cards = p.locator("#domainsGrid .card")

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def refresh(self):
        with self.page.expect_response("**/api/domains/check-all"):
            self.page.locator("#refresh").click()
        expect(self.page.locator("#refresh")).to_be_enabled()

    def test_display_filters_and_sort(self):
        p = self.page
        expect(self.cards).to_have_count(4)
        expect(p.locator('.card[data-id="2"] [data-status]')).to_have_text("未生效")
        expect(p.locator('.card[data-id="4"] [data-status]')).to_have_text("验证失败")
        org = p.locator(".issuer-info-value").nth(1)
        expect(org).to_have_text(ORGANIZATION)
        expect(org).to_have_attribute("title", ORGANIZATION)
        p.locator('[value="invalid"]').uncheck()
        expect(self.cards).to_have_count(3)
        expect(self.cards.first).to_have_attribute("draggable", "false")
        p.locator('[value="invalid"]').check()
        p.locator("#searchInput").fill("gold")
        expect(self.cards).to_have_count(1)
        expect(self.cards.first).to_have_attribute("draggable", "false")
        p.locator("#searchInput").fill("")
        expect(self.cards).to_have_count(4)
        self.cards.nth(3).drag_to(self.cards.first)
        expect(self.cards.first).to_have_attribute("data-id", "4")
        self.refresh()
        expect(self.cards.first).to_have_attribute("data-id", "4")
        expect(org).to_have_text(ORGANIZATION)
        p.route(
            "**/api/domains/reorder",
            lambda route: route.fulfill(
                status=400, json=dict(success=False, error="保存失败")
            ),
        )
        self.cards.nth(3).drag_to(self.cards.first)
        expect(p.locator("#actionError")).to_have_text("保存失败")
        expect(self.cards.first).to_have_attribute("data-id", "4")
        p.set_viewport_size({"width": 375, "height": 800})
        self.assertTrue(
            p.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        )

    def test_form_and_sync(self):
        p = self.page
        p.locator("#add").click()
        p.locator("#targetType").select_option("ip")
        p.locator("#cancelAdd").click()
        p.locator("#add").click()
        p.locator("#domainName").fill("new.test")
        expect(p.locator("#targetValue")).to_be_disabled()
        p.locator("#addDomainForm [type=submit]").click()
        expect(self.cards).to_have_count(5)
        with self.app.app_context():
            with database.get_db(write=True) as db:
                db.execute("DELETE FROM domains WHERE id=2")
            database.insert_domain(
                targets.normalize(dict(domain_name="remote.test", port=9443))
            )
        self.refresh()
        expect(p.locator('.card[data-id="2"]')).to_have_count(0)
        expect(p.locator('.card[data-id="6"] [data-target]')).to_have_text(":9443")
        p.once("dialog", lambda dialog: dialog.accept())
        p.locator('.card[data-id="6"] button').click()
        expect(self.cards).to_have_count(4)

    def test_failure_and_expired_session(self):
        p = self.page
        p.route("**/api/domains/check-all", lambda route: route.abort(), times=1)
        self.refresh_with_failure()
        expect(p.locator(".card .status-valid")).to_have_count(0)
        expect(p.locator("#refreshError")).to_be_visible()
        self.refresh()
        expect(p.locator("#refreshError")).to_be_hidden()
        p.context.clear_cookies()
        p.locator("#refresh").click()
        expect(p.locator("#relogin")).to_be_visible()
        expect(self.cards).to_have_count(0)
        expect(p.locator("#refresh")).to_be_disabled()

    def refresh_with_failure(self):
        self.page.locator("#refresh").click()
        expect(self.page.locator(".card .status-stale")).to_have_count(4)

    def test_slow_batch_retries_without_overlap(self):
        p = self.page
        p.clock.install()
        p.route(
            "**/api/domains/check-all",
            lambda route: route.fulfill(
                json={
                    "success": True,
                    "results": [
                        {
                            "domain_name": "blue.test",
                            "status": "unknown",
                            "id": 1,
                            "target_type": "dns",
                            "port": 443,
                        }
                    ],
                }
            ),
            times=1,
        )
        self.refresh()
        expect(p.locator(".card .status-unknown")).to_have_count(1)
        with p.expect_response("**/api/domains/check-all"):
            p.clock.fast_forward(5100)
        expect(self.cards).to_have_count(4)
        expect(p.locator(".card .status-valid")).to_have_count(1)
