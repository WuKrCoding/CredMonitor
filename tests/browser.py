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
        hostname_valid=True,
        chain_valid=status != "untrusted",
        verification_error="self-signed certificate" if status == "untrusted" else None,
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

    def test_status_tip_preserves_alignment_and_hides_on_exit(self):
        p = self.page
        card = self.cards.nth(3)
        status = card.locator("[data-status]")
        tip = card.locator('[role="tooltip"]')
        expect(tip).to_be_hidden()
        self.assertNotIn("self-signed certificate", card.inner_text())
        self.cards.first.locator("[data-status]").hover()
        expect(p.locator('[role="tooltip"]:visible')).to_have_count(0)

        def row_positions():
            return self.cards.evaluate_all("""cards => cards.map(card =>
                [...card.querySelectorAll('.info-row, .progress-container, .issuer-info, .last-check')]
                    .map(row => row.getBoundingClientRect().top))""")

        positions = row_positions()
        self.assertEqual(positions, [positions[0]] * 4)
        status.hover()
        expect(tip).to_be_visible()
        expect(tip).to_have_text("self-signed certificate")
        self.assertEqual(row_positions(), positions)
        card.locator("[data-details]").hover()
        expect(tip).to_be_hidden()
        card.locator(".status-value").focus()
        expect(tip).to_be_visible()
        p.keyboard.press("Escape")
        expect(tip).to_be_hidden()

    def test_long_status_tip_on_narrow_screen(self):
        p = self.page
        p.set_viewport_size({"width": 375, "height": 667})
        message = "TLS error <b>test</b> " + "x" * 120
        result = dict(
            id=1,
            domain_name="test.local",
            target_type="dns",
            port=443,
            status="error",
            error=message,
        )
        p.route(
            "**/api/domains/check-all",
            lambda route: route.fulfill(json={"success": True, "results": [result]}),
            times=1,
        )
        self.refresh()
        self.cards.first.locator("[data-status]").hover()
        tip = p.get_by_role("tooltip")
        expect(tip).to_be_visible()
        expect(tip).to_have_text(message)
        self.assertTrue(
            tip.evaluate("""tip => {
            const rect = tip.getBoundingClientRect();
            return rect.left >= 0 && rect.right <= innerWidth &&
                rect.top >= 0 && rect.bottom <= innerHeight &&
                tip.scrollWidth <= tip.clientWidth;
        }""")
        )
        self.refresh()
        expect(p.get_by_role("tooltip")).to_have_count(0)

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
