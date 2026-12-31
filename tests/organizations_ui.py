"""Optional Chromium test for scoped team access with disposable mTLS identities.

    python3 -B -u tests/organizations_ui.py target/debug/nagiori

Requires the organizations.py prerequisites plus Python Playwright and Chromium.
Use --screenshots /tmp/nagiori-team to capture the dashboards at two widths.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import shutil
import time
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from management import console
from management_ui import DESKTOP, button, done
from organizations import fingerprint, operator_console, organization_lab, report_laptop


def exercise(binary, screenshots):
    with contextlib.ExitStack() as stack:
        lab, origin, _, cli = stack.enter_context(organization_lab(binary))
        invite = json.loads(cli("invite", "--state", "owner", "--node", "tablet", "--origin",
                                origin, "--out", "tablet.invite"))
        receipt = json.loads(cli("join", "--state", "tablet", "--config", "tablet.json",
                                 "--invite-file", "tablet.invite",
                                 "--owner-fingerprint", invite["owner_fingerprint"]))
        token = json.loads((lab / "tablet.invite").read_bytes())["token"]
        playwright = stack.enter_context(sync_playwright())
        browser = playwright.chromium.launch(executable_path=shutil.which("chromium"))
        stack.callback(browser.close)
        errors = []

        def open_page(session, role):
            url = stack.enter_context(session)
            page = browser.new_page(viewport=DESKTOP, locale="en-US")
            stack.callback(page.close)
            page.set_default_timeout(20000)
            page.on("pageerror", lambda e: errors.append(e))
            try:
                page.goto(url)
            except Exception:
                raise RuntimeError("could not open loopback console") from None
            page.locator("#devices tbody tr").first.wait_for()
            assert not urlsplit(page.url).fragment and urlsplit(url).fragment not in page.content()
            expect(page.locator("#role")).to_have_text(role)
            expect(page.locator("#network")).to_contain_text("demo")
            expect(page.locator("#network")).to_contain_text("lab")
            expect(page.locator("#devices thead")).to_contain_text("Last report")
            expect(page.locator("#devices .report")).to_have_text(["No report"] * 3)
            expect(page.locator("#reports")).to_contain_text("cannot confirm tunnel activity")
            return page

        def capture(page, name):
            for size, viewport in (("mobile", {"width": 360, "height": 800}), ("desktop", DESKTOP)):
                page.set_viewport_size(viewport)
                page.mouse.move(0, 0)
                page.wait_for_function("document.documentElement.scrollWidth <= window.innerWidth")
                assert token not in page.content() and "PRIVATE KEY" not in page.content()
                if screenshots:
                    page.screenshot(path=screenshots / f"{name}-{size}.png", full_page=True)

        viewer = open_page(operator_console(binary, lab, "viewer"), "Viewer")
        expect(viewer.locator("#applications")).to_contain_text("tablet")
        for name in ("Download", "Reject", "Disable API", "Team access", "Audit log",
                     "Publish change", "Permissions", "Issue invitation"):
            expect(button(viewer, name)).to_have_count(0)
        capture(viewer, "viewer")
        operator = open_page(operator_console(binary, lab, "operator"), "Operator")
        for name in ("Team access", "Audit log", "Publish change", "Permissions"):
            expect(button(operator, name)).to_have_count(0)
        with operator.expect_download() as transfer:
            button(operator, "Download").click()
        document = lab / "application.json"
        transfer.value.save_as(document)
        assert json.loads(document.read_bytes())["request_id"] == receipt["request_id"]
        button(operator, "Reject").click()
        operator.locator('[name="confirm"]').fill("tablet")
        button(operator, "Reject application").click()
        done(operator)
        expect(operator.locator("#pending")).to_have_text("0")
        laptop = operator.locator("#devices tbody tr").filter(has_text="laptop")
        report_laptop(lab, cli)
        button(operator, "Refresh").click()
        expect(laptop.locator(".report")).to_contain_text("Current · #1")
        expect(laptop.locator(".report small")).to_have_count(2)
        capture(operator, "reports")

        # A renewed lease changes the snapshot even at the same generation.
        # Ensure the second lease is issued later than the first.
        issued = json.loads((lab / "snapshot.json").read_bytes())["lease"]["issued"]
        if int(time.time()) == issued:
            time.sleep(1)
        cli("renew", "--state", "renew", "--manifest", "manifest.json", "--out", "renewed.json")
        cli("publish", "--state", "renew", "--config", "publisher.json")
        button(operator, "Refresh").click()
        expect(laptop.locator(".report")).to_contain_text("Stale · #1")
        button(laptop, "Disable API").click()
        operator.locator('[name="confirm"]').fill("laptop")
        button(operator, "Disable certificates").click()
        done(operator)
        expect(laptop).to_contain_text("0 active · 1 disabled")
        expect(laptop.locator(".report")).to_have_text("No report")
        print("PASS   opt-in report, stale report on lease renewal and removal after API suspension")
        print("PASS   viewer sees the queue, operator downloads, rejects and disables device API access")

        admin = open_page(operator_console(binary, lab, "admin"), "Administrator")
        expect(button(admin, "Publish change")).to_have_count(0)
        button(admin, "Team access").click()
        own = admin.locator("#admins tbody tr").filter(has_text=fingerprint(lab, "admin"))
        expect(own).to_contain_text("Your certificate")
        expect(own.locator("button")).to_have_count(0)
        spare = fingerprint(lab, "spare")
        target = admin.locator("#admins tbody tr").filter(has_text=spare)
        button(admin, "Add access").click()
        admin.locator('[name="fingerprint"]').fill(spare)
        admin.locator('select[name="role"]').select_option("viewer")
        button(admin, "Review role").click()
        expect(admin.locator("dialog")).to_contain_text(spare)
        admin.locator('[name="confirm"]').fill("0" * 64)
        button(admin, "Confirm role").click()
        expect(admin.locator("#error")).to_contain_text("does not match")
        expect(target).to_have_count(0)
        admin.locator('[name="confirm"]').fill(spare)
        button(admin, "Confirm role").click()
        done(admin)
        expect(target).to_contain_text("Viewer")
        button(target, "Change role").click()
        admin.locator('select[name="role"]').select_option("operator")
        button(admin, "Review role").click()
        admin.locator('[name="confirm"]').fill(spare)
        button(admin, "Confirm role").click()
        done(admin)
        expect(target).to_contain_text("Operator")
        session = open_page(operator_console(binary, lab, "spare"), "Operator")
        button(target, "Retire").click()
        admin.locator('[name="confirm"]').fill(spare)
        button(admin, "Retire access").click()
        done(admin)
        expect(target).to_contain_text("Retired")
        expect(target.locator("button")).to_have_count(0)
        button(session, "Refresh").click()
        expect(session.locator("#content")).to_be_hidden(timeout=20000)
        expect(session.locator("#alert")).to_be_visible()
        capture(admin, "team")
        button(admin, "Audit log").click()
        expect(admin.locator("#audit")).to_contain_text(fingerprint(lab, "admin"))
        expect(admin.locator("#audit")).to_contain_text(fingerprint(lab, "operator"))
        capture(admin, "audit")
        print("PASS   fingerprint confirmation, grant, role change, retirement and audit visibility")

        publisher = open_page(console(binary, lab, "renew", "--publisher-config", "publisher.json",
                                      "--organization", "demo"), "Publisher")
        expect(button(publisher, "Publish change")).to_be_visible()
        button(publisher, "Team access").click()
        expect(publisher.locator("#admins")).to_contain_text(spare)
        for name in ("Add access", "Change role", "Retire"):
            expect(button(publisher, name)).to_have_count(0)
        button(publisher, "Audit log").click()
        expect(publisher.locator("#audit")).to_contain_text(fingerprint(lab, "admin"))
        assert not errors
        print("PASS   publisher inspects roles and audit records, desktop and mobile layouts fit")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", type=Path, nargs="?", default=Path("target/debug/nagiori"))
    parser.add_argument("--screenshots", type=Path, help="Optional dashboard image directory")
    args = parser.parse_args()
    os.umask(0o077)
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    exercise(args.nagiori.resolve(strict=True), args.screenshots)
