"""Optional browser test for device management, using only disposable credentials.

    python3 -B -u tests/management_ui.py target/debug/nagiori

Requires the management.py prerequisites plus Python Playwright and Chromium.
Use --screenshots /tmp/nagiori-ui to capture the dashboards at two widths.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import shutil
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from enrollment import denied
from management import console, management_lab


DESKTOP = {"width": 1360, "height": 940}


def button(scope, name):
    return scope.get_by_role("button", name=name, exact=True)


def done(page):
    button(page, "Done").click()
    expect(page.locator("dialog")).to_be_hidden()


def exercise(binary, screenshots):
    with contextlib.ExitStack() as stack:
        lab, origin, port, cli = stack.enter_context(management_lab(binary))
        outbox = lab / "outbox"
        playwright = stack.enter_context(sync_playwright())
        browser = playwright.chromium.launch(executable_path=shutil.which("chromium"))
        stack.callback(browser.close)
        errors = []

        def open_page(state, *args):
            url = stack.enter_context(console(binary, lab, state, *args))
            page = browser.new_page(viewport=DESKTOP, locale="en-US")
            stack.callback(page.close)
            page.set_default_timeout(15000)
            page.on("pageerror", lambda error: errors.append(error))
            try:
                page.goto(url)
            except Exception:
                # Avoid including the session fragment in test diagnostics.
                raise RuntimeError("could not open loopback console") from None
            page.locator("#devices tbody tr").first.wait_for()
            assert not urlsplit(page.url).fragment and urlsplit(url).fragment not in page.content()
            assert page.get_attribute("html", "lang") == "en"
            return page

        owner = open_page("owner", "--owner-origin", origin, "--outbox", outbox)
        publisher = open_page("renew", "--publisher-config", "publisher.json")
        assert not button(publisher, "Issue invitation").is_visible()
        assert not button(owner, "Publish change").is_visible()

        def dashboard(page, role, token):
            for size, viewport in (("mobile", {"width": 360, "height": 800}), ("desktop", DESKTOP)):
                page.set_viewport_size(viewport)
                page.mouse.move(0, 0)
                page.wait_for_function("document.documentElement.scrollWidth <= window.innerWidth")
                assert not page.locator("dialog").is_visible()
                assert token not in page.content() and "PRIVATE KEY" not in page.content()
                if screenshots:
                    page.screenshot(path=screenshots / f"{role}-{size}.png", full_page=True)

        def file(field):
            name = owner.locator("dialog #" + field).inner_text().strip()
            assert Path(name).name == name
            path = outbox / name
            assert path.is_file() and not path.is_symlink()
            return path

        def apply(node, config):
            button(owner, "Issue invitation").click()
            owner.locator('[name="node"]').fill(node)
            button(owner, "Create invitation").click()
            invite = file("file")
            pin = owner.locator("#owner_fingerprint").inner_text().strip()
            token = json.loads(invite.read_bytes())["token"]
            assert token not in owner.content()
            done(owner)
            receipt = json.loads(cli("join", "--state", node, "--config", config,
                                     "--invite-file", invite, "--owner-fingerprint", pin))
            button(publisher, "Refresh").click()
            button(publisher, "Download").wait_for()
            return receipt, token

        receipt, token = apply("tablet", "tablet.json")
        dashboard(publisher, "publisher", token)
        application = lab / "application.json"
        with publisher.expect_download() as transfer:
            button(publisher, "Download").click()
        transfer.value.save_as(application)
        assert json.loads(application.read_bytes())["request_id"] == receipt["request_id"]
        print("PASS   browser invitation, isolated CLI application and verified publisher download")

        button(owner, "Review application").click()
        owner.locator('[name="application"]').set_input_files(application)
        owner.locator('[name="ip"]').fill("10.250.0.6")
        owner.locator('[name="endpoint"]').fill("192.0.2.6:51106")
        owner.locator('[name="groups"]').fill("users")
        button(owner, "Review permissions").click()
        owner.locator('[name="fingerprint"]').fill(receipt["fingerprint"])
        assert "tablet" in owner.locator("dialog").inner_text()
        button(owner, "Sign approval").click()
        manifest, grant = file("manifest"), file("grant")
        done(owner)
        row = owner.locator("#devices tbody tr").filter(has_text="tablet")
        row.wait_for()
        dashboard(owner, "owner", token)
        owner.get_by_role("searchbox").fill("10.250.0.6")
        assert owner.locator("#devices tbody tr").count() == 1
        button(row, "Permissions").click()
        expect(owner.locator("dialog .changes")).to_contain_text("tablet", timeout=15000)
        done(owner)
        owner.get_by_role("searchbox").clear()

        def publish(manifest, grant=None):
            button(publisher, "Publish change").click()
            publisher.locator('[name="manifest"]').set_input_files(manifest)
            if grant:
                publisher.locator('[name="grant"]').set_input_files(grant)
            button(publisher, "Review publication").click()
            button(publisher, "Publish").click()
            done(publisher)

        denied(lab, port, "tablet")
        publish(manifest, grant)
        active = publisher.locator("#devices tbody tr").filter(has_text="tablet")
        active.wait_for()
        status = json.loads(cli("join-status", "--state", "tablet", "--config", "tablet.json",
                                "--snapshot", "initial.json"))
        assert status["status"] == "approved"
        print("PASS   offline review, approval and publication through separate browser sessions")

        button(active, "Disable API").click()
        publisher.locator('[name="confirm"]').fill("tablet")
        button(publisher, "Disable certificates").click()
        done(publisher)
        expect(active).to_contain_text("0 active · 1 disabled", timeout=15000)
        denied(lab, port, "tablet")
        button(row, "Revoke").click()
        owner.locator('[name="confirm"]').fill("tablet")
        button(owner, "Sign revocation").click()
        removal = file("manifest")
        done(owner)
        expect(row).to_have_count(0, timeout=15000)
        publish(removal)
        expect(active).to_have_count(0, timeout=15000)
        denied(lab, port, "tablet")
        print("PASS   browser revocation, denied mTLS, desktop and mobile dashboards")

        apply("reader", "other.json")
        button(publisher, "Reject").click()
        publisher.locator('[name="confirm"]').fill("reader")
        button(publisher, "Reject application").click()
        done(publisher)
        expect(button(publisher, "Reject")).to_have_count(0, timeout=15000)
        status = json.loads(cli("join-status", "--state", "reader", "--config", "other.json"))
        assert status["status"] == "rejected"
        denied(lab, port, "other")
        assert not errors
        print("PASS   rejected application disappears from the browser queue")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", type=Path, nargs="?", default=Path("target/debug/nagiori"))
    parser.add_argument("--screenshots", type=Path, help="Optional dashboard image directory")
    args = parser.parse_args()
    os.umask(0o077)
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    exercise(args.nagiori.resolve(strict=True), args.screenshots)
