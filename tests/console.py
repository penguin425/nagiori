"""Loopback management console integration. Use disposable generated keys only."""
import argparse
import contextlib
import http.client
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit


def browser_check(url, original, screenshot):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=shutil.which("chromium"))
        page = browser.new_page(viewport={"width": 1392, "height": 954}, locale="en-US")
        page.set_default_timeout(6000)
        errors = []
        page.on("pageerror", lambda error: errors.append(error))
        page.goto(url)
        page.wait_for_selector("#overview")
        assert page.inner_text(".brand").strip() == "nagiori" and page.title() == "Overview | nagiori"
        assert page.get_attribute("html", "lang") == "en"
        assert page.inner_text("#overview h1") == "Network overview"
        assert page.inner_text("#map-count") == "3 devices · 3 groups"
        assert re.search(r"[A-Z][a-z]{2} \d{1,2}, \d{4}, \d{2}:\d{2}", page.inner_text("#facts"))
        assert "#" not in page.url and page.inner_text("#local-name") == "admin"
        if screenshot:
            page.screenshot(path=screenshot, full_page=True)
        page.reload()
        page.wait_for_selector("#overview")
        nav = page.get_by_role("navigation", name="Main navigation")
        nav.get_by_role("button", name="Devices").click()
        page.get_by_role("searchbox", name="Search by name, IP or group").fill("laptop")
        assert page.inner_text("#filtered-count") == "1"
        page.get_by_role("button", name="laptop", exact=True).click()
        assert "Key fingerprint" in page.inner_text("#identity")
        page.get_by_role("button", name="Close").click()
        nav.get_by_role("button", name="Signatures").click()
        assert "Approved" in page.inner_text("#signature")
        assert "adaptive" in page.inner_text("#signature")
        assert "Authorized peer relay" in page.inner_text("#signature")
        assert "1,048,576 B/s" in page.inner_text("#signature")
        nav.get_by_role("button", name="Access control").click()
        # Follow the SSH example in the console guide, then discard the draft.
        page.get_by_role("button", name="Edit ssh-admin").click()
        page.get_by_role("combobox", name="Source").select_option(label="All devices")
        page.get_by_role("button", name="Save to draft").click()
        page.get_by_role("button", name="Review changes").click()
        page.wait_for_selector("#preview")
        assert page.locator("#effects tbody tr").count() == 1
        assert page.locator("#effects tbody td").all_inner_texts() == ["Granted", "laptop", "server", "TCP 22"]
        page.get_by_role("button", name="Discard draft").click()
        page.get_by_role("button", name="Discard", exact=True).click()
        assert page.is_hidden("#preview") and page.inner_text("#draft-state") == "Signed"
        page.get_by_role("button", name="Add rule").click()
        page.fill("#rule-id", "web-review")
        page.select_option("#rule-src", "group:users")
        page.select_option("#rule-dst", "group:servers")
        page.select_option("#rule-protocol", "tcp")
        page.fill("#rule-port", "8443")
        page.check('input[value="allow"]')
        page.get_by_role("button", name="Save to draft").click()
        page.get_by_role("button", name="Review changes").click()
        page.wait_for_selector("#preview")
        impact = page.inner_text("#effects")
        assert all(word in impact for word in ("Granted", "8443", "laptop", "server")), impact
        with page.expect_download() as info:
            page.get_by_role("button", name="Download JSON").click()
        draft = json.loads(info.value.path().read_bytes())
        assert draft["nodes"] == original["nodes"]
        assert draft["policy"]["rules"][-1]["id"] == "web-review"
        for width in (360, 448):
            page.set_viewport_size({"width": width, "height": 800})
            page.wait_for_function("document.documentElement.scrollWidth <= window.innerWidth")
        assert not errors, errors
        browser.close()
        print("PASS   English console, device details, mobile width, access changes, exported public keys")


def check(url, lab, args):
    parts = urlsplit(url)
    assert parts.hostname == "127.0.0.1" and len(parts.fragment) == 64
    auth = {"Authorization": "Bearer " + parts.fragment}

    def api(status, path="network", data=None, headers=None):
        with contextlib.closing(http.client.HTTPConnection(parts.hostname, parts.port, timeout=6)) as client:
            client.request("POST" if data else "GET", "/api/" + path,
                           body=json.dumps(data) if data else None,
                           headers={"Content-Type": "application/json", **(auth if headers is None else headers)})
            response = client.getresponse()
            assert response.status == status, (path, response.status)
            assert "no-store" in response.getheader("Cache-Control")
            assert "frame-ancestors 'none'" in response.getheader("Content-Security-Policy")
            return json.loads(response.read())

    original = json.loads((lab / "network.json").read_bytes())
    unauthorized = api(401, headers={})
    assert unauthorized["error"] == "Authentication required."
    api(403, headers={**auth, "Origin": "https://example.invalid"})
    api(403, headers={**auth, "Host": "example.invalid"})
    base = api(200)
    assert base["node"] == "admin" and base["relay"] == "192.0.2.1:52200"
    assert base["path_policy"] == "adaptive" and base["payload_version"] == 5
    assert base["peer_relay"] == {"node": "admin", "bytes_per_second": 1048576}
    assert base["local_policy_accepted"] and base["profile"] == "auto"
    assert all(len(n["fingerprint"]) == 64 and "public_key" not in n for n in base["network"]["nodes"])
    draft = {"digest": base["digest"], "policy": base["network"]["policy"]}
    rule = draft["policy"]["rules"][0]
    rule["src"] = "group:users"
    review = api(200, "review", draft)
    assert {change["granted"] for change in review["changes"]} == {True, False}
    api(409, "export", draft)
    draft["review"] = review["digest"]
    exported = api(200, "export", draft)
    assert exported == {**original, "policy": draft["policy"]}
    rule["port"] = 8443
    api(409, "export", draft)
    if args.browser:
        browser_check(url, original, args.screenshot)
    (lab / "snapshot.json").write_bytes(b"{}")
    unavailable = api(503)
    assert "Cannot verify the configuration" in unavailable["error"]
    print("PASS   loopback auth, reviewed download, stale draft and invalid signed state rejected")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("--screenshot")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        lab = Path(tmp) / "lab"
        subprocess.run([args.binary, "demo", "--pq", "auto", "--relay", "192.0.2.1:52200",
                        "--path-policy", "adaptive", "--peer-relay", "admin",
                        "--peer-relay-bytes-per-second", "1048576", "--dir", lab], check=True)
        state = lab / "admin" / "state.json"
        initial = state.read_bytes()
        with subprocess.Popen([args.binary, "console", "--state", lab / "admin",
                               "--snapshot", lab / "snapshot.json"],
                              stdout=subprocess.PIPE, text=True) as server:
            try:
                check(server.stdout.readline().strip(), lab, args)
                assert state.read_bytes() == initial
            finally:
                server.terminate()


if __name__ == "__main__":
    main()
