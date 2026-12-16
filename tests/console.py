"""Loopback management console integration. Use disposable generated keys only."""
import argparse
import contextlib
import http.client
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit


def browser_check(url, original, screenshot):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=shutil.which("chromium"))
        page = browser.new_page(viewport={"width": 1392, "height": 954}, locale="ja-JP")
        page.set_default_timeout(6000)
        errors = []
        page.on("pageerror", lambda error: errors.append(error))
        page.goto(url)
        page.wait_for_selector("#overview")
        assert page.inner_text(".brand").strip() == "nagiori" and "nagiori" in page.title()
        assert "#" not in page.url and page.inner_text("#local-name") == "admin"
        if screenshot:
            page.screenshot(path=screenshot, full_page=True)
        page.reload()
        page.click('[data-page="devices"]')
        page.fill("#filter", "laptop")
        page.click('[data-page="access"]')
        page.click("#add-rule")
        page.fill("#rule-id", "web-review")
        page.select_option("#rule-src", "group:users")
        page.select_option("#rule-dst", "group:servers")
        page.select_option("#rule-protocol", "tcp")
        page.fill("#rule-port", "8443")
        page.check('input[value="allow"]')
        page.click("#editor [type=submit]")
        page.click("#review")
        page.wait_for_selector("#preview")
        impact = page.inner_text("#effects")
        assert all(word in impact for word in ("8443", "laptop", "server")), impact
        with page.expect_download() as info:
            page.click("#export")
        draft = json.loads(info.value.path().read_bytes())
        assert draft["nodes"] == original["nodes"]
        assert draft["policy"]["rules"][-1]["id"] == "web-review"
        page.set_viewport_size({"width": 360, "height": 800})
        page.wait_for_function("document.documentElement.scrollWidth <= window.innerWidth")
        assert not errors, errors
        browser.close()
        print("PASS   Chromium overview, mobile width, permission diff, exported public keys")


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
    api(401, headers={})
    api(403, headers={**auth, "Origin": "https://example.invalid"})
    api(403, headers={**auth, "Host": "example.invalid"})
    base = api(200)
    assert base["node"] == "admin" and base["relay"] == "192.0.2.1:52200"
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
    api(503)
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
                        "--dir", lab], check=True)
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
