# Review access in the local console

**English** · [日本語](console.ja.md)

This guide covers the `--snapshot` viewer. It reads a signed snapshot on a device. You can inspect the network map, device groups, key fingerprints, configuration generation, lease expiration and access rules. You can also preview how a rule change would affect the registered devices.

For invitations, device approval and revocation, see [membership management (G03)](management.md). Development builds offer separate loopback sessions for the offline owner (`--owner-origin` with `--outbox`) and the publisher (`--publisher-config`). A node session cannot switch roles.

For [team access (G04)](organizations.md), `--operator-config` opens a separate loopback console that queries the remote API with its own mTLS certificate. The server assigns `viewer`, `operator` or `administrator` permissions. The session uses public owner keys and opens no node, owner or renewal state.

## Start a disposable Linux demo

Run these commands from the project root. The demo includes a relay address so you can see it in the console. You can leave the relay offline.

```sh
umask 077
lab="$(mktemp -d)/lab"
bin/nagiori demo --dir "$lab" --pq auto --relay 192.0.2.1:52200
bin/nagiori console --state "$lab/admin" --snapshot "$lab/snapshot.json"
```

Open the full URL printed by the command in a browser on the same device. **Keep the URL private.** The part after `#` is a new authentication token for this session. The console removes the token from the address bar and stores it in the tab’s session storage so you can reload the page.

The server listens only on `127.0.0.1` and chooses an available port by default. Keep it local. Do not expose the console through port forwarding or a reverse proxy.

![Network overview for the three devices in the disposable demo](console.png)

The v0.4.1 binaries include the English console shown above. The v0.4.0 binaries use [Japanese labels](console.ja.png).

## Preview a change to SSH access

1. Open **Devices** and select `laptop` to check its groups and key fingerprint. Open **Signatures** to check the generation, expiration time and local approval status. The console does not track live routes or connections.
2. Open **Access control** and edit the first rule, `ssh-admin`. Set **Source** to **All devices** and select **Save to draft**. The first matching rule takes precedence.
3. Select **Review changes**. You should see a new grant from `laptop` to `server` on TCP port 22. If the changes match your intent, select **Download JSON**. Editing the draft again requires another review.
4. The downloaded `network.json` includes the configuration and every device’s public keys. Transfer it to the owner securely and follow the [signing and approval procedure](auto.md). To keep using a relay, [specify the relay when signing](relay.md).

When you finish, press Ctrl+C in the terminal and close the tab. The demo directory contains private keys for every role. Keep it protected until you securely dispose of it.

## What the snapshot viewer can access

The viewer reads only the local node’s state and the snapshot you supply. That snapshot may belong to a newer generation the node has yet to accept. The preview compares your draft with the rules in that snapshot. Use `nagiori review` separately for local approval. Use the CLI for v2 key distribution and rotation.

For each API request, the server checks signatures, generation, expiration and device membership. It binds each review to the signed configuration and the edited rules. The viewer API cannot accept, sign, distribute or apply a configuration. It cannot run privileged commands or return private keys or relay tickets. Local administrators, browser extensions and anyone who can read the console URL are part of the trust boundary.

## Test the console

Run `python3 -B tests/console.py bin/nagiori` to check authentication and export. With Python Playwright and Chromium installed, add `--browser` to exercise the device list, access review and download in a headless browser.
