#!/usr/bin/env python3
"""署名済みの権限追加を両端で確認するオフラインデモ。実際の通信は行わない。"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


NODES = ("admin", "laptop", "server")
ENDS = ("laptop", "server")


def check(condition, message):
    # Keep checks enabled even when Python runs with -O.
    if not condition:
        raise RuntimeError(message)


def demo(nagiori, root):
    def run(command, *args, refusal=None):
        result = subprocess.run(
            [nagiori, command, *args], cwd=root, capture_output=True,
            text=True, encoding="utf-8", timeout=30, check=False,
        )
        if refusal:
            check(result.returncode == 1 and refusal in result.stderr,
                  f"nagiori {command} で想定した拒否理由を確認できませんでした。")
        else:
            check(result.returncode == 0,
                  f"nagiori {command} が失敗しました。v3 対応の実行ファイルを指定してください。")
        return result.stdout

    def status(node):
        return json.loads(run("status", "--state", f"lab/{node}"))

    def verify(node, generation, approved):
        saved = status(node)
        check(saved["pq"] == "auto" and saved["generation"] == generation
              and saved["checkpoint_member"] is True
              and saved["local_policy_accepted"] is approved,
              f"{node} の世代または承認状態が想定と異なります。")

    def issue(generation, config, grant):
        change = {
            "src": "laptop", "dst": "server", "protocol": "tcp",
            "port_start": 22, "port_end": 22, "granted": grant,
        }
        draft = json.loads(run("review", "--state", "lab/owner", "--config", config))
        check(draft["changes"] == [change], "所有者の権限差分が想定と異なります。")
        manifest = f"manifest-{generation}.json"
        snapshot = f"snapshot-{generation}.json"
        renew = status("renew")
        run("sign", "--state", "lab/owner", "--config", config,
            "--generation", str(generation), "--renew-key", renew["public_key"],
            "--renew-pq-key", renew["pq_public_key"], "--out", manifest)
        run("renew", "--state", "lab/renew", "--manifest", manifest, "--out", snapshot)
        reviews = {}
        for node in NODES:
            report = json.loads(run("review", "--state", f"lab/{node}", "--snapshot", snapshot))
            check(report["node"] == node and report["generation"] == generation
                  and report["initial"] is False
                  and report["changes"] == ([change] if node in ENDS else [])
                  and report["approval_required"] is (grant and node in ENDS),
                  f"{node} の権限差分が想定と異なります。")
            reviews[node] = report["digest"]
        return snapshot, reviews

    def accept(node, snapshot, refusal=None):
        run("accept", "--state", f"lab/{node}", "--snapshot", snapshot, refusal=refusal)

    print("ローカル承認のデモ  |  v3  |  オフライン")
    print("一時フォルダー内で3台の端末を模擬します。VPNは起動せず、実際の通信も行いません。")
    run("demo", "--pq", "auto", "--dir", "lab")
    for node in NODES:
        verify(node, 1, True)
    original = "lab/network.json"
    for node, refusal in (("admin", None), ("laptop", "deny")):
        run("eval", "--config", original, "--from", node, "--to", "server",
            "--port", "22", refusal=refusal)
    print("\n1. 第1世代を初期設定として受け入れました。")
    print("   server への SSH（TCP 22）は admin に許可され、laptop は拒否されます。")

    proposed = json.loads((root / original).read_text(encoding="utf-8"))
    laptop = next(n for n in proposed["nodes"] if n["id"] == "laptop")
    laptop["groups"].append("trusted")
    (root / "expanded.json").write_text(json.dumps(proposed), encoding="utf-8")
    expanded, digests = issue(2, "expanded.json", True)
    print("\n2. 所有者が laptop を trusted に追加し、第2世代に署名しました。")
    print("   更新担当者も期限証明を発行しました。nagiori review で確認した変更は1件です。")
    print("   追加  laptop → server  TCP 22（SSH）")

    accept("admin", expanded)
    verify("admin", 2, True)
    for node in ENDS:
        accept(node, expanded, "new access requires local review")
        verify(node, 2, False)
        accept(node, "lab/snapshot.json", "generation rollback")
        verify(node, 2, False)
    print("\n3. 正しく署名されていても、両端は権限の追加を拒否しました。")
    print("   nagiori status で確認した第2世代の状態")
    print("   admin    適用済み（権限に変更なし）")
    print("   laptop   送信側の承認待ち")
    print("   server   受信側の承認待ち")
    print("   両端とも第2世代を記録したため、第1世代への巻き戻しも拒否しました。")

    print("\n4. ここからはデモ内で、各端末の管理者による承認を模擬します。")
    for node in ENDS:
        digest = digests[node]
        print(f"   {node} の管理者が差分を確認し、nagiori approve で承認（照合値の先頭 {digest[:12]}）")
        run("approve", "--state", f"lab/{node}", "--snapshot", expanded, "--digest", digest)
        verify(node, 2, True)
        if node == "laptop":
            run("approve", "--state", "lab/server", "--snapshot", expanded,
                "--digest", digest, refusal="review digest mismatch")
            verify("server", 2, False)
            print("   server は laptop の照合値を使った承認を拒否し、承認待ちのままです。")
    print("   両端で第2世代の設定が承認されました。")

    restricted, _ = issue(3, original, False)
    for node in NODES:
        accept(node, restricted)
        verify(node, 3, True)
    for node in ENDS:
        accept(node, expanded, "generation rollback")
        verify(node, 3, True)
    print("\n5. 第3世代で laptop から server への SSH 権限を取り消しました。")
    print("   制限の強化は追加承認なしで3台に適用され、両端は第2世代への巻き戻しを拒否しました。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", nargs="?", type=Path,
                        default=Path(__file__).resolve().parents[1] / "bin" / "nagiori",
                        help="nagiori 実行ファイル（省略時は bin/nagiori）")
    binary = parser.parse_args().nagiori.resolve()
    try:
        with tempfile.TemporaryDirectory(prefix="nagiori-approval-") as folder:
            demo(binary, Path(folder))
    except subprocess.TimeoutExpired:
        raise SystemExit("中断しました。nagiori の処理が30秒以内に完了しませんでした。") from None
    except RuntimeError as exc:
        raise SystemExit(f"中断しました。{exc}") from None
    except (OSError, ValueError, KeyError, StopIteration, TypeError):
        raise SystemExit("中断しました。実行ファイルと v3 の対応状況を確認してください。") from None
    print("\n確認完了。デモ用の鍵と設定を保存した一時フォルダーを削除しました。")


if __name__ == "__main__":
    main()
