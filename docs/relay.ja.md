# NAT配下での接続と中継

[English](relay.md) · **日本語**

v3で中継先を署名対象に含めると、端末は外向きに接続して鍵を交換し、直結できる組だけデータを直接送る。UDPのポート転送設定は不要。中継は1ネットワークに1台で、各端末から同じIPv4・ポートのTCPとUDPに到達できることが前提となる。UDP全面遮断、IPv6専用回線、HTTPプロキシのみの環境には対応しない。

以下は従来の直結優先の手順。更新済みのauto構成では、所有者の `sign` に `--path-policy relay-allowed`、`--path-policy relay-only`、`--path-policy adaptive` のいずれかを追加して[経路方針を明示](paths.ja.md#署名済み経路方針)できる。adaptiveでは両経路を測定し、直結できても中継を選ぶことがある。relay-onlyでは直結を使わない。direct-onlyでは中継を指定せず固定エンドポイントを使う。

専用中継に加えて1台の端末に転送を許可する場合は、[端末中継の設定と同意](paths.ja.md#端末中継)を確認する。ログの `mode=peer-relay` は端末中継、`mode=relay` は専用中継を表す。

## Linuxの隔離試験を実行する

[READMEのLinux試験環境](../README.ja.md)に加え、iptables とカーネルのSNAT機能が必要。3台に独立した送信元アドレス変換を設定し、別の名前空間で中継を起動する。テスト用アドレスと秘密鍵はその試験中だけ使用する。

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py bin/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py bin/nagiori --relay-only
```

最初の試験は直結、直結の遮断による中継への切り替え、直結の復旧の順に、同じTCP接続と外側UDPのカウンターを調べる。次の試験は直接探索を無効にし、鍵更新の前後とも中継だけを使うことを確認する。

## 役割を分けて構成する

以下は隔離した検証網での例。文書用の `192.0.2.1` を検証網内の中継ホストのアドレスに置き換える。中継の外部公開は前提にしていない。

1. [v3登録手順](auto.ja.md)で各端末の鍵を登録し、所有者が `network.json` を確認する。端末数は2〜16、MTUは576〜1280。各端末の `endpoint` はネットワーク内で重複しない論理宛先で、IPはNATの外から到達可能である必要はない。ポートはその端末でUDPをバインドできる番号にする。外側経路の既知のMTUは内側を16バイト単位に切り上げて153バイトを足した値以上が必要になる。
2. 管理者が信頼できる場所で中継用チケットを生成する。中継には `tickets/relay.json` だけ、各端末には自身の `tickets/<id>.ticket` だけを、別の認証・暗号化済み経路で渡す。鍵ファイルの内容をチャットやログに貼らない。LinuxとmacOSでは本人所有のディレクトリを0700、各ファイルを0600にする。Windowsでは所有者本人だけにフルコントロールを与えた、継承のないDACLが必要。
3. 所有者が中継先と鍵更新間隔を含めて署名する。以下は初回の例。後の世代でも中継を使うときは毎回 `--relay` を指定する。中継先と鍵更新間隔は `network.json` には含まれない。

```sh
umask 077
bin/nagiori relay-init --config network.json --dir tickets
bin/nagiori review --state owner --config network.json
bin/nagiori sign --state owner --config network.json --generation 1 \
  --renew-key "$(jq -er .public_key renew-public.json)" \
  --renew-pq-key "$(jq -er .pq_public_key renew-public.json)" \
  --relay 192.0.2.1:52200 --rekey-seconds 120 --out manifest.json
```

中継ホストでは、管理権限のない専用アカウントで起動する。中継に所有者の秘密鍵や端末の状態は不要。

```sh
bin/nagiori relay --listen 192.0.2.1:52200 --tickets relay.json
```

更新者が `manifest.json` から期限証明を発行し、端末へ配布する。

```sh
bin/nagiori renew --state renew --manifest manifest.json --out snapshot.json
```

端末側の例では `admin` を状態ディレクトリにしている。初回の受理前に `review` に表示される中継先、登録内容、実際の通信権限を照合する。初回の許可範囲は端末承認の基準になる。

```sh
bin/nagiori review --state admin --snapshot snapshot.json
bin/nagiori accept --state admin --snapshot snapshot.json
bin/nagiori up --state admin --snapshot snapshot.json --ticket admin.ticket --dry-run
```

Linuxでは[専用TUNランチャーの例](../crates/net/README.ja.md)に従って起動する。[Windows・macOS](desktop.ja.md)では実接続の権限を用意し、上の最後のコマンドから `--dry-run` を外す。直接探索を許可しない端末は `--relay-only` を付ける。中継先が未署名の場合、チケットを指定しても中継モードは開始しない。

## 監視・更新・停止

- 端末の標準エラー出力で `auto-key peer=… serial=…`、`path peer=… mode=relay`、`mode=direct` を確認する。`status` と管理画面に表示される中継先は署名済み設定で、現在の接続状態は示さない。
- 中継経由の鍵交換は直結中も必要。両端が同じ署名世代で、相互に接続を試みて初めて成功する。再起動直後など、相手の次の更新時刻まで待つ場合がある。鍵は最後に成功した交換の開始から更新間隔の3倍以内に失効する。通信断や切り替え時にはパケット損失が起こり得る。
- チケットは暗号化されずに保存される。再発行は新しいディレクトリに行い、対象端末のチケットと対応する中継の登録をそろえて入れ替え、関連プロセスを再起動する。一覧を丸ごと差し替えた場合は全端末に再配布する。中継は起動時にのみ登録を読み込む。中継先の変更時も署名・再配布と端末の再起動が必要。
- チケットは中継利用を認証する。端末を失効させるには[署名済み構成の変更](operations.ja.md)も必要。中継は両端の外側アドレス、ID、時刻、通信量を把握でき、誤った候補を通知したり通信を妨げたりできる。中継がTLSを終端したり、WireGuardの復号鍵を受け取ったりする処理はない。

時間制限と認証手順は[鍵交換用のTCP中継](rendezvous.ja.md)と[UDPの経路選択](paths.ja.md)を参照。
