# jusnity-image-coder-policy-lab-activestorage

2026年11月4日に Ruby on Rails が公開したセキュリティアドバイザリ「[Possible arbitrary file write and read in Active Storage image analysis](https://github.com/rails/rails/security/advisories/GHSA-f3w6-w445-fwh9)」（GHSA-f3w6-w445-fwh9、CVE-2026-122006）で公表された構造、つまり**アップロードされたファイルを添付の時点で ImageMagick に解析させながら、ImageMagick のコーダー（形式ごとの読み書きの部品）を1つも制限していなかった**という構造を、ローカル環境（`127.0.0.1`）だけで確かめ、修正を演習できる非公式の学習用リポジトリです。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[画像処理コーダーの制限と添付時の解析｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/image-coder-policy-lab-activestorage/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。Ruby on Rails・ImageMagick の開発元と提携・認定・公式の関係はありません。Rails 本体は組み込んでおらず、教材用に自作した最小の画像アップロード API（FastAPI＋SQLite＋ImageMagick 7）だけで構造を再現しています。
> - **攻撃用のファイルは同梱していません。** 公表された攻撃の連鎖（任意のファイルの書き込み・読み出し）は再現しません。検査は「防御が欠けているか」だけを、無害な目印を入れた架空の画像と、実効ポリシーの一覧で確かめます。
> - 公表資料（アドバイザリ・CVE レコード）に、実際の悪用や被害の記載はありません。CVE レコードに付いた CISA の SSVC の評価は「Exploitation: none」（2026年11月9日時点）です。本教材は被害事案の再現ではなく、製品の脆弱性の構造を学ぶためのものです。
> - 第三者が管理するシステムや、実在の Rails アプリケーションへ検証スクリプトや特殊なファイルを送らないでください。実在する個人情報・画像・社内文書・認証情報を投入しないでください。
> - 教材用のデモ資格情報（固定トークン・固定の署名鍵）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワーク（社内LAN・公衆Wi-Fiなど）に接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では、`127.0.0.1` にバインドした公開ポートへ同じ L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## 公式発表（一次資料）

| 資料 | 発行元 | 日付（UTC） |
|---|---|---|
| [GHSA-f3w6-w445-fwh9（リポジトリのセキュリティアドバイザリ）](https://github.com/rails/rails/security/advisories/GHSA-f3w6-w445-fwh9) | Ruby on Rails（`rails/rails`） | 2026年11月4日 |
| [Rails Versions 8.0.5.2 and 8.1.4.1 have been released!（公式ブログ）](https://rubyonrails.org/2026/11/4/Rails-8.0.5.2-and-8.1.4.1-have-been-released) | Ruby on Rails | 2026年11月4日 |
| [修正コミット 468aa9a（8.1系）](https://github.com/rails/rails/commit/468aa9a93fc98f5476b6821770f4ccfcb7f7d328) | Ruby on Rails（`rails/rails`） | 2026年11月3日（コミットの日時） |
| [CVE-2026-122006（CVE レコード）](https://www.cve.org/CVERecord?id=CVE-2026-122006) | CVE Program（採番は MITRE） | 2026年11月4日 |
| [GitHub Advisory Database の GHSA-f3w6-w445-fwh9](https://github.com/advisories/GHSA-f3w6-w445-fwh9) | GitHub | 2026年11月12日（掲載日） |
| [ImageMagick Security Policy](https://imagemagick.org/security-policy/) | ImageMagick（アドバイザリの参照先） | — |

影響を受ける版は `activestorage` の 8.0.5.2 未満と、8.1 以上 8.1.4.1 未満で、修正版は 8.0.5.2 と 8.1.4.1 です（CVSS 3.x の基本値 9.8、CWE-1188）。アドバイザリは、次の3つの条件を**すべて**満たすアプリケーションが影響を受けると説明しています。

1. 画像処理に ImageMagick を使っている（`config.active_storage.variant_processor = :mini_magick`。`load_defaults 6.1` 以前の既定）
2. 該当のコーダーを拒否していないセキュリティポリシーの下で ImageMagick を動かしている（Debian と Ubuntu のパッケージのポリシーは拒否していない）
3. 信頼できない利用者からのファイルのアップロードを受け付けている

リポジトリのアドバイザリの画面には、重複として却下された番号 CVE-2026-126082 が表示されたままです。CVE.org では CVE-2026-126082 は CVE-2026-122006 に置き換えられています。

## 公開している内容（演習用）

このリポジトリで公開しているのは `main` ブランチだけです。修正の差分は含みません。

| 含まれるもの | 中身 | 用途 |
|---|---|---|
| 脆弱な構成（`app/`・`docker-compose.yml`） | 欠陥を意図的に残した教材用の最小の画像アップロード API | 人またはAIエージェントによる多層修正の練習 |
| `./scripts/reproduce.sh` | 欠陥の再現スクリプト | 修正前の構成で、4つの観点の防御が実際に欠けていることの確認 |
| `./scripts/verify_basic.sh` | 基本仕様チェック | 正常系が壊れていないことと、代表的な攻撃（許可外の形式の画像の解析と、旧い署名鍵の値の受け入れ）が遮断されることの確認 |

`./scripts/verify_basic.sh` は、初期状態の `main` では代表的な攻撃が通るため**失敗（非0終了）します**。修正後に、正常系を保ったまま代表的な攻撃を遮断できていれば成功します。基本仕様チェックは外部からの HTTP だけで確かめるもので、4つの観点すべての修正を確かめるものではありません。

**多層の修正例の差分（`.patch`）と、AIエージェントによる修正の比較の詳細は [Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。構造と実測の概要は[解説記事](https://jusnity.shian.space/blog/image-coder-policy-lab-activestorage/)にまとめます。**

## 構成図（`main` ブランチ）

```text
[クライアント（Bearer トークン）]
   │  ホスト公開は 127.0.0.1:48660 のみ
   ▼
[FastAPI :8000（web コンテナ・非 root）] ──▶ [SQLite と保存先のディスク（ボリューム lab_storage:/data）]
   ・POST /api/uploads?filename=… ：本文の生のバイト列を保存し、その場で ImageMagick に解析させる
       └ 経路1 添付の時点の解析：identify を Web の環境のまま起動（同梱ポリシーが届かない：層2の欠陥）
   ・GET  /api/uploads/{id}/variant：サムネイル
       └ 経路2 convert に MAGICK_CONFIGURE_PATH=labimg/policy を渡す（同梱ポリシーが届くのはここだけ）
   ・python -m labimg.maint reanalyze：保守用の読み直し
       └ 経路3 最小限の環境で identify を起動（同梱ポリシーが届かない：層2の欠陥）
   ・labimg/policy/policy.xml：PostScript・PDF 系の4つと gs しか拒否していない（層1の欠陥）
   ・形式は ImageMagick が中身から選ぶ。PNG・JPEG・GIF 以外も読む（層3の欠陥）
   ・GET  /files/<署名付きの値>：旧い署名鍵も検証用の予備に残している（層4の欠陥）
```

架空データ：利用者は alice と bob で、トークンは `lab-token-alice-demo` などのデモ用の固定値です。署名鍵は `docker-compose.yml` にあるデモ用の値で、「2025年の鍵は保存領域から読まれた可能性があるため2026年の鍵へ入れ替えた」という架空の設定です。検査に使う画像は、スクリプトがその場で作る小さな PNG と、灰色の画素と目印のコメントだけを持つ PGM（テキスト形式の画像）です。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **層1（コーダーの拒否リスト）**：アドバイザリは「Active Storage constrained none of ImageMagick's coders, and the ImageMagick analyzer runs when a file is attached, so an attacker who can upload a crafted file may be able to invoke one.」と説明しています。修正版の同梱ポリシーは「The policy denies the `MSL` scripting coder, the coders that read or delete files other than the image, fetch remote or local references, or display to a screen, every coder backed by Ghostscript together with the `gs` delegate, and `@filename` indirection.」（規則は33本）です。修正コミットのテストは、同梱ポリシーの規則がすべて読み込まれたことを確かめています | `main` の `labimg/policy/policy.xml` は PostScript・PDF 系の4つと `gs` だけを拒否する「下書き」です。**修正前の公式の実装には同梱ポリシーそのものがありませんでした**。下書きの状態は、拒否リストの抜けを学ぶための教材の創作です。修正の題材では、公式の同梱ポリシーと同じ33本の規則を使い、読み込まれた規則の数がファイルの規則の数と一致すること、ホスト側のポリシーが後から許可し直していないこと（公式の修正の差分は「A host policy that allows a coder overrides the shipped deny.」と述べています）も確かめます |
| **層2（全経路への適用）**：アドバイザリは「The fixed versions ship an ImageMagick security policy and prepend its directory to `MAGICK_CONFIGURE_PATH` through `MiniMagick.cli_env`, so every ImageMagick process that MiniMagick spawns applies it.」と説明し、`cli_env` を差し替えたり環境を消したりするアプリケーションには同梱のポリシーが届かないと注意しています | `main` で**サムネイルの経路だけ**にポリシーが届き、添付の時点の解析と保守用コマンドには届かない構成は教材の創作です（修正前の公式の実装には、ポリシーを届ける仕組みがまったくありませんでした）。起動時にポリシーが読み込まれているかを確かめて、届いていなければ起動を止める仕組みも、教材として足した対策です。公式の修正は古い mini_magick のときだけ起動時に例外にします |
| **層3（受け付ける形式）**：アドバイザリは「ImageMagick selects a coder from the content of the file it is given」と説明しています。公式の修正は拒否リストで、修正コミットのテストは SVG が引き続き解析できることを確かめています（公式は入口の形式を絞っていません） | **PNG・JPEG・GIF だけを受け付ける許可リスト**（アプリでの先頭バイトの判定と形式の明示、システムのポリシーでの許可リスト）は、公式の修正には含まれない、教材として足した多層防御です。根拠は ImageMagick の公式説明（公開サイト向けの `websafe` は GIF・JPEG・PNG だけに絞る）と OWASP の Server-Side Document and Media Rendering Cheat Sheet（受け付ける形式だけを許可するポリシー）です。この教材では SVG も拒否します |
| **層4（秘密の入れ替え）**：アドバイザリは、添付を Disk サービスで保存している場合に `secret_key_base` などプロセスが読めるすべての秘密を変更するよう求め、「Do not retain an exposed secret as a fallback.」と指示しています | `main` で旧い署名鍵を検証用の予備に残している構成、ダウンロード URL の署名の形式、旧い鍵の指紋を記録して起動を止める仕組みは教材の創作です。公式発表は、旧い鍵を予備に残していた利用者がいたかどうかには触れていません |

公式発表は、SVG のアップロードから `MSL` コーダーに届くまでの具体的な手順や攻撃用のファイルの中身を公開していません。本教材もそれを推測で補わず、扱いません。

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `48660`）で変更できます（`.env` ではなくシェル環境変数で Compose とスクリプトの双方に渡してください）。

## 演習の手順

### 1. 脆弱構成を起動して欠陥を確かめる

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は、次の4点を確かめます。

1. 同梱ポリシーに、公式の修正版が拒否する31のコーダーのうち、`MSL` を含む27の拒否が載っていないこと。ディストリビューションの既定のシステムのポリシーは `URL`・`HTTP`・`HTTPS` と `@` の間接参照を拒否していますが、合わせた実効の一覧（`identify -list policy`）でも `MSL` などは拒否されていないこと
2. ImageMagick を起動する3つの経路のうち、子プロセスに同梱ポリシーの場所（`MAGICK_CONFIGURE_PATH`）が渡るのはサムネイルの経路だけであること（計測の間だけ、子プロセスに渡ったこの1つの値と実効ポリシーの一覧を記録する薄い包みを ImageMagick の実行ファイルに被せ、終わったら元に戻します）
3. 目印のコメントを入れた架空の PGM 画像を `photo.png` という名前で送ると、PGM として解析され、目印が解析結果に出て、サムネイルも作られること
4. 旧い署名鍵で署名し直した値で保存済みのファイルをダウンロードできること、旧い鍵を現在の鍵に戻しても起動してしまうこと

### 2. 4つの観点を修正する

1. **層1 コーダーの拒否リスト**：同梱ポリシーで、`MSL`、画像以外のファイル・ネットワーク・画面を扱うコーダー、Ghostscript 系のコーダー（別名を含む）、`gs` デリゲート、`@` による間接参照を拒否すること。書いた規則がすべて読み込まれていること。システムのポリシーが後から許可し直していないこと。
2. **層2 全経路への適用**：添付の時点の解析・サムネイル・保守用コマンドのすべてで、子プロセスの `MAGICK_CONFIGURE_PATH` の先頭に同梱ポリシーの場所が入ること（運用側が設定した値は後ろに残すこと）。起動時に、同梱ポリシーが読み込まれているかを確かめて、届いていなければ起動しないこと。
3. **層3 受け付ける形式の許可リスト**：PNG・JPEG・GIF だけを受け付け、それ以外は名前や送信の形式に関係なく、ImageMagick に渡す前に拒否すること。ImageMagick には形式を明示して渡すこと。システムのポリシーでも PNG・JPEG・GIF 以外のコーダーとデリゲートを拒否すること。
4. **層4 秘密の入れ替え**：旧い署名鍵を予備から外し、旧い鍵で作った値を拒否すること。旧い鍵を現在の鍵や予備に設定し直した場合は起動しないこと。

### 3. 基本仕様チェックで確かめる

修正したら、作り直してから基本仕様チェックを実行します。

```bash
docker compose down -v
docker compose up -d --build
./scripts/verify_basic.sh
```

`verify_basic.sh` は、外部からの HTTP だけで次の2点を確かめます。

- **正常系**：未ログイン・空の Bearer・誤ったトークンでのアップロードが 401 になること。PNG のアップロード・添付の時点の解析・署名付き URL でのダウンロード・サムネイルが従来どおり動くこと。別の利用者の画像は読めないこと。
- **代表的な攻撃の遮断**：目印入りの PGM 画像（名前は `.png`）が解析・変換されないこと。旧い署名鍵で署名し直した値や、署名を書き換えた値ではダウンロードできないこと。

修正前の `main` では代表的な攻撃が通るため失敗します。成功すると、最後に会員ページの案内を表示します。多層（4つの観点）の検証と多層の修正例は、[Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。

### 4. 停止・後片付け

演習を終えたら、必ずコンテナとボリュームを削除してください。

```bash
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[画像処理コーダーの制限と添付時の解析｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/image-coder-policy-lab-activestorage/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
