# linc

[English](README.md)

**Apple Silicon macOS (`arm64-apple-darwin`) 向けに Mach-O 実行ファイル・`.dylib` 共有ライブラリ・`.app` バンドルを直接出力する、ゼロ依存・LLM 向けフラット SSA コンパイラ。**

> [!WARNING]
> **実験的・未監査のコンパイラ**: `linc` は設計検証および個人開発向けの実験プロジェクトです。C や Zig に近い**手動メモリ管理モデル**（所有権チェッカ・GC なし。ゼロコストの静的メモリ安全検査と `--debug-checks` 実行時ガードを搭載）を採用しており、形式検証やセキュリティ監査は受けていません。信頼できない入力の処理や、本番環境のセキュリティ境界には使用しないでください。

<p align="center">
  <img src="docs/linc-cockpit-ja-demo.gif" alt="LincCockpit 日本語 UI 純 linc 製 .dylib プラグインのライブホットスワップ実演" width="860" />
  <br />
  <sub><em>LincCockpit</em> — 純 <code>linc</code> 製 macOS アプリ（<code>WKWebView</code> ＋ SQLite ＋ <code>Contents/Frameworks/</code> 内の純 <code>linc</code> 製 <code>.dylib</code> プラグイン 3 本を <code>dlclose → dlopen</code> でライブ差し替え）。<strong>アニメ GIF（止まっている場合はクリックで再生 / Click to play）</strong></sub>
</p>

---

## なぜ `linc` を作ったのか

既存のプログラミング言語やコンパイラ基盤の多くは、「人間が書く・人間が読む（ネストした式、暗黙の型推論、人間によるコードレビュー）」と巨大な汎用バックエンド（LLVM）を前提に設計されています。しかしコードの書き手が LLM に移ると、詰まりどころが反転します。曖昧な構文や遅いビルド確認ループは生成精度を落とし、人間による全行レビューも破綻します。

`linc` はこの前提に対して、意図的に極端な設計点を試すコンパイラです。

1. **フラット SSA をそのままソース言語にする** — 1 行 1 命令、式のネストなし、双方向型推論なし、可変ローカル変数の代わりに明示的なブロック引数、そして `eff[pure]` / `eff[io]` の明示的な副作用注釈。人間向けの高級言語ではなく、LLM が直接書くためのテキスト形式 SSA 言語として割り切っています。
2. **100ms 未満の爆速ビルド・約 16 KiB の極小バイナリ・ARM64 Mach-O 直出し** — 標準ライブラリのみの純 Rust（外部 Cargo クレート 0）で、SSA 最適化器、レジスタ割付、2 パス ARM64 命令エンコーダ、Mach-O（`MH_EXECUTE` / `MH_DYLIB`、`LC_DYLD_CHAINED_FIXUPS`、`LC_DYLD_EXPORTS_TRIE`、`LC_RPATH`、`LC_LOAD_WEAK_DYLIB`、`LC_SYMTAB`）、`.app` バンドル生成まで完結します。`clang`・`gcc`・`ld`・LLVM・`lldb` は不要です。コールド状態からの通しビルド（構文解析 → 静的検査 → 最適化 → Mach-O 出力 → `codesign -s -`）は単体 CLI で **約 19〜27 ms**（`rustc -O3` の **5.9〜11.6 倍速**）、複数モジュールの AppKit/pthread GUI アプリでも **約 61〜63 ms**（**4.2 倍速**）。生成バイナリも単体 CLI で **約 16.3 KiB**（16.7 KB・同等プログラムの `rustc -O3` バイナリ比 **約 28〜29.6 分の 1**）、ネイティブ GUI / Metal / WKWebView アプリ本体でも **約 34〜52 KiB** に収まります。
3. **機械処理しやすい高速フィードバック** — `linc check --json` は静的な SSA・型・副作用・メモリ安全検査、埋め込み `test` の実行、`pre`/`post` 契約に対する軽量な境界値反例探索を行い、構造化 JSON 診断（`code` / `file` / `line` / `fix_hint` / `counterexample`）を返します。`linc verify` は指定入力に対する参照 VM と直接出力した ARM64 ネイティブ実行ファイルの出力一致を検証します。
4. **エコシステムを作り直さず macOS ネイティブ基盤へ直結** — Darwin ARM64 の C / Objective-C ABI（`f32`/`f64`/NEON `v128`、狭幅 C 整数、可変長引数 `...`、HFA / GPR / `x8` 構造体値渡し・返却、`extern static`、`extern weak`）に対応しており、純 `.linc` モジュールから AppKit・Metal・WebKit・SQLite3・Security/Keychain・GCD・POSIX を直接呼び出せます。

### 意図的な非目標（やらないこと）

- **形式証明システムではない**: `pre`/`post` 契約は参照 VM での軽量な境界値反例探索と、任意の `--debug-checks` 実行時トラップで検査します。SMT ソルバや数学的な健全性証明ではありません。`linc verify` も実行した入力での出力一致を確認するものであり、全入力での同値性証明ではありません。
- **所有権・GC ベースの言語（Rust 等）の置き換えではない**: C / ObjC ABI 連携や LLM の生成しやすさを優先し、借用チェッカや GC を持たない手動メモリ管理（`mem.alloc` / `i64` ポインタ）を採用しています。その代わりに、リリース時オーバーヘッドゼロの静的メモリ安全検査（スタック流出・定数境界外・構造体取り違え・二重解放/UAF）、`--debug-checks` での動的境界・確保/解放/リーク箇所追跡、参照 VM の厳格な領域検査、および境界検査付き `@MemSpan` を組み合わせて安全性を高めています。
- **LLM 生成精度の大規模定量ベンチは未実施**: コンパイラ・標準ライブラリ・macOS 実動アプリはエンドツーエンドで動作しますが、「同じ仕様を LLM に書かせたとき `linc` が Rust / C よりどれだけバグを減らせるか」の対照実験は今後の課題です。

---

## `.linc` の雰囲気

```linc
module bad_contract_demo

# Deliberately missing `pre gt.i64 %den 0` (allows div-by-zero and negative results violating `post ge.i64 %ret 0`)
fn @safe_ratio(%num:i64, %den:i64) -> i64 eff[pure]
  pre ge.i64 %num 0
  post ge.i64 %ret 0
  block @entry
    %q:i64 = div.i64 %num %den
    ret.i64 %q
end
```

`./bin/linc check examples/bad_contract.linc --json` を実行すると非ゼロ終了し、最小反例付きの JSON 診断（`@safe_ratio(0, 0)` の `E_CONTRACT_COUNTEREXAMPLE`）を即座に返します。文法・命令一覧・`linc.toml` スキーマは [`docs/LANGUAGE.md`](docs/LANGUAGE.md)、ループ・再帰・契約・埋め込みテストを含む完全な例は [`examples/fibonacci_recursion.linc`](examples/fibonacci_recursion.linc) を参照してください。

---

## 現在動作しているもの

- **コンパイラ本体（`src/`、外部クレート 0 の純 Rust 約 4.0 万行）**:
  `ir/`（フラット SSA IR・JSON 診断）、`frontend/`（パーサ、べき等フォーマッタ `canon` / `canon --write`、エイリアス付き `import ... as ...`、`pub` 可視性、全単射マングリング、任意の `.linc-cache/`）、`sema/`（SSA 支配・型・副作用検査、ゼロコスト静的メモリ安全検査、C-ABI 構造体レイアウト、Darwin ARM64 ABI 計画）、`opt/`（インライン展開、定数畳み込み、DSE、Store-to-Load 転送、LICM、ループ回転、If 変換、NEON ペアロード最適化）、`vm/`（`Static`/`Heap`/`FrameLocal` 領域検査付きの決定論的参照 VM・契約ファザー）、`arm64/`（GPR＋統合 FP/NEON リニアスキャン割付、命令選択、LSE アトミック、`--debug-checks` 時の動的境界検査・512 スロット スピンロック確保/解放/リーク箇所追跡・`__TEXT` バックトレース）、`macho/`（`MH_EXECUTE` / `MH_DYLIB` 直接出力）、`project.rs`（`linc.toml`）、`bundle.rs`（`.app` バンドル生成・TN2206 内側から外側への `codesign -s -`）。
- **22 本の階層化標準ライブラリ（`std/*.linc`）**（`linc std-index [module] [--json]` で全公開シンボル一覧を照会可能）:
  - **Tier 0（純粋 / VM 検証可能）**: `result`, `mem`（`@Arena`・エンディアン/範囲操作・境界検査付き `@MemSpan`）, `str`
  - **Tier 1（Darwin POSIX・数値計算・並行処理・ランタイム）**: `sys`（`c_realloc`/`open`/`flock`/`ftruncate`/`clock_gettime`/`mmap`/`madvise`/`pread`/`posix_memalign`/`phys_footprint` 含む）, `math`（`libm`・純 `linc` IEEE-754 `f16`/`bf16` <-> `f32`・`Xoshiro256**` PRNG）, `bufio`, `json_dom`, `sync`, `dl`, `gcd`, `block`, `compression`
  - **Tier 2（macOS フレームワーク・サービス）**: `objc`, `cf`, `cg`（ImageIO・`CGBitmapContext`・描画・角丸 `CGPath` 含む）, `appkit`（`NSWindow`＆最小サイズ・`NSView`＆オートリサイズ・`NSControl` target/action・`NSColor`・`NSFont`・`NSMenu`・`NSStatusBar`・`NSTimer`・`NSScreen`・`NSEvent`・`NSGraphicsContext`・`NSRunningApplication` 含む）, `metal`（コンピュート・`NoCopy` バッファ・スレッドグループ共有メモリ・バリア・Blit・`MTLSharedEvent`・`MTLIOCommandQueue`）, `sqlite`, `security`, `json`, `http`, `webkit`（`WKWebView`・ナビゲーション/履歴＆`WKBackForwardList`・`WKNavigationDelegate`・`WKScriptMessageHandler`・ポート不要で ES Modules/`fetch`/WASM/メディアを静的配信するディレクトリ `WKURLSchemeHandler`・自動再生設定）
- **実動ショーケースアプリ（`examples/apps/`）**:
  - `linc_v1_showcase` — AppKit `NSWindow`・`NSMenu`・リサイズ対応 Retina `CAMetalLayer` を備えた複数モジュール `.app`
  - `linc_cockpit` — ハイブリッド `WKWebView`（日英切替・ライト/ダーク対応 UI）＋ `Contents/Frameworks/` 内の純 `linc` 製 `.dylib` プラグイン 3 本を `@rpath` でライブ差し替え
  - `linc_metal_gpu` / `linc_metal_window` — Apple Silicon Metal コンピュートシェーダと 60fps ゼロコピー `MTLBuffer` -> `CGImageCreate` 描画
  - `linc_live_studio` — 4 コア ロックフリー `pthread` ＋ ARMv8.1 LSE アトミック 3D レイトレーサ（AppKit 操作付き）
  - `linc_kv_httpd` — `/usr/lib/libsqlite3.dylib` 連携のマルチスレッド ループバック HTTP/1.1 サーバ
  - `linc_webview_demo` — ネイティブ `WKWebView` ＋ `WKScriptMessageHandler` 連携デモ（`NSView` 左下原点の上端ツールバー＋`app_view_set_autoresizing` リサイズ追従付き）

---

## ショーケースギャラリー

以下のウィンドウはすべて、`clang`・`ld`・LLVM に一切依存せず `linc` から直接生成された Apple Silicon macOS ネイティブバイナリです。アニメ GIF は自動再生されます（視差効果を減らす設定等で止まっている場合は **クリックで再生 / Click to play**）。

| `LincCockpit`（JA UI — `WKWebView` ＋ `.dylib` 差し替え ＋ SQLite・GIF / クリックで再生） | `LincMetalWindow`（60fps Metal GPU レイマーチ・GIF / クリックで再生） |
|---|---|
| ![LincCockpit JA ライブデモ](docs/linc-cockpit-ja-demo.gif) | ![LincMetalWindow ライブ GPU レイマーチ](docs/linc-metal-window.gif) |

| `LincLiveStudio`（4 コア `pthread` ＋ LSE アトミック レイトレーサ・GIF / クリックで再生） | `LincWebViewDemo`（ネイティブ `WKWebView` ＋ `WKScriptMessageHandler`） |
|---|---|
| ![LincLiveStudio ライブ 4 コア レイトレーサ](docs/linc-live-studio.gif) | ![LincWebViewDemo](docs/linc-webview-demo.png) |

### `linc` で構築した外部プロトタイプ・実用例

| `LincBrowser`（`std/appkit` + `std/webkit` ブラウザ試作） | フローティング デスクトップペット（約 90 KiB 本体 ＋ 約 52 KiB フック） |
|---|---|
| ![LincBrowser out-of-tree prototype](docs/linc-browser.png) | ![純 linc 製フローティング デスクトップペットの動作画面](docs/linc-desktop-pet.jpg) |

> *備考*: 以下はいずれも作者環境で `linc` のみを用いて構築した外部リポジトリ製のツール・アプリであり、ソースコードは本リポジトリの `examples/apps/` には同梱されていません。
> - **`LincBrowser`**（左）: `std/appkit` + `std/webkit` で構築したネイティブ macOS ブラウザ試作。
> - **フローティング デスクトップペット＆エージェント連携フック**（右）: 外部依存ゼロの macOS メニューバー常駐・透明フローティングアプリ本体（**約 90 KiB**、`std/appkit` の `NSStatusBar`/`NSTimer`/`NSScreen`/`NSEvent` ＋ `std/cg` の ImageIO RGBA スプライト描画・考え中「？」バッジ・複数行吹き出し）と、エージェントのライフサイクルフック用 CLI バイナリ（**約 52 KiB**、`std/json_dom` ＋ `std/bufio` ＋ `std/sys` のアトミック状態通知）。
> - **macOS Computer Use CLI**（14 モジュール構成）: Accessibility（`AXUIElement`）・`CGEvent`・画面キャプチャ API を直接叩く macOS デスクトップ GUI 自動操作ツール。
> - **Browser Use MCP サーバ**（7 モジュール構成）: バックグラウンドタブ操作・DOM / テーブル読み取り・入力・スクリーンショットを stdio JSON-RPC で提供するネイティブ MCP サーバ。

---

## 記録済みベンチマーク・各種実験（コンパイル速度・バイナリサイズ・実行速度）

以下の対照実験は **Apple M1 Max** 上で、同一アルゴリズムの `rustc -C opt-level=3 -C target-cpu=native` バイナリと比較計測した記録です（`n=10` 交互実行・標準出力およびピクセルハッシュの SHA-256 完全一致確認済み。詳細は [`docs/SPEC_PROGRESS.md`](docs/SPEC_PROGRESS.md)）。`linc` のコンパイル時間は、静的検査・SSA 最適化・Mach-O 生成・`/usr/bin/codesign -s -` まで含めたコールド状態からの通し計測値です。

### 同一プログラムでの `rustc -C opt-level=3 -C target-cpu=native` 比較

| ワークロード | コンパイル時間（`linc` 対 `rustc -O3`） | バイナリサイズ（`linc` 対 `rustc -O3`） | 実行時間（`linc` 対 `rustc -O3`） | 備考 |
|---|---|---|---|---|
| `bench_startup`（最小 CLI コールド起動） | **4.9〜6.5 倍速** | **16,704 B**（**28 分の 1**） | **2.477 ms** 対 2.746 ms（**1.11 倍速**） | 併せて `bench_mandel` 61.70 対 60.11 ms (0.974x)、`bench_num` 30.55 対 29.90 ms (0.979x) |
| `logscan`（32 MiB SWAR ログ走査） | **25.1 ms** 対 201.3 ms（**8.0 倍速**） | **16,704 B** 対 492,752 B（**29.5 分の 1**） | **10.38 ms**（3.01 GiB/s）対 `unsafe mmap`+SWAR 11.69 ms（**1.13 倍速**）／慣用 Rust 33.62 ms（**3.24 倍速**） | ゼロ確保 `mmap` ＋ SWAR |
| `logscan_simd`（128 MiB NEON ログ走査） | **20.7 ms** 対 181.7 ms（**8.8 倍速**） | **16,704 B** 対 491,936 B（**29.4 分の 1**） | **19.20 ms**（6.51 GiB/s）対 20.08 ms（6.22 GiB/s、**1.05 倍速**） | `ldp q` 使用 64B 展開 NEON ループ（内ループ 61 対 62 命令）。32 MiB は **7.03 ms** 対 7.60 ms（**1.08 倍速**） |
| `json_guard`（PreToolUse フック：4 KiB 起動 / 32 MiB 監査） | **19.5 ms** 対 226.4 ms（**11.6 倍速**） | **16,704 B** 対 495,232 B（**29.6 分の 1**） | 4 KiB コールド **2.874 ms** 対 3.078 ms（**1.07 倍速**）／32 MiB **9.14 ms** 対 9.91 ms（**1.08 倍速**） | 3 パターン同時 NEON スキャン |
| `raymarch_rgba`（640x480 `f64`+`fma`+`fn.ptr`） | **26.8 ms** 対 157.5 ms（**5.9 倍速**） | **16,704 B** 対 490,048 B（**29.3 分の 1**） | **15.03 ms** 対 14.96 ms（0.995x 同等） | 64-bit FNV-1a RGBA ハッシュ完全一致 |
| `linc_live_studio`（3 モジュール 4 コア 3D レイトレ GUI 12 フレーム） | **61.3 ms** 対 257.5 ms（**4.2 倍速**） | **34,800 B** 対 519,696 B（**14.9 分の 1**） | Phase 20 交互計測: 12.64 ms (4c) / 42.25 ms (1c) 対 **10.20 ms** / **33.35 ms**（**遅い**） | その後の FP/ループ最適化（`fccmp`・FP 定数巻上げ等）後の現行単発実測は **10.94 ms** (4c) / **36.03 ms** (1c)・`34,928 B`（Phase 20 の `rustc -O3` 比 約 7% 差・ハッシュ完全一致・4 コア 3.3〜3.43 倍スケーリング） |

### その他の macOS システム・GPU・ネイティブアプリ実験とバイナリサイズ

| 実験内容 | 生成 Mach-O サイズ | 実測結果（Apple M1 Max） |
|---|---|---|
| `linc_metal_gpu`（Metal GPU コンピュート 1,048,576 `u32` スレッド） | **33,952 B**（機械語 3,416 B） | GPU 実行 **約 2.15 ms**（`~2,145 us`）、100 万要素で CPU との不一致 **0 件** |
| `linc_metal_window`（60fps Metal GPU ＋ AppKit `NSWindow`） | **34,880 B**（機械語 12,980 B） | 60 フレーム GPU スループット **338 us/frame（約 2,955 FPS）**（ゼロコピー `MTLBuffer` -> `CGImageCreate`） |
| `linc_kv_httpd`（SQLite3 ＋ マルチスレッド TCP HTTP/1.1） | **34,736 B**（機械語 5,472 B） | `/usr/lib/libsqlite3.dylib` プリペアド `INSERT`/`SELECT` ＋ `127.0.0.1` ループバック JSON 応答 |
| `pthread_atomics`（4 コア ARMv8.1 LSE アトミック競合） | **33,232 B** | 4 OS スレッド × 50,000 回競合 `atomic.add`/`cas`、厳密一致 |
| `LincCockpit`（ハイブリッド `WKWebView` ＋ 動的差し替え `.dylib` 3 本） | 本体 **53,232 B** ＋ 各 `.dylib` **16,848 B**（機械語 284〜440 B） | Electron なしのネイティブ UI（約 30fps ブリッジ）、`dlclose` -> `dlopen` ライブ切替、SQLite ＋ `libcompression`（LZFSE/LZ4/ZLIB） |

現行バイナリでの `./bin/linc build --release` 実測（Apple M1 Max・5 回中央値）：`logscan_simd.linc` **19.4 ms**（17,024 B）、`json_guard.linc` **20.5 ms**（17,136 B）、`fibonacci_recursion.linc` **40.5 ms**（16,896 B・埋め込みテスト＆契約探索込み）、3 モジュール構成の `linc_live_studio` **62.8 ms**（34,912 B）。

※上記は単一マシン上の開発時点の記録であり、すべてのワークロードで同じ比率を保証するものではありません。

---

## 動作要件

- **プラットフォーム**: Apple Silicon Mac（`arm64-apple-darwin`、macOS 14.0 以上推奨。macOS 27.2.1 / arm64 で動作確認済み）
- **Rust ツールチェーン**: **Rust 1.85+**（`edition = "2024"` 対応の `rustc` / `cargo`。`rustc 1.99.1` / `cargo 1.99.1` で確認済み）
- **署名ツール**: `/usr/bin/codesign`（macOS 標準搭載。ローカル実行用のアドホック署名 `codesign -s -` に使用）
- **不要なもの**: Xcode、`clang`、`gcc`、`ld`、LLVM、`lldb`、外部 Cargo クレート

環境確認コマンド:

```bash
uname -m          # arm64 であること
rustc --version
cargo --version
which codesign    # /usr/bin/codesign であること
```

---

## クイックスタート

```bash
# 1. コンパイラ単体テスト＋実機 macOS ネイティブテストを実行
cargo test

# 2. リリースビルドして ./bin/linc へ配置
cargo build --release
mkdir -p bin && cp target/release/linc bin/linc.tmp && mv bin/linc.tmp bin/linc

# 3. 参照 VM と直接出力した ARM64 Mach-O 実行ファイルの出力一致を検証
./bin/linc verify examples/mandelbrot.linc -o examples/mandelbrot
./examples/mandelbrot

./bin/linc verify examples/fibonacci_recursion.linc
./bin/linc verify examples/primes_and_collatz.linc

# 4. 契約違反の JSON 反例診断を確認（非ゼロ終了）
./bin/linc check examples/bad_contract.linc --json

# 5. 直接出力された ARM64 命令を逆アセンブル表示
./bin/linc disasm examples/fibonacci_recursion.linc | head -n 40

# 6. macOS GUI .app バンドル（AppKit + Retina Metal）をビルド＆スモークテスト
./bin/linc bundle examples/apps/linc_v1_showcase --release -o /tmp/LincV1Showcase.app
/tmp/LincV1Showcase.app/Contents/MacOS/linc-v1-showcase --smoke
# 任意: GUI ウィンドウを起動
open /tmp/LincV1Showcase.app

# 7. LincCockpit（WKWebView + 純 linc 製 .dylib プラグイン 3 本）をビルド
./examples/apps/linc_cockpit/build_cockpit.sh /tmp/LincCockpit.app
open /tmp/LincCockpit.app
```

---

## CLI サブコマンド一覧

`<target>` には `.linc` ファイル、`linc.toml`、または `linc.toml` を含むディレクトリを指定できます。

| コマンド | 説明 |
|---|---|
| `linc check [--module] [--tests] <target> [--cache] [--cache-dir <dir>] [--json]` | 静的 SSA・型・副作用・`pub`・`stack.alloc`・メモリ安全検査（スタック流出・定数境界外・構造体取り違え・二重解放/UAF）、埋め込み `test` 実行、契約の境界値反例探索を実行。`--module` は単一モジュール境界検査（`--module --tests` で対象モジュール自身の埋め込み `test` と `pre`/`post` 契約探索も実行）、`--cache` は任意の `.linc-cache/` を有効化。 |
| `linc canon [--write\|-w] <file.linc>` | べき等な正規フォーマッタ。既定では整形結果を `stdout` へ出力し、`--write` / `-w` 指定時は一時ファイル書き出し＋アトミック `rename` で `<file.linc>` をインプレース更新します（`#` コメントは除去されます）。 |
| `linc run <target> [--stdin <path>] [-- <args...>]` | 決定論的な参照 VM で `@main` を実行。 |
| `linc build <target> [-o <out>] [--dylib [--install-name <name>]] [--rpath <path>]... [--sign-identity <id>] [--sign-identifier <bundle_id>] [--release] [--debug-checks] [--no-opt] [--json]` | 読み取り専用の `__TEXT,__linc_meta` ビルド刻印（`LINC_META_V1\0` ＋ JSON）付きで Apple Silicon ARM64 Mach-O 実行ファイルまたは共有ライブラリ（`MH_DYLIB`）を直接出力し、`/usr/bin/codesign` で署名（既定はアドホック `-s -`、`--sign-identity` / `--sign-identifier` または `linc.toml` の `[sign]` で任意アイデンティティ・識別子を指定可能）。`-o` は省略可能で、成功時は常に JSON を出力します。既定の `debug_checks` は単体 `.linc` では `false`、`linc.toml` では `[profile.dev]`（`true`、`--release` で `false`）です。 |
| `linc verify <target> [-o <out>] [--rpath <path>]... [--stdin <path>] [--release] [--debug-checks] [--no-opt] [-- <args...>]` | 参照 VM と直接出力した ARM64 ネイティブバイナリの `stdout`・`stderr`・終了コードの完全一致を検証。 |
| `linc disasm <target> [--release] [--debug-checks] [--no-opt]` | 出力された ARM64 命令ワードとニーモニックを表示。 |
| `linc bundle [dir_or_linc.toml] [-o <OutDir>/<App>.app] [--rpath <path>]... [--release] [--debug-checks] [--no-opt] [--json]` | `Info.plist`（`LincMetadata` 辞書付き）・`__TEXT,__linc_meta` 刻印・`Contents/Resources/`・`Contents/Frameworks/`・自動 `@executable_path/../Frameworks` `LC_RPATH` 付きで macOS `.app` バンドルを構築し、内側から外側へ署名。`-o` は親ディレクトリではなく `.app` 自体のパス（例: `dist/MyApp.app`）を指定します（`.app` 以外のパス・ソース領域と重なるパス・既存 `.app` バンドルでないディレクトリへの上書きは実行前に拒否します）。 |
| `linc inspect <binary_or_app> [--json]` | ゼロ依存の Mach-O / `.app` インスペクタ。埋め込み済み `__TEXT,__linc_meta` 刻印 JSON（コンパイラ版・ソース正本・Git リビジョン/変更有無・`[meta]` 機能/A-B 切替/ビルド情報）を読み出し、未刻印バイナリや他言語 Mach-O・スクリプトも分類表示します。 |
| `linc std-index [module] [--json]` | 標準ライブラリ 22 モジュール（`std/*.linc`）の公開シンボル（`pub fn`・`pub struct`・`extern`）一覧を表示（モジュール名での絞り込み・`--json` 出力に対応）。 |

---

## 既知の制限・プラットフォームおよびプライバシー上の注意

- **組み込みランタイムの直接 Darwin syscall**: [`src/arm64/runtime.rs`](src/arm64/runtime.rs) の組み込み `io.*`・`mem.alloc`/`mem.free`・`os.*`・パニック終了ヘルパーは ARM64 の `svc #0x80` を直接発行しています（`exit`, `read`, `write`, `open`, `close`, `lseek`, `mmap`, `munmap`）。Apple は `libSystem.B.dylib` 経由の ABI のみを保証しているため、将来の macOS メジャーアップデートで影響を受ける可能性がある既知の制限です（`extern fn` 経由の FFI 呼び出しは `LC_DYLD_CHAINED_FIXUPS` で `libSystem` / 各フレームワークへ動的リンクします）。
- **Apple Silicon macOS 専用**: `arm64-apple-darwin` のみ対象です。x86-64・Linux・Windows には対応していません。
- **既定はアドホック署名・Apple 公証は対象外**: 出力バイナリおよび `.app` バンドルは既定でローカル実行向けの `/usr/bin/codesign -s -` で署名します。`linc build` は `--sign-identity` / `--sign-identifier`（および `linc.toml` の `[sign]`）による任意アイデンティティ署名に対応しますが、`linc bundle` の `.app` 署名は現時点でアドホック署名のみであり、Apple 公証（notarization）は対象外です。
- **DWARF / LLDB デバッグ情報なし**: `--debug-checks` は DWARF / dSYM を生成する代わりに、`__TEXT` 内に PIE 対応の PC→`file:line` テーブルを埋め込み、トラップ時に `x29` フレームの JSON バックトレースを `stderr` へ出力します。
- **ショーケースアプリの UI 言語**: `linc_cockpit` は日本語/英語およびライト/ダーク切替 UI を備えています。簡易 AppKit デモ（`linc_v1_showcase`、`linc_live_studio`、`linc_metal_window`、`linc_webview_demo`）のラベルは最小限の英語表記です。
- **データ・キャッシュ・通信の挙動**: `linc` コンパイラ自体は一切ネットワーク通信を行わず、指定された出力先以外には書き込みません（`--cache` 指定時のみ `.linc-cache/` を作成）。`std/http` や `std/security` などの標準モジュールは、ユーザープログラムから明示的に呼ばれたときのみ macOS のネットワークや Keychain API を呼び出します。

---

## ドキュメント

- [`docs/LANGUAGE.md`](docs/LANGUAGE.md) — フラット SSA 言語・命令セット・ABI・`linc.toml` リファレンス
- [`docs/ARCHITECTURE_V1.md`](docs/ARCHITECTURE_V1.md) — 複数モジュール設計・責務境界・Darwin ARM64 ABI 仕様
- [`docs/SPEC_PROGRESS.md`](docs/SPEC_PROGRESS.md) — フェーズ別の開発履歴とベンチマーク記録
- [`AGENTS.md`](AGENTS.md) — AI コーディングエージェント向けの作業規約・検証手順

---

## ライセンス

MIT License — 詳細は [`LICENSE`](LICENSE) を参照してください。
