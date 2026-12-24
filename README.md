# asm68k-py

Python で書いた EhBASIC-68k専用 MC68000 アセンブラ。C 言語の配列ソースと生バイナリ (.bin) を出力します。

もともとは、EMUC68000-PGA2350B（RP2350B 上の MC68000 エミュレータ）向けに
EhBASIC 上で動くセルフホスト・アセンブラを設計するための試作として生まれました。
設計検証が目的だったはずが、実用的なEhBASIC専用クロスアセンブラになりました。

## 特徴

- パス構成: 整形（INCLUDE 展開・EQU 収集）→ 固定長中間レコード化 → シンボル解決（収束まで反復）→ コード生成
- 出力形式: `const uint8_t NAME[] = {...}` 形式の C ソース、生バイナリ (.bin)、アセンブリリスト (.lst)
- `--check` で既存の C 配列とバイト単位で照合できる（回帰確認用）
- `--list` でアドレス＋生成バイト＋元のソースを並べたリストを出力できる
- オリジナルの Macro Assembler 1.42 の符号化規則を再現:
  - 絶対アドレスは符号付き16ビットに収まれば abs.W、そうでなければ abs.L（前方参照は反復で確定）
  - サフィックスなし分岐も最終距離で .S を自動選択（ただし次の命令への分岐＝変位 0 は .S にできないため .W で出す。変位バイトの 0 は「16 ビット変位が続く」の合図なので、素の `6000` は誤符号化になる。明示の `.S` で変位 0 になった場合はアセンブルエラーにする）
  - 即値＋Dn 宛の ALU 命令は即値グループではなく通常オペコード＋EA 形式で符号化、など

## 検証実績

EhBASIC v3.54 のソースから、リファレンスバイナリと **バイト単位で完全一致** する
16,384 バイトのイメージを生成できることを確認しています（素の設定と、
EMUC68000-PGA2350B 向け設定＝RAM 256KB / ACIA $80E000 の両方）。

検証用の EhBASIC ソース一式は `third_party/ehbasic/` に無改変で同梱しています
（Lee Davison 氏の EhBASIC、satoshiokue/EhBASIC68k-EMU 収録版）。
再現コマンドは同フォルダの NOTICE.md を参照してください。
なお、このフォルダのファイルは本リポジトリの MIT ライセンスの対象外で、
作者の条件（教育・個人利用のみ自由、商用権利は作者に留保）が適用されます。

## 必要環境

- Python 3.10 以上（標準ライブラリのみ、追加インストール不要）
- Windows / Linux / macOS

## 使い方

```
python asm68k.py SOURCE.asm [-o OUT.c] [--name NAME] [--bin OUT.bin] [--list OUT.lst]
python asm68k.py SOURCE.asm --check TARGET.c [--array NAME]
```

- INCLUDE は、それを書いたファイルのあるフォルダから相対で解決されます
  （見つからなければルートソースのフォルダも探します）。引用符付き・
  無しの両形式に対応し、ネストも可能です。同じファイルを複数回
  INCLUDE することもできます（その都度読み直して展開します）。
  ファイルが見つからない場合、INCLUDE が循環している場合、ネストが
  深すぎる場合は、アセンブルエラー（終了コード 2）として循環の
  経路や探したパスを表示して停止します
- EVEN はロケーションカウンタを偶数アドレスに揃えます（奇数なら
  $00 を 1 バイト出力）。ALIGN（境界はオペランド、既定 2）も使えます
- `-o` 省略時の出力先は、ソースと同名の .c ファイル（カレントフォルダ）です
- `--name` は C 配列の名前を指定します（省略時はソースのファイル名から生成）
- `--bin` は C 配列と同一範囲の生バイト列を書きます（隙間は $FF 詰め、ヘッダなし）
- `--list` はリストを書きます（書式は下記。`--list -` で標準出力）
- 終了コード: 0 = 正常（--check 時は一致）/ 1 = 照合不一致 / 2 = アセンブルエラー

### リスト出力（--list）

アドレスと生成バイトを、元のソースに並べて出力します。

- ソースは元のテキストそのまま（コメント・タブ・大文字小文字も原文通り）で、
  コメント行・空行も含め **全行を省略せずに**、元の行番号付きで出力します
- INCLUDE は出会った位置に展開され、ファイルの切り替わりには
  `; ===== ファイル名 =====` の区切りが入ります
- EQU 行には解決した値（`= 00040000` の形式）、DS 行には予約バイト数が表示されます
- 末尾にシンボル表（名前順、値と EQU / ラベルの区別付き）が付きます

出力例（tests/test1.asm）:

```
; ===== test1.asm =====
000000                                1          ORG     $0000
000000  00 00 00 00                   2          DC.L    $00000000
000004  00 00 00 00                   3          DC.L    $00000000
000008  4E F8 00 08                   4          JMP $0008
                                      5          END
```

### 動作確認（tests/ の4本）

```
python asm68k.py tests/test1.asm -o _check1.c --check tests/test1.c
python asm68k.py tests/test2.asm -o _check2.c --check tests/test2.c
python asm68k.py tests/test3.asm -o _check3.c --check tests/test3.c
python asm68k.py tests/test4.asm -o _check4.c --check tests/test4.c
```

4つとも `check OK: identical` と出れば正常です。
tests/ のソースは EMUC68000-PGA2350B ファームのテストプログラム（test1〜test4）を
切り出したもので、ゴールデンはファーム内のバイト配列です。

### EhBASIC の再現確認

同梱の EhBASIC ソースから、リファレンスダンプとの完全一致を確認できます。

```
python asm68k.py third_party/ehbasic/basic68k.asm -o _ehbasic.c --check third_party/ehbasic/EhBASICv354.txt --list _ehbasic.lst
```

`check OK: identical (16384 bytes)` と出れば一致です。
`_ehbasic.lst` には EhBASIC 全体（9,423 行）のリストが出力されます。
（EMUC68000-PGA2350B 向け設定での再現手順は third_party/ehbasic/NOTICE.md を参照）

## asm68k2.py（単一ファイル版、2026-12-24）

多パス試作（asm68k.py + pass*.py + tapedeck.py）を、普通の2パス・
アセンブラ1ファイルに書き直した版です。CLI・終了コード・C配列出力は
旧版互換で、全ゴールデン（tests、EhBASIC v3.54 16,384バイト等）で
バイト単位一致を確認しています。旧版は物差し／フォールバックとして
残してあります。

旧版との違い:

- EASy68k書式も受け付けます（`*`コメント、OFFSET、ifeq/ifne/endc、
  `MOVE.`式のサイズ省略、シフト式、引用符付きINCLUDE）。
  Lee Davison氏のEhBASIC 3.52 generic原本（EASy68k書式）を直接
  アセンブルできます（原本は同梱していません。利用者が用意してください）
- Macro Assembler AS書式（EhBASIC v3.54 MEZ版等）も従来通り組めます
- 範囲外の明示`.S`分岐は、黙って切り捨てずアセンブルエラーになります
- 誤入力ではトレースバックを出さず、ファイル:行付きでエラー終了します
- `--ehbasic352` モード: EhBASIC 3.52用PC前段（整形＋ターゲット
  ラッパー選択）をこの1ファイルに吸収してあります。Lee 3.52 generic
  原本（.asm＋.inc、利用者が用意）から、EMUCボード版バイナリ
  （13,774バイト、ASM.BAS生成ゴールデンとバイト単位一致）や
  X68K版の生アセンブル（.Xヘッダ＋再配置テーブルはASMX.BASの担当）
  まで1コマンドで生成し、入力・出力のピン（サイズ／md5）を照合
  表示します。EhBASIC本体のコードは同梱していません

```
python asm68k2.py SOURCE.asm [-o OUT.c] [--name NAME] [--bin OUT.bin] [--list OUT.lst]
python asm68k2.py SOURCE.asm --check TARGET.c [--array NAME]
python asm68k2.py --ehbasic352 board BASIC.asm BASIC.inc -o OUT.bin [--keep-input FILE]
python asm68k2.py --ehbasic352 x68k  BASIC.asm BASIC.inc -o OUT.bin [--keep-input FILE]
python gate_asm68k2.py   # ゴールデン照合（ローカル入力が無い項目はSKIP）
```

## ファイル構成

| ファイル | 役割 |
|---|---|
| `asm68k2.py` | 単一ファイル版（2パス、EASy68k/AS両書式） |
| `gate_asm68k2.py` | asm68k2.pyのゴールデン照合スクリプト |
| `asm68k.py` | コマンドライン本体（引数処理・各出力の生成） |
| `pass0.py` | Pass 0: 整形、INCLUDE 展開、EQU 収集 |
| `pass05.py` | Pass 0.5: 整形済みソースを 32 バイト固定長の中間レコード化 |
| `pass12.py` | Pass 1/2: シンボル解決（収束反復）とコード生成 |
| `tapedeck.py` | パス間の受け渡しに使う「テープ」ストリームのシミュレータ |
| `recon05.py` | Pass 0.5 設計時に使ったオペランド形状の調査ツール |
| `tests/` | テストプログラム test1〜test6（ソースとゴールデン C 配列） |
| `third_party/ehbasic/` | 検証用 EhBASIC ソース一式（無改変、ライセンス対象外） |

## 制限（試作由来）

- 対応命令は EhBASIC ソースで使われる範囲（75 基本ニーモニック）が中心です
- EQU の式は (項)±(項) まで。それ以外の複雑な式は定数畳み込みと
  後置記法レコードで一部対応します
- マクロ、条件アセンブルには対応しません

## ライセンス

MIT License（LICENSE ファイル参照）。
ただし `third_party/ehbasic/` のファイルは対象外で、Lee Davison 氏の条件が
適用されます（詳細は同フォルダの NOTICE.md）。
