# Core-IDS（core-ids）— ベアメタル指向 サイバーフィジカルIDS

**ベアメタルSoC（RPi3 AArch64 MMIO）およびMCU（ESP32 / ESP32-S3）**を中核（Zone 0）に据え、任意のコンパニオンとして**組込みLinuxエッジゲートウェイ（KoraOS / Raspberry Pi 3/4/5 / NVIDIA Jetson）**および **ROS 2 Jazzy** を統合した、決定論的・ゼロヒープ・標準規格指向の侵入検知・能動型セーフストップ（Safe-Stop）システムです。

**IEC 62443-4-2**、**ISO/SAE 21434**、**ISO 13849-1 / IEC 61508** の安全分離、**IPA/METI IoTセキュリティガイドライン**、**MISRA / AUTOSAR C++** の決定論的コーディング規約を設計指針として整合させています（規格認証の取得を保証するものではありません）。

[English README](README.md) | 日本語

---

## 設計方針

| 方針 | 実装 |
|---|---|
| **決定論的・ゼロヒープ** | ホットパスでの `new` / `malloc` を禁止。固定容量リングバッファと $O(1)$ 更新により、最悪実行時間を予測可能にします。 |
| **フェイルクローズ** | 鍵未投入、HMAC認証失敗の連続、ハートビート途絶、CANバスオフ、STOピン帰還不一致のいずれでも安全側（Actuator OFF）に遷移します。 |
| **多層防御** | 物理STO、ファームウェア境界、署名付きWireFrame、ROS 2グラフポリシー、SROS2 DDSセキュリティ、監査ログを独立した層として組み合わせます。 |
| **監査可能性** | HMAC-SHA256チェーン監査ログに加え、`fdatasync` とチェックポイントサイドカーで電源断・末尾改ざんを検出します。 |
| **安全とセキュリティの分離** | セキュリティ監視（Zone 1/2）が停止しても、Zone 0の物理インターロックが最後の防護線として機能します。 |

---

## アーキテクチャ

1. **[libs/ids_core_embedded](libs/ids_core_embedded)** — ポータブル・ゼロヒープC++20ベアメタルコア（`-fno-exceptions -fno-rtti`）
   - $O(1)$ 固定容量スライディングウィンドウ・レート/IATトラッカー（`FixedRingBuffer`、`RateWindowTracker`、`LockFreeSpscQueue`）
   - 物理モデルに基づく2自由度/3チャネル **カルマンイノベーション $\chi^2$ 検出器** と UAV の傾き/ジャイロガード
   - 両側 **CUSUM** ドリフト検出器と自己運動ゲート付きLiDAR整合性チェッカー（`RangeConsistencyChecker`）
   - **CAN / TWAIバスガード**（`CanBusGuard` — ID許可リスト、DLC検証、フレーム間隔、フラッド上限、E2E CRC-8/アライブカウンタ、ペイロード上下限）
   - **認証付きバイナリWireプロトコル**（`IdsWireFrame`: COBS + CRC32 + 128-bit HMAC-SHA256 + `ReplayGuard`、RFC 8439 ChaCha20-Poly1305 AEAD v2対応）
   - **鍵付きHMAC-SHA256チェーン監査台帳**（`AuditLedgerEngine`）。ブートエポックにより再起動後もチェーンを継続
2. **[firmware/rpi3_baremetal](firmware/rpi3_baremetal)** — OSレスAArch64 BCM2837 MMIOベアメタルターゲット（アイデンティティMMU、PL011 UART0、ARM Generic Timer、GPIO STO、PMウォッチドッグ）。`qemu-system-aarch64 -M raspi3b` で [verify_qemu_raspi3b.sh](firmware/rpi3_baremetal/verify_qemu_raspi3b.sh) により検証
3. **[firmware/esp32_ids](firmware/esp32_ids)** — **ESP32 / ESP32-S3** 向け ESP-IDF v5.5.4 Zone 0 ファームウェア
   - フェイルクローズなハードウェア **STO GPIO**（`GPIO_MODE_INPUT_OUTPUT` による電気的ピン帰還 `PIN_FB`）、`esp_task_wdt` ウォッチドッグ、静的タスク割当（`24576`バイトスタック、実測ハイウォーターマークに基づき決定）、**UART + TWAI CAN + WiFi UDP** トランスポート
   - 検証スクリプト: [run_esp32sim_verify.sh](firmware/esp32_ids/sim_tests/run_esp32sim_verify.sh)、[run_hil_uart_verify.sh](firmware/esp32_ids/sim_tests/run_hil_uart_verify.sh)、[visual_hil_check.sh](firmware/esp32_ids/sim_tests/visual_hil_check.sh)、[verify_ros2_esp32_bridge.sh](firmware/esp32_ids/sim_tests/verify_ros2_esp32_bridge.sh)
4. **[platform/linux_edge_ids](platform/linux_edge_ids)** *(コンパニオン Linux エッジゲートウェイ)* — **KoraOS / Raspberry Pi / NVIDIA Jetson / Linux** 向けポータブル `systemd` C++20エッジデーモン
   - Raw **SocketCAN**（`can0`/`vcan0`、カーネル `SO_TIMESTAMP` 対応）、**UART**（`0x00`区切りCOBS + `WIRE:<hex>`）、**UDP**、Linux `/proc/net/tcp`（`SYN_RECV`）および `/proc/net/dev` 監視、HMAC監査ログの再起動継続、Unix IPC（`edge_status` / `mcu_status` JSON）、任意の `--bridge-udp-uart` ROS 2ブリッジ
5. **[src/](src)** *(コンパニオン ROS 2 Jazzy ミドルウェア & SOC)* — **ROS 2 Jazzy** ワークスペース（`ids_msgs`、`ids_core`、`ids_network`、`ids_dashboard`、`ids_attacks`、`ids_bringup`）
   - `rclcpp_lifecycle::LifecycleNode`、インライン **Safety Gate**（`/cmd_vel_raw -> /cmd_vel_safe`。プラントはゲート済みトピックのみ購読）、**ROS 2グラフ / パブリッシャGIDポリシーガード**、`diagnostic_msgs/DiagnosticArray`、**SROS2** 署名付きパーミッション、外部依存ゼロの堅牢なC++20 HTTP+WebSocket SOCサーバ

---

## セキュリティ / 安全設計の要点

- **HMAC失敗のレート制限**: 単発の偽造フレームで即E-STOPせず、既定で5秒間に8回を超えた場合にのみ安全停止します。未認証LANフラッドによるDoS停車を防ぎつつ、総当たりは検知します。
- **鍵管理**: `O_NOFOLLOW` + `fstat` による所有者/パーミッション検証、HKDFによるWire鍵と監査鍵のドメイン分離、使用後のゼロ化。`strict_keys` 時は未投入鍵でARM/REARMを拒否します。
- **アクチュエータ境界**: ゲート済み指令は `/cmd_vel_safe` のみ。旧 `/cmd_vel` への直接注入はプラントに到達せず、ポリシー違反として監査されます。
- **DDSなりすまし対策**: ノード名だけでなくDDSエンドポイントGIDをピン留め。同一名の別パブリッシャ（なりすまし）を検出し、正当な再起動はGID消滅を確認して再ピンします。
- **SROS2**: エンクレーブごとのPub/Sub/Service許可を署名付き `governance.p7s` / `permissions.p7s` として生成します。
- **監査ログの耐久性**: POSIX `write` ループ + `fdatasync`、起動時の部分末尾レコード修復、`<log>.ckpt` による末尾切り詰め検出。
- **CAN E2E**: CRC-8 J1850、アライブカウンタ、信号上下限、周期タイムアウトをCAN IDごとに強制します。
- **本番硬化**: `sdkconfig.production.defaults` で厳格NVS鍵、監査テール永続化、ウォッチドッグを有効化し、ベンチ用HEX CLIを無効化します。Secure Boot v2 / Flash Encryption は署名鍵とeFuse運用計画を含め [HIL_DEPLOYMENT.md](docs/HIL_DEPLOYMENT.md) の手順で有効化します。

---

## クイック統合（`#include <core-ids.h>`）

外部の **Arduino IDE**・**ESP-IDF**・**PlatformIO**・**C11**・**C++20** プロジェクトへ単一ヘッダで組み込めます:

- **Arduino IDE / `arduino-cli`:** `libs/ids_core_embedded` を追加し、`#include <core-ids.h>` と `Examples -> Core-IDS -> ESP32_DevKit_Rover_Buzzer` を使用（`--fqbn esp32:esp32:esp32`）。
- **ESP-IDF + `esptool` CLI:** `EXTRA_COMPONENT_DIRS` に `libs/ids_core_embedded` を指定 — 詳細・D2（`GPIO 2`）ブザー実機例は [examples/esp32_devkit_rover_buzzer/README.md](examples/esp32_devkit_rover_buzzer/README.md) を参照。

---

## 検知可能な攻撃・異常種別（4階層・17クラス）

| 階層 | 検知対象 (`AttackType`) | 主な検知ロジック・閾値 |
|---|---|---|
| **Tier 0** バス/通信 | `WIRE_AUTH_FAIL`, `WIRE_REPLAY`, `CAN_FLOOD`, `CAN_UNAUTH_ID`, `CAN_DLC_MISMATCH`, `CAN_TIMING`, CAN E2E/Bounds, `NET_SYN_FLOOD` | COBS+CRC32+HMAC-SHA256 / ChaCha20-Poly1305 AEAD 検証、8回/5s 失敗閾値、単調 `ReplayGuard`、CAN ID許可リスト・DLC・E2E CRC-8・周期監視（`500 Hz` 上限）、Linux `/proc/net/tcp` `SYN_RECV` |
| **Tier 1** 決定論的制約 | `DOS_RATE`, `ROGUE_BOUNDS`, `IMU_DESTABILIZED`, `SEMANTIC_MISMATCH`, `SENSOR_SPOOF`, `ROGUE_PUB` | `/cmd_vel` レート上限 (`100 Hz`)、`NaN/Inf`・速度/角速度境界、IMU角速度/傾き上限、指令対オドメトリ整合性、LiDAR走査整合、ROS 2 パブリッシャ **DDS GID ピン留め** |
| **Tier 2** 統計物理モデル | `KALMAN_CHI_SQ`, `CUSUM_DRIFT` | 2-DOF カルマンイノベーション $\chi^2 > 11.34$（センサ偽装検知）、両側 CUSUM 累積和 $> 1.8$（緩やかなドリフト侵入検知） |
| **Tier 3** HW安全層 | `WATCHDOG_TIMEOUT`, `HW_FAULT` | ハートビート途絶フェイルクローズ、STO GPIO 電気的帰還不一致 (`FAULT_LOCK`) |

- **応答動作:** 警告時は `DEGRADED`（出力速度 50% クランプ）、重大侵入時は `SAFE_STOP`（`STO=OFF`、D2ブザー `HIGH`、HMAC-SHA256 連鎖監査ログ記録）。

---

## 検証済み性能・フットプリント

- **組込みコア（`ids_benchmark`、100,000フレーム、Release）:** 平均 `0.179 us`（P99: `0.279 us`）、**`4,332,632 frames/sec`**、ホットパスでのヒープ割当 `0`（`ASan+UBSan`・ISO C11 `test_c_api`・`cppcheck` クリーン）。
- **Classic ESP32 DevKit（`ESP32-D0WDQ6` @ `240 MHz`）— Rover + D2 ブザー例:**
  - `sizeof(ids::IdsEngine) = 5,792 B`（`core_ids::Guard = 5,800 B`）、`libids_core_embedded.a` 静的 DRAM/IRAM `0 B`（Flash `11,670 B`）。
  - アプリ全体静的 DRAM `18,524 B`（使用率 `10.2%`、空きヒープ `290,460 B`）、実機定常ループ遅延 `2,325 – 2,343 cycles`（約 `9.7 us`、`min 8.08 us`）。
- **Arduino IDE（`esp32:esp32:esp32`）:** Flash `328,741 B`（`25%`）、グローバル DRAM `29,168 B`（`8%`）。
- **Linuxエッジデーモン:** `valgrind` でリーク `0 bytes in 0 blocks`（`221 allocs, 221 frees`、`0 errors`）。

![ESP32-D0WDQ6 実機シリアルテレメトリ・侵入検知応答・ベンチマーク結果](docs/images/esp32_hw_benchmark_serial.png)

詳細は **[docs/MEMORY_AND_PERF.md](docs/MEMORY_AND_PERF.md)** を参照してください。

---

## クイック検証

```bash
# 5つのマルチプラットフォーム自動検証スイートを一括実行
./scripts/verify_all.sh

# 実機ESP32のセンサレスHIL総合チェック + GPIO 2 LEDサイクルの目視確認
./firmware/esp32_ids/sim_tests/visual_hil_check.sh --port /dev/ttyUSB0 --dwell 2.0

# 実機ESP32 <-> ホストエッジデーモン <-> ROS 2 Jazzy + 堅牢SOCダッシュボード
./firmware/esp32_ids/sim_tests/verify_ros2_esp32_bridge.sh /dev/ttyUSB0 1.5
```

---

## ドキュメント

- [脅威分析・リスク評価（TARA）](docs/TARA.md) / [日本語版](docs/ja/TARA.md)
- [システムアーキテクチャ概要](docs/ARCHITECTURE.md) / [日本語版](docs/ja/ARCHITECTURE.md)
- [HILデプロイ・書き込みガイド](docs/HIL_DEPLOYMENT.md)
- [メモリ・性能最適化レポート (ESP32 / Core)](docs/MEMORY_AND_PERF.md)
- [ESP32 DevKit Rover + D2 ブザー例](examples/esp32_devkit_rover_buzzer/README.md)
- [セキュリティポリシー](SECURITY.md)
- [コントリビューションガイド](CONTRIBUTING.md)
- [変更履歴](CHANGELOG.md)

---

## 想定ユースケース

- 産業用AMR / AGV / ドローンの安全監視と不正指令の遮断
- ROS 2ベースのロボティクススタックに対する実行時IDS
- ESP32などのMCUで、OSに依存せず安全停止を担保したい組込み機器
- 監査証跡（HMACチェーン）が求められるセーフティクリティカル用途
