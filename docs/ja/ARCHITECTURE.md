# Core-IDS システムアーキテクチャ概要

[English](../ARCHITECTURE.md) | 日本語

## 1. 階層設計（ベアメタルファースト）

1. **共有ポータブル・ベアメタルコア（`libs/ids_core_embedded`）**
   - 純粋なC++20（`-fno-exceptions -fno-rtti`）。運用パスでの動的ヒープ割当ゼロ、サンプルごとの決定論的 $O(1)$ 更新。コンパイル時に `IDS_AUDIT_RING_CAP`（`64` Linux/ROS 2、`8` MCU）と `IDS_ENABLE_LIDAR`（`1` Linux/ROS 2、`0` LiDAR非搭載MCU）を設定可能。
   - 提供コンポーネント: `FixedRingBuffer`、コンパクトな64バケット `RateWindowTracker`、`LockFreeSpscQueue`、`KinematicKalmanGuard`、`CusumDetector`、`RangeConsistencyChecker`、`CanBusGuard`（許可リスト、DLC、最小/最大周期タイムアウト、E2E CRC-8 + アライブカウンタ、スカラー上下限）、`IdsWireFrame`（COBS+CRC32+HMAC-SHA256 `v1` + ゼロヒープRFC 8439 ChaCha20-Poly1305 AEAD `v2` + スライディングウィンドウ `ReplayGuard` + エポック/チャレンジ再同期）、`PreparedHmacKey` / `derive_domain_subkey`（HKDF-SHA256）、`AuditLedgerEngine`、および統合 `IdsEngine`（意味論的速度ガードと `kFaultLock` ハードウェアSTO溶着/短絡ラッチを含む）。
2. **Zone 0 — ベアメタル安全・バスガード（`firmware/rpi3_baremetal`、`firmware/esp32_ids`）**
   - **RPi3ベアメタルターゲット（`firmware/rpi3_baremetal`）:** フリースタンディングAArch64 MMIOターゲット（`qemu-system-aarch64` の `raspi3b`）。`ids_core_embedded` がOS/ヒープなしでBCM2837のUART/タイマ/GPIO/PMウォッチドッグ上で直接動作することを実証。
   - **ESP32 / ESP32-S3（ESP-IDF v5.5.4）:** 決定論的100 Hz評価ループ（`esp_task_wdt` 3秒タイムアウト、実測ハイウォーターマークに基づく静的24 KiBタスク、コンパクトなMCUエンジンフットプリント）、NVSの単調増加ブートエポックと投入鍵の読み込み、任意の再起動間NVS監査テールチェックポイント（`CONFIG_IDS_NVS_PERSIST_AUDIT_TAIL`）、電気的ピン帰還付きの物理フェイルクローズ **STO GPIO** インターロック（持続的不一致で `PIN_FB -> kFaultLock`）、TWAIバスオフ/RX欠落監視、アトミックな共有VFS/UART TXリングバッファ（`8192 B`）、および3トランスポート（**UART**、**TWAI CAN**、**WiFi UDP**）。`esp32sim` および実機 `ESP32-D0WDQ6` HILで検証済み。
   - *アーキテクチャ上の注記:* ベアメタルMMIOレイアウトはSoC固有（BCM2837 `0x3F000000`、BCM2711 `0xFE000000`、BCM2712 RP1、NVIDIA Tegra/Jetson）であるため、単一のベアメタルイメージで全RPi世代とJetsonを横断することはできません。したがって、ボード横断のLinuxエッジ展開（KoraOS等）には `platform/linux_edge_ids` を使用します。
3. **Zone 1/2 — ポータブルRPi / Jetson `systemd` エッジデーモン（`platform/linux_edge_ids`）**
   - Raspberry Pi（3/4/5）、NVIDIA Jetson（Nano/Xavier/Orin）、またはx86_64 Linuxホスト上でROS 2非依存でネイティブ動作。
   - **SocketCAN**（`can0`/`vcan0`、カーネル `SO_TIMESTAMP` のステディクロック変換）、Linux **`/proc/net/tcp`**（`SYN_RECV`）および **`/proc/net/dev`** を監視。ESP32とは **UART（`0x00`区切りCOBSと `WIRE:<hex>`）/ CAN / UDP** で通信。任意でROS 2 UDP $\leftrightarrow$ USB-UARTブリッジ（`--bridge-udp-uart`）を提供。HKDFマスター鍵投入（`--key-file` / `--strict-keys` / `IDS_HMAC_KEY_HEX`）に対応。非同期バックグラウンドフラッシュの鍵付きHMAC監査ログを再起動間で維持し、ローカルUnix IPC（`/tmp/ids_edge.sock` の `edge_status` / `mcu_status` JSON）とROS 2向けUDPストリームを公開。
4. **Zone 2/3 — ROS 2 JazzyミドルウェアとSOC（`src/`）**
   - `ids_msgs`: 型付きROS 2メッセージとサービス（`DetectionEvent`、`SystemStatus`、`CanFrameAlert`、`SafetyCommand`）。
   - `ids_core`: `rclcpp_lifecycle::LifecycleNode`、インライン `SafetyGate`（`/cmd_vel_raw -> /cmd_vel_safe`。プラントは非公開のゲート済みトピックのみ購読）、ROS 2グラフのノード名 + DDSエンドポイントGIDピン留めポリシー監視、`diagnostic_msgs/DiagnosticArray`、マルチトランスポートEdge Bridge、`verify_audit_log`。
   - `ids_network`: 依存ゼロのTier 0 `/proc` + `SocketCAN` 異常検知。
   - `ids_dashboard`: 外部依存ゼロの堅牢なC++20ノンブロッキング `poll()` HTTP+WebSocket SOCサーバ（クライアント別TXバッファ上限、CSWSH `Origin` 検証、CSP `script-src 'self'`、認証失敗クールダウン、トークン認証強制、オフラインチャート、`system()` 呼び出しゼロ）。
   - `ids_bringup` & `ids_attacks`: SROS2キーストア + エンクレーブ別の署名付き `permissions.p7s` / `governance.p7s` 投入、起動設定、レッドチーム試験ノード。
