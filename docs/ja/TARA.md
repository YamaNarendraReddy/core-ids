# Kore-IDS 脅威分析・リスク評価（TARA）および標準規格トレーサビリティ

**システム:** Kore-IDS（`kore-ids`）— ベアメタル指向 サイバーフィジカル侵入検知・セーフストップシステム
**対象環境:** ベアメタルMCU（ESP32 / ESP32-S3）、ベアメタルSoC（BCM2837 RPi3）、組込みLinuxエッジデーモン（Raspberry Pi 3/4/5 および NVIDIA Jetson）、ROS 2 Jazzy
**適用規格（設計指針）:**
- **IEC 62443-4-2**（IACSコンポーネントの技術セキュリティ要件 — SL-2目標）
- **ISO/SAE 21434**（車両 / 移動ロボット — サイバーセキュリティエンジニアリングおよびTARA）
- **ISO 13849-1 / IEC 61508**（機能安全 — 安全クリティカルなインターロックとSTO分離）
- **IPA / METI IoTセキュリティガイドライン**（日本 — セキュアライフサイクル、フェイルクローズ既定値、監査可能性）
- **MISRA-C:2012 / AUTOSAR C++14**（決定論的ゼロヒープ実行と静的解析規律）

> 本ドキュメントは上記規格への**設計上の整合**を示すものであり、認証取得を保証するものではありません。

[English](../TARA.md) | 日本語

---

## 1. システム資産と信頼境界

| 資産ID | 資産 | 信頼ゾーン | 侵害時の影響 |
| :--- | :--- | :--- | :--- |
| **A1** | アクチュエータ安全インターロック（STO GPIO / `cmd_vel_safe`） | Zone 0（ベアメタルMCU安全ドメイン） | 意図しない高速・衝突運動、人身災害または機器破損（安全クリティカル） |
| **A2** | 制御・CAN/UARTバス（`TWAI`/`SocketCAN`/`UART`） | Zone 1（フィールドバス / エッジリンク） | 指令ハイジャック、バスフラッド（DoS）、CANフレームなりすまし、リプレイ攻撃 |
| **A3** | センサストリーム（IMU、車輪/モータオドメトリ、LiDAR `/scan`） | Zone 1 → Zone 2 | ナビゲーションの盲目化、偽障害物による回避衝突、姿勢の不安定化 |
| **A4** | ROS 2 DDSミドルウェアとグラフ（`/cmd_vel_raw`、`/odom`） | Zone 2（コンパニオンコンピュータ / ROS 2） | 不正パブリッシャの注入、DDSディスカバリなりすまし、リソース枯渇 |
| **A5** | 改ざん検知型フォレンジック監査台帳と鍵材料 | Zone 0 / Zone 2 ストレージ | 否認、ログ削除・偽造による侵入原因の隠蔽 |
| **A6** | SOCオペレータインターフェース（`ids_dashboard` HTTP/WS） | Zone 3（オペレータネットワーク） | 不正なE-Stop、任意コマンド実行、偽テレメトリ表示 |

---

## 2. 脅威マトリクスと対策制御

| 脅威ID | STRIDE | 攻撃ベクトル | 対象ゾーン | 深刻度 / リスク | 実装済み対策と検証 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T-01** | DoS | 高レートの `/cmd_vel_raw` / `/cmd_vel_safe` フラッド、またはCANフレームフラッドによるメモリ/CPU枯渇 | A2, A4 | **Critical** | 固定容量 $O(1)$ リングバッファ（`FixedRingBuffer<N>`）と実行時ヒープ割当ゼロ（`new`/`malloc`禁止）。決定論的 `CanBusGuard` とレート閾値により `SAFE_STOP` へ遷移。 |
| **T-02** | Spoofing / Tampering | 不正パブリッシャによる `/cmd_vel_raw` 注入、信頼済みノード名のなりすまし、CAN IDのなりすまし | A2, A4 | **Critical** | **ROS 2:** SROS2 DDS相互認証/暗号化（`governance.xml`/`permissions.xml`）、グラフパブリッシャGID許可リスト（自身のエンドポイントも名前ではなくGIDでピン留め）、インライン `SafetyGate` 多重化（`/cmd_vel_raw -> /cmd_vel_safe`）。**バス:** `CanBusGuard` のID/DLC許可リスト、E2E CRC/アライブカウンタ、MCU側の物理キネマティック上下限。 |
| **T-03** | Tampering / Replay | 取得済みUART/UDP/CANテレメトリや指令パケットの再送 | A2 | **High** | `IdsWireFrame` に単調増加32-bit `seq_num`、CRC32、切り詰め128-bit **HMAC-SHA256** タグを埋め込み。古い/再送/不正フレームは破棄しアラートとして計数。 |
| **T-04** | Stealth Bias / Sensor Spoof | 速度/IMUバイアスの緩慢なドリフト、LiDARへの突然の障害物注入 | A1, A3 | **High** | 物理モデルに基づく **カルマンイノベーション $\chi^2$ 検出器**（アクチュエータランプ $\tau$ を考慮）、**CUSUM** ドリフト検出器、自己運動ゲート付き `RangeConsistencyChecker`。 |
| **T-05** | Elevation / RCE | コンパニオンOS（RPi/Jetson）を侵害し、IDSアラート後もモータを駆動し続ける | A1 | **Critical** | **安全・セキュリティ分離（ISO 13849-1）:** ベアメタルMCUが独立したハードウェアウォッチドッグ（`TWDT`）とフェイルクローズ **STO GPIO** を保持。ハートビート途絶や境界違反時はLinux/ROS 2に依存せずアクチュエータ許可を遮断。 |
| **T-06** | Tampering / Repudiation | 再起動をまたいだローカル監査ログの改変・切り詰め | A5 | **Medium** | **鍵付きHMAC-SHA256チェーン監査台帳**。ブートエポック追跡とテール継続復旧を実装（`verify_audit_log` が削除・順序変更・改変・切り詰めを検出）。 |
| **T-07** | Spoofing / RCE | ダッシュボード制御の未認証利用と `system()` シェル呼び出し | A6 | **High** | HTTP/WebSocket制御コマンドにHMAC/トークン認証を強制。`system()`/`popen()` 呼び出しゼロ。クライアント側の攻撃トリガや合成テレメトリなし（`Math.random()` を除去）。 |
| **T-08** | DoS (Network) | エッジコンピュータへのTCP SYNフラッド / ポートスキャン / ネットワークフラッド | A2, A4 | **Medium** | Linux `/proc/net/tcp` の `TCP_SYN_RECV`（`0x03`）状態カウンタと `/proc/net/dev` のバイト/パケットレートEWMA+CUSUM監視（`ids_network` / `linux_edge_ids`）。 |

---

## 3. 検証マッピング

| 制御 | 静的 / 単体検証 | 動的 / エミュレータ検証 | 目標ハードウェア検証 |
| :--- | :--- | :--- | :--- |
| ゼロヒープと境界 | `-Werror -Wconversion -Wshadow -fno-exceptions -fno-rtti`、`cppcheck` | GTest + `ASan`/`UBSan` + mallocカウンタフック + `valgrind` | ESP32/ESP32-S3のRAM/スタックウォーターマーク確認 |
| Wire認証とアンチリプレイ | GTest `test_crypto_wire`（NIST SHA-256 / RFC 4231 HMACベクトル） | `esp32sim` によるUART/UDP障害注入 + `qemu-system-aarch64 -M raspi3b` | 実機ESP32 $\leftrightarrow$ RPiのUART/CAN/UDP試験 |
| CAN / SocketCAN IDS | GTest `test_can_guard` | `linux_edge_ids` 単体試験および仮想CANソケット試験（有効時 `vcan0`） | 実機TWAI + MCP2515/SocketCANバス試験 |
| ROS 2 Safety GateとSROS2 | `ros2-jazzy` 内の `ament_cmake_gtest` | `colcon test` + ライブ攻撃注入 + SROS2エンクレーブ起動 | RPi/Jetson + ESP32 HIL実行 |
