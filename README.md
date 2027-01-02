# WiFi-Deck

[![Firmware CI](https://github.com/xiangwen-ctrl/WiFi-Deck/actions/workflows/firmware.yml/badge.svg)](https://github.com/xiangwen-ctrl/WiFi-Deck/actions/workflows/firmware.yml)
[![Android CI](https://github.com/xiangwen-ctrl/WiFi-Deck/actions/workflows/android.yml/badge.svg)](https://github.com/xiangwen-ctrl/WiFi-Deck/actions/workflows/android.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=xiangwen-ctrl_WiFi-Deck&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=xiangwen-ctrl_WiFi-Deck)
[![Release](https://img.shields.io/github/v/release/xiangwen-ctrl/WiFi-Deck)](https://github.com/xiangwen-ctrl/WiFi-Deck/releases/latest)
![Platform](https://img.shields.io/badge/Platform-BW16--Kit%20(RTL8720DN)-blue)
![Band](https://img.shields.io/badge/Wi--Fi-2.4GHz%20%26%205GHz-crimson)
![Control](https://img.shields.io/badge/Control-UART%20%7C%20WebUI%20%7C%20BLE%205.0-success)
![License](https://img.shields.io/badge/License-GPLv3-blue)

基于 **Ai-Thinker BW16-Kit（Realtek RTL8720DN）** 的便携式 2.4GHz / 5GHz 双频 Wi-Fi 测试与 802.11 协议分析工具。  
在 [Evil-BW16](https://github.com/7h30th3r0n3/Evil-BW16) 的基础上重写了固件调度与通信链路，支持 **BLE 5.0 Android 客户端**、**板载 WebUI** 和 **UART 串口** 3种控制方式，开发板上不用接屏幕或按键就能直接用。用手机蓝牙连接控制时，手机可以正常走移动数据上网，开发板抓包、跳频或关闭热点隐身时也不会断联。

> ⚠️ 本项目仅用于无线安全教学、802.11 协议研究及已获得明确授权的测试场景，请勿用于任何未授权的网络干扰，使用者需自行承担相应法律责任。

---

## 界面预览

### Android 客户端（BLE 5.0）

<p align="center">
  <img src="docs/screenshots/app-scan.jpg" width="45%" alt="Android 频谱扫描页面" />
  &nbsp;&nbsp;
  <img src="docs/screenshots/app-settings.jpg" width="45%" alt="Android 设备参数与链路状态页面" />
</p>

### 板载 WebUI（`http://192.168.1.1`）

<p align="center">
  <img src="docs/screenshots/webui.png" width="92%" alt="板载暗色 WebUI 扫描与控制界面" />
</p>

### 三端功能对照

| 模块 | Android 客户端（BLE 5.0，推荐） | 板载 WebUI（`http://192.168.1.1`） | UART 串口 CLI（`115200`） |
|---|---|---|---|
| 状态栏 | BLE 连接/认证态、重连进度、当前信道、热点/目标/TX 统计、一键急停与锁存解锁横幅 | 定时轮询 `/api/status`、运行状态、TX 计数、BLE 在线提示、一键急停与锁存解锁 | 打印启动诊断、信道切换、TX 统计、`stop` 急停与 `unlock <epoch>` |
| 扫描页 | 2.4G / 5G 频段计数过滤、SSID/BSSID 搜索、RSSI 排序、五态结果提示（部分扫描告警/失败保旧表）与 BSSID 代次绑定 | 2.4G / 5G 标签、信号条、动态扫描倒计时、五态扫描与部分结果告警、BSSID + `scan_seq` 绑定 | `scan`、`results`、`set target <@seq BSSID\|i,j\|all>`（串口保留下标快捷方式并回显 SSID/BSSID） |
| 控制页 | 定向测试、单点测试、定时测试、运行态高亮（自动按 MTU 分批提交 BSSID 列表） | 已选目标概览、定时测试、零目标拦截、过期代次（`409`）自动刷新 | 全部射频测试、定时测试、`stop [all]`、`unlock [<epoch>]` |
| 抓包页 | 6种过滤模式、自动跳频、常用双频信道锁定、滚屏锁、导出分享、同步清空 | 登录鉴权后查看增量 `/api/logs?since=&epoch=`；Web 端抓包自动按15秒定时并在结束后重连恢复 | `start sniff`、`sniff <mode>`、`sniff_time`、`hop on/off`、`set ch`、`clear_logs` |
| 设置页 | 首次配网引导、60 秒配对窗（`pair`）、自定义 BLE 名称 / 只写热点密码与 WebUI 管理口令（`cfg_ack` 确认）、`ap off` 隐身开关 | 口令登录（`X-WD-Token` + CSRF 校验）、修改运行参数、只写改密与重置（禁止 `ap off` 防断联） | `pair [off]`、`unpair`、`set <key> <val>`、`ap on/off`、`info`、`reset_config` |

---

## 硬件与控制方式

### BW16-Kit 硬件说明

**Ai-Thinker BW16-Kit** 开发板采用安信可 BW16 模组（核心 SoC 为 **Realtek RTL8720DN**，内置 **ARM V8 KM4 + ARM V8M KM0** 双核，分别兼容 Cortex-M4F 与 Cortex-M0），单颗芯片集成了：
- **2.4GHz + 5GHz 双频 Wi-Fi（802.11 a/b/g/n）**：支持 2.4GHz（CH 1–13）与 5GHz（CH 36–165），可跑 SoftAP 热点、STA 双频扫描、原始管理帧注入和混杂模式监听；
- **BLE 5.0 低功耗蓝牙**：与 Wi-Fi 共用天线但协议栈独立，Wi-Fi 切信道抓包或关热点时蓝牙依然能正常通信；
- **板载外设**：Type-C 供电（建议 `5V > 500mA`）与 **CH340C** USB 转串口（接 `PA7_LOG_TX` / `PA8_LOG_RX`）、三色 RGB LED（`PA12` / `PA13` / `PA14`）、`RST` 复位键和 `BURN` 烧录键。

官方资料已整理在 [docs/hardware/](docs/hardware/) 目录，需要查引脚或电路可以直接打开：
- [BW16-Kit_V1.2.3_Specification.pdf](docs/hardware/BW16-Kit_V1.2.3_Specification.pdf)（开发板规格书：引脚定义、电气与射频参数、按键与 LED 说明）
- [BW16-Kit_V1.2_Schematic.pdf](docs/hardware/BW16-Kit_V1.2_Schematic.pdf)（V1.2 原理图：Type-C / CH340C 自动下载电路与 GPIO 连接）
- [BW16_V1.2.2_Datasheet_CN.pdf](docs/hardware/BW16_V1.2.2_Datasheet_CN.pdf)（BW16 模组中文规格书：RTL8720DN 架构、天线与供电设计）

### 为什么推荐用蓝牙（BLE 5.0）控制？

开发板本身只有一套 Wi-Fi 射频前端，如果靠连接板载 `WiFi-Deck` 热点来操控（WebUI），会遇到两个实际问题：
1. 板载热点不接外网，单无线网卡的电脑连上后就没法再通过 Wi-Fi 上网，手机通常也只能靠移动数据；
2. 一旦进入混杂模式抓包或者用 `ap off` 关掉热点隐身，板载 Wi-Fi 热点必然断开，网页控制台也就跟着失联了。

走 **BLE 5.0 蓝牙控制（Android App）** 可以把控制链路和 Wi-Fi 射频拆开：
- 开发板上不用焊接屏幕或按键，插上 USB 电源或充电宝就能工作，所有操作都在手机里完成；
- 手机走蓝牙控制不占用 Wi-Fi，可以继续用 4G/5G 移动数据（或正常连家里的路由器 Wi-Fi）上网；开发板抓包跳频或关热点隐身期间，蓝牙连接也一直在线，随时能看报文和一键急停；
- 首次配对请求 **LESC + MITM**，使用 6 位动态配对码（串口打印一次性 6 位 PIN，确认后建立加密绑定）；已绑定手机后续在 App 内点顶部“连接”即可自动复用加密会话，且 BLE 数据通道与蓝牙耳机音频通道（A2DP / HFP）互相独立，互不影响。

### 三种控制方式对比

| 控制方式 | 怎么连 | 适用场景 |
|---|---|---|
| **BLE 5.0 Android App（主力推荐）** | 首次开机或执行 `pair` 开启 60 秒配对窗，在 App 内点“连接”并输入串口 6 位配对码完成绑定 | 链路加密认证、不占 Wi-Fi（手机可正常上网）、不影响蓝牙耳机；支持后台保活、断线自动停机保护与重连、抓包流实时导出以及 `ap off` 隐身模式。 |
| **板载 WebUI** | 首次配网设置自定义热点密码并启用后，连上热点打开 `http://192.168.1.1`，使用管理口令（或热点密码）登录 | 不用装 App，手机或电脑浏览器都能直接用；带会话 Token（`X-WD-Token`）与同源 CSRF 保护；抓包时会自动定时15秒并在结束后恢复热点。 |
| **UART 串口 CLI** | USB 接电脑串口，波特率 `115200` | 可查看 6 位 BLE 配对码、执行首次配网（`set ap_pass`）、查看内存/状态日志并使用全部底层命令，适合桌面调试与首次激活。 |

### 能力边界与协议限制

在开始授权测试前，请先了解以下协议与硬件边界（避免误判工具异常）：

- **仅支持 AP → 广播（`FF:FF:FF:FF:FF:FF`）帧注入**：当前固件的 Deauth / Disassoc 测试帧均以目标 AP 的 BSSID 为源地址、目的地址固定为广播地址，**不支持**扫描关联终端列表或发送定向单播（client-directed，`addr1 = 指定客户端 MAC`）管理帧；部分终端网卡驱动或系统会主动忽略广播 Deauth 帧。
- **不支持绕过 WPA3 / 802.11w（PMF，受保护管理帧）**：WPA3-Personal 强制启用 802.11w PMF，开启 `PMF Required` 的 WPA2/WPA3 混合网络同样会对管理帧执行密码学完整性校验（BIP/CCMP），未认证的伪造 Deauth / Disassoc 帧会被 AP 或客户端直接丢弃——这是 802.11w 标准防护行为，并非开发板或固件故障。
- **硬件射频范围限制**：RTL8720DN 仅支持 **802.11 a/b/g/n**（2.4GHz CH 1–13 / 5GHz CH 36–165，20MHz 带宽监听与注入），不支持 6GHz（Wi-Fi 6E / Wi-Fi 7）、80/160MHz 宽信道解调或 WPA3 SAE 握手破解。

---

## 系统架构

### 整体结构

```mermaid
flowchart LR
    subgraph CH["1. 三通道认证与控制输入"]
        direction TB
        APP["Android 客户端 (BLE LESC+MITM)"]
        WEB["板载 WebUI (Token + CSRF 192.168.1.1)"]
        CLI["UART 串口终端 (115200 baud)"]
    end

    subgraph SCHED["2. 固件统一调度、安全门禁与双槽存储"]
        direction TB
        RING["命令队列 (cmdRing 16槽 / serialCmdQueue 8槽)"]
        STOP["全局急停代次与锁存 (StopLatchState / unlock)"]
        DISPATCH["统一指令解析器 (core_logic + command.cpp)"]
        FLASH["双槽 A/B Flash 存储 (WDK6 + Gen + CRC32 + 回读校验)"]
    end

    subgraph RF["3. RTL8720DN 双频射频执行层"]
        direction TB
        SCAN["五态双频扫描与临时缓冲 (scan_temp_results + scan_seq)"]
        TX["时间片 802.11 帧注入 (stepSlicedTxCycle)"]
        SNIFF["混杂抓包与双频跳频 (promisc_callback + PromiscFlightGuard)"]
    end

    subgraph UP["4. 上行流控与无明文状态回传"]
        direction TB
        HUB["双环形日志与扫描游标 (sniffLogRing / webLogHistory / bleScanPush)"]
        BLE_TX["BLE Notify (MTU 247 + Credit 2/4 限流 + cfg_ack/stop_ack/pair_code)"]
        HTTP_TX["lwIP BSD Socket (Gzip + ETag 304 + 409代次校验)"]
        UART_TX["UART 串口脱敏回显 (<= 25 行/秒 节流输出)"]
    end

    APP -->|"bleWriteCB 入队 cmdRing"| RING
    CLI -->|"pollSerialInput 入队 serialCmdQueue"| RING
    RING --> DISPATCH
    WEB -->|"handleWebClient 同步调用"| DISPATCH

    APP -.->|"stop 抢占"| STOP
    WEB -.->|"stop 抢占"| STOP
    CLI -.->|"stop 抢占"| STOP

    DISPATCH <-->|"双槽交替 + 写后回读校验"| FLASH
    DISPATCH --> SCAN
    DISPATCH --> TX
    DISPATCH --> SNIFF
    STOP -.->|"shouldAbortCycle 即时打断"| SCAN
    STOP -.->|"shouldAbortCycle 即时打断"| TX
    STOP -.->|"shouldAbortCycle 即时打断"| SNIFF

    SCAN --> HUB
    TX --> HUB
    SNIFF --> HUB
    HUB -->|"st / ap / log / cfg / cfg_ack / stop_ack"| BLE_TX
    HUB -->|"GET /api/status /scan /logs"| HTTP_TX
    HUB -->|"诊断与抓包报文"| UART_TX

    classDef client fill:#1e293b,stroke:#38bdf8,stroke-width:1.5px,color:#f8fafc
    classDef sched fill:#172554,stroke:#60a5fa,stroke-width:1.5px,color:#f8fafc
    classDef radio fill:#3b0764,stroke:#c084fc,stroke-width:1.5px,color:#f8fafc
    classDef uplink fill:#064e3b,stroke:#34d399,stroke-width:1.5px,color:#f8fafc
    classDef urgent fill:#450a0a,stroke:#f87171,stroke-width:1.5px,color:#fecaca

    class APP,WEB,CLI client
    class RING,DISPATCH,FLASH sched
    class STOP urgent
    class SCAN,TX,SNIFF radio
    class HUB,BLE_TX,HTTP_TX,UART_TX uplink
```

### 固件端实现细节（10 模块架构）

- **模块化拆分与热路径低/零堆控制**  
  固件按职责拆分为 `WiFi-Deck.ino` 主控调度与 `config`、`ble`、`wifi_scan`、`wifi_attack`、`sniff`、`web`、`command`、`utils`、`core_logic` 共 **10 个模块**，将 `<lwip/sockets.h>` 宏污染隔离在 `web.cpp` 编译单元内，并将零硬件依赖的协议/安全/存储核心逻辑抽离至纯 C++11 模块 `core_logic.h/.cpp` 供主机单测复用。  
  热路径严格控制堆分配：扫描结构体 `WiFiScanResult` 使用定长 `char ssid[33]` 与 `char bssid_str[18]` 原地排序；`promisc_callback()` 与 `web.cpp::sendLogsJSON()` 流式响应路径采用纯栈缓冲两遍写出（零堆分配），`sendScanResultsJSON()` 采用 `1KB` 栈缓冲两遍流式输出（仅在锁内复制一次结果快照）；路由参数解析层仍保留少量短生命周期 `String` 对象以控制固件镜像体积。
- **设备级认证、写只写凭据脱敏与跨通道急停锁存**  
  - **BLE 认证与配对交接**。设备请求 LESC 与 MITM，最低密钥长度为 16 字节。串口按实际认证等级输出 `SC MITM` 或 `Legacy MITM`。应用层接受 `GAP_SEC_LEVEL_AUTHEN` 或 `GAP_SEC_LEVEL_SC_AUTHEN`，认证后才启用业务写入与通知。未配网且未首绑时，固件在可写的空白介质上生成 6 位首配码，正常情况下写入 WDK6 并回读校验。首绑后立即停用首配码。落盘失败时，每 10 秒重试一次，直到成功或进入恢复只读态。启动时若 FTL 已有绑定，固件会补记 WDK6 首绑标志。若 WDK6 已标记首绑但 FTL 为空，设备保持锁定并提示通过串口 `pair` 显式开窗。已绑定手机可申请 60 秒交接窗，App 等待 `pair_code` 回执，主动让位时在有效期内保留显示。
  - **HTTP 会话鉴权与 CSRF 防护**。仅 `GET /`、`GET /api/auth/status` 和 `POST /api/auth/login` 允许匿名访问。其余接口均验证 `X-WD-Token`，令牌缺失、重复、过期或错误时返回 `401`。所有 POST 还会校验同源请求头并拒绝查询参数。WebUI 先核验会话，再请求设备数据，注销或收到 `401` 后清空列表、日志、配置与状态。
  - **口令与缓冲清理**。BLE `id`、HTTP `/api/info` 返回口令设置状态和版本，省略口令明文。`deriveAdminPassHash` 使用带域标签的自定义多轮迭代加盐 SHA-256（2048 轮），与标准 PBKDF2-HMAC-SHA256 不兼容。固件擦除哈希工作区、配置快照、Flash 解码与迁移临时副本、HTTP 请求区及令牌缓冲，并在 BLE/UART 出队时擦除槽位和用完的命令副本。字符串副本、丢弃的未出队槽位、SDK 内部缓冲及历史 Flash 槽仍可能留有数据。
  - **跨通道急停锁存与 BLE 断连保护**：任意通道触发 `stop [#rid]` 即原子推进全局 `stopEpoch`、清空 BLE/UART 全部命令队列与延期任务、推送 `stop_ack` 并进入急停安全锁（拒绝新的射频启动指令直至显式 `unlock <epoch>`）；当 BLE 控制端意外断连时自动清空 `cmdRing` 并中止由 BLE 启动的持续射频或非定时抓包任务。
- **五态双频扫描、不可变 BSSID 绑定与并发安全**  
  异步扫描回调 `scanResultHandler` 先将结果写入临时缓冲 `scan_temp_results`，按实际完成的批次数归类为五态枚举 `COMPLETED / PARTIAL / TIMEOUT / CANCELLED / FAILED`：`COMPLETED` 与 `PARTIAL` 原子替换扫描表并推进 `scan_seq`（`PARTIAL` 同时向 WebUI/App 推送完成批次告警），`CANCELLED / TIMEOUT / FAILED` 丢弃临时缓冲并完整保留旧热点列表、旧勾选与旧 `scan_seq`。  
  BLE 与 HTTP 远程目标入口强制绑定 `scan_seq` 与不可变 BSSID（如 `@<seq> <BSSID,...>`、`+@<seq> <BSSID,...>`、`@<seq> all`、`@<seq>#<count>`），在 `scanMutex` 锁内原子核对，旧代次或任一 BSSID 失配立即拒绝（HTTP 返回 `409`）且零发包；仅本地物理串口（UART）保留数字下标快捷方式并在执行时回显实际命中的 SSID 与 BSSID。  
  扫描只接受 SDK 回传代次与当前批次匹配的回调。停止混杂模式时，若在途回调超时未排空，急停回执仍报告 `active=1`，回调归零前拒绝解锁。`startSniffing()`/`startMonitorSniff()` 返回 `bool` 透传底层切模失败，`set ch` 失败时保持原跳频状态不误清；抓包文本写入 24 槽 `sniffLogRing` 与 32 槽 `webLogHistory`（配合单调递增 `webLogEpoch` 与 `webLogTotalSeq` 防止清空竞态）。
- **BLE 上行分级背压限流**  
  抓包高峰期无限制发 Notify 会耗尽协议栈 TX credit 并导致 1 秒 `st` 心跳饿死或 `0x0108` 超时断连。`bleSendLineCstr` / `bleSendSniffLog` 与主循环采用分级流控：关键控制帧（`cfg`/`cfg_ack`/`id`/`stop_ack`/`st`）`minCredits = 1`（关键控制帧最多协作等待 `8ms`）；扫描结果推流 `minCredits = 2`；高优安全告警帧（`EAPOL`、`Deauth`、`Disassoc`、`Pwnagotchi`）要求 `minCredits = 2` 且主循环优先间隔 `>= 75ms`；普通抓包日志要求 `minCredits = 4`（按控制器实际 credit 池自动缩放）并根据 ATT MTU 在 `100ms–800ms` 间 AIMD 退避。
- **WLAN 热模式切换与双频 BLE 共存调度**  
  针对 RTL8720DN 单射频共用本振（`RF_0x18`）与 Wi-Fi/BLE 共用 PTA 天线仲裁约束，`enterStaMode()` / `startSoftAP()` 改用 SDK 原生 `wifi_set_mode()` 热切换（配合 `dhcps_deinit()`），避免 `wifi_off()` / `wifi_on()` 反复冷重置引发 BLE 断连；`enforceBleCoexPta()` / `restoreBleCoex()` 经驱动 `[pcoex+8]` 互斥锁（`CoexMutexGuard`）保护并在锁获取失败时跳过写入（附编译期 AmebaD `3.1.7` SDK 版本门禁）。双频扫描按 16 批次 `wifi_set_pscan_chan(PSCAN_ENABLE)` 分段执行，双频跳频采用 `2:1` 交错序列（`INTERLEAVED_DUAL_BAND_CHANNELS`），5GHz 定频期间由 `maintainBle5GHzKeepalive()` 周期回切 2.4GHz 保活。
- **WebUI Gzip 压缩、增量轮询与 Flash 双槽 A/B 原子持久化**  
  前端源码维护于 `tools/webui/index.html`，通过 `tools/pack_webui.py` 预压缩为 `webui_gz.h`（`Content-Encoding: gzip`）；`/api/status` 支持 FNV-1a `ETag` / `304 Not Modified`，`/api/logs?since=<seq>&epoch=<ep>` 增量拉取并防清空回写。  
  配置使用 `WDK6` 双槽，支持读取 WDK4、WDK5 和迁移 WDK3。固件写入非活动槽后逐字节回读校验整条记录。若无法确认提交结果，固件停用同值去重，在下一次写入前重新读取双槽。若有上一份已验证配置，固件会尝试补偿写入。收到 `COMMIT_UNKNOWN` 时，RAM 中的值无法证明重启后会加载哪条记录。`ap_restart_pending` 表示已安排重启，不能证明新热点凭据已生效。

### Android 客户端实现细节（`AndroidApp/`）

- **GATT 加密绑定握手、串行写引擎与断线重连状态机**  
  `BleManager`（实现 `BleTransport` 接口并通过 `MainViewModel.Factory` 注入）通过 `BleBondHandshakeTracker` 串联扫描、建链、错峰 `400ms` MTU 协商、服务发现、**MITM 配对绑定确认**、CCCD 订阅与初始同步；下行写入由独立 `BleWriteEngine`（有界 15 槽队列、原子批量 `enqueueBatch`、急停插队、默认写回调超时 `90 ms`，`BleManager` 运行时注入 `1200 ms`，写回调超时后清空普通队列并暂停普通写，重连恢复，急停仍可发送）驱动。意外断线后，`BleReconnectTracker` 先用缓存设备尝试 1 次 `4.5s` 直连，失败后按 MAC 锁定原设备最多扫描退避重试 5 轮：

```mermaid
sequenceDiagram
    autonumber
    participant VM as MainViewModel
    participant BM as BleManager / WriteEngine
    participant FW as BW16 Firmware (BLE NUS)

    VM->>BM: requestBleConnect() -> startScan()
    BM->>FW: ScanFilter(NUS UUID 6E400001...)
    FW-->>BM: ScanResult (lastDevice cached)
    BM->>FW: connectGatt(TRANSPORT_LE)
    FW-->>BM: onConnectionStateChange(STATE_CONNECTED)
    Note over BM,FW: Delay 400ms to avoid slave_init_mtu_req collision (2.2s fallback)
    BM->>FW: requestMtu(247)
    FW-->>BM: onMtuChanged(mtu=247)
    BM->>FW: discoverServices()
    FW-->>BM: onServicesDiscovered(NUS RX/TX)
    Note over BM,FW: If unbonded: LESC+MITM 6-digit passkey bonding (60s window)
    BM->>FW: writeDescriptor(CCCD = ENABLE_NOTIFICATION)
    FW-->>BM: onDescriptorWrite(GATT_SUCCESS)
    BM->>VM: connectionState = CONNECTED
    BM->>FW: sendCommand("info") + sendCommand("results")
    FW-->>VM: Notify cfg + plaintext-free id(passSet/passVer) + sync_begin..sync_end(seq,st)
    Note over BM,FW: On unexpected disconnect: FW auto-stops BLE-owned RF; App retries 1x direct + 5x scan
```

- **后台保活、UTF-8 字节分帧与严格快照校验**  
  连接或重连期间自动启动 `connectedDevice` 前台服务 `BleKeepAliveService`；上行分片由 `BleLineFramer`（单行上限 `4096B`）按字节攒够整行 `\n` 再解码 UTF-8。`MainViewModel` 在主线程单通道顺序消费（每轮最多 64 条后 `yield()`），对 `st`/`cfg` 校验必需数值字段防止残缺帧以默认值 0 误覆盖状态；所有密码框默认密文遮罩、仅写不回填、收到 `cfg_ack` 成功后自动清空；勾选多目标超出 `min(MTU-3, 219B)` 单包上限时自动按同一 `@<seq>` 拆分为 `set target` 分批提交并带目标数校验启动；`sendStopAll()` 显式区分本地已提交、超时未确认与匹配的设备 `stop_ack` 确认，心跳只作状态观察；`sendSetChannel()` 不再本地入队即假报“已锁定”，统一以设备回传 `st` 为准。

---

## 快速开始

### 硬件与编译环境

- **开发板**：**Ai-Thinker BW16-Kit**（RTL8720DN），请用支持数据传输的 USB 线接电脑或独立供电口。
- **固件环境**：Arduino IDE 2.x 或 `arduino-cli`，安装 **Realtek Ameba Boards (AmebaD)** **`3.1.7`**，开发板管理器地址：
  ```text
  https://github.com/ambiot/ambd_arduino/raw/master/Arduino_package/package_realtek_amebad_index.json
  ```
- **Android 环境**：手机需 **Android 8.0+**（`minSdk 26`，`targetSdk 36`）；从源码编译需 **JDK 17+** 与 **Android SDK 36**（Build Tools `35.0.0`）。

### 烧录固件

**方式一：Windows 一键烧录（无需安装 Arduino IDE）**  
前往 [GitHub Releases](https://github.com/xiangwen-ctrl/WiFi-Deck/releases/latest) 下载 **`WiFi-Deck-v3.1.0-FlashTool.zip`** 并完整解压，双击 **`一键烧录固件.bat`**：脚本会自动识别 USB 串口，带自动下载电路的 BW16-Kit 直接回车即可免按键自动烧录；旧版开发板或外接串口模块可选模式 `[2]`，按提示**按住板载 `BURN` 键不放 → 短按一下 `RST` 键 → 松开 `BURN` 键**完成烧录。

**方式二：Arduino IDE / 命令行源码烧录**
1. Arduino IDE 打开根目录 `WiFi-Deck.ino`，开发板选 **`Ai-Thinker BW16 (RTL8720DN)`**。
2. **进入下载模式**：支持自动下载的 BW16-Kit 可开启 `Auto Flash Mode: Enable` 直接上传；或手动**按住板载 `BURN` 键不放 → 短按一下 `RST` 键 → 松开 `BURN` 键**。
3. 选好串口点上传即可（串口监视器波特率 **`115200`**）。

命令行编译与烧录（`arduino-cli`，需传入 SDK `3.1.7` 门禁宏）：
```bash
arduino-cli compile --clean --fqbn realtek:AmebaD:Ai-Thinker_BW16 --warnings all \
  --build-property "compiler.c.extra_flags=-DWIFIDECK_AMEBAD_SDK_VERSION=30107" .
arduino-cli upload -p COM6 --fqbn realtek:AmebaD:Ai-Thinker_BW16:AutoUploadMode=Enable .
```

### 首次配网、蓝牙配对与日常使用

> 🔐 **安全待配网机制（无默认弱口令）**：全新烧录、执行 `reset_config` 或双槽 Flash 均损坏时，开发板自动进入**安全待配网态**——**默认关闭 SoftAP、WebUI 与一切射频发射**，不再使用公开默认弱口令（已禁止设置 `12345678`）。

1. **步骤 1 — 蓝牙 6 位配对码绑定（Android App）**：
   - 下载安装对应版本 APK（按提示授予蓝牙/附近设备权限；Android 8–11 需同时开启定位），用 USB 连接电脑打开串口监视器（`115200`）观察输出。
   - 未配网且未首绑时，正常写入并校验的 6 位首配码可跨重启使用。若配置区只读或提交结果未知，固件会告警，新生成的首配码仅按本次 RAM 状态使用，重启后请重新核对。
   - **免电脑添加第 2 / 第 3 台手机**：打开已绑定的手机 App，在 **设备参数 → 开启 60s 配对窗**，本机屏幕会直接弹出一次性 6 位大号配对码与 60 秒倒计时，点击**「断开本机让位给新手机」**后用新手机连接输入即可完成绑定（已登录的板载 WebUI 同样支持开启 60 秒配对窗并显示配对码；串口仍支持 `pair` / `pair off` / `unpair`）。
2. **步骤 2 — 设置自定义热点密码激活设备**：
   - 方式 A（串口）：在 `115200` 串口执行 `set ap_pass <8~63位自定义密码>`（可选执行 `set admin_pass <8~63位独立管理口令>` 将 WebUI 登录口令与热点密码隔离）。
   - 方式 B（Android App）：进入 **设置页** 输入自定义热点密码保存，收到板端 `cfg_ack` 确认写入双槽 Flash 后输入框自动清空，设备激活并启动 SoftAP。
3. **步骤 3 — 登录板载 WebUI（可选）**：
   - 手机或电脑连接热点（默认名称 `WiFi-Deck`，密码为您在第 2 步设置的自定义密码），浏览器访问 **`http://192.168.1.1`**。
   - 在登录弹窗输入 WebUI 管理口令（未单独设置 `admin_pass` 时默认使用自定义热点密码）完成认证；页面会自动携带 `X-WD-Token` 并受同源 CSRF 保护。
4. **日常操作关键安全机制**：
   - **急停锁存与解锁**：任意入口触发急停后，设备立即中止全部射频并锁定安全态（返回 `stop_ack` 与当前代次 `epoch`），期间拒绝新的射频启动指令；核对现场安全后在 App/WebUI 点击解除急停锁（或在串口执行 `unlock <epoch>`）方可恢复操作。
   - **五态扫描与 BSSID 绑定**：扫描结果按完成度区分 `COMPLETED / PARTIAL / TIMEOUT / CANCELLED / FAILED`——取消、超时或失败时保留原有热点列表与勾选，部分完成时界面给出已完成批次警告；远程攻击/单点测试强制绑定当前 `scan_seq` 与不可变 BSSID，扫描表刷新后旧代次请求会被自动拦截。
   - **配置区恢复**。一个槽损坏时可加载另一个有效槽。双槽损坏、旧区损坏、读取异常或迁移失败时，设备可能进入只读恢复态。先重启重试读取或迁移。若确定放弃旧配置，可通过串口或已认证 BLE 显式执行 `reset_config`。这会重建未配网记录并尝试清理旧区，旧设置可能丢失。仅当新记录回读校验通过后才恢复写入，普通设置和自动保存不能解除只读保护。
- **本地编译 App 与跑单元测试 / Lint**：
  ```bash
  cd AndroidApp
  ./gradlew testDebugUnitTest lintDebug assembleDebug --no-daemon
  ```
  > Windows PowerShell 请将 `./gradlew` 换为 `.\gradlew.bat`，调试包位于 `AndroidApp/app/build/outputs/apk/debug/app-debug.apk`。
- **构建正式签名 Release APK（启用 R8 混淆与资源裁剪）**：  
  在 `AndroidApp/keystore.properties`（已被 `.gitignore` 忽略）中填写 `storeFile`、`storePassword`、`keyAlias`、`keyPassword`，或通过环境变量 `RELEASE_STORE_FILE`、`RELEASE_STORE_PASSWORD`、`RELEASE_KEY_ALIAS`、`RELEASE_KEY_PASSWORD` 注入后执行：
  ```bash
  cd AndroidApp
  ./gradlew assembleRelease --no-daemon
  ```
  > 维护者在 GitHub Actions 打 `v*` Tag 自动发版前，需在仓库 Secrets 配置 `RELEASE_KEYSTORE_BASE64`、`RELEASE_STORE_PASSWORD`、`RELEASE_KEY_ALIAS`、`RELEASE_KEY_PASSWORD`；统一发布工作流 `.github/workflows/release.yml` 会串行门禁 Firmware CI 与 Android CI 后再发布签名 APK 与固件源码包（`WiFi-Deck-<tag>-FlashTool.zip` 一键烧录包暂不由 `release.yml` 自动生成，发版后由维护者基于当次 CI 固件产物手动打包补传至对应 Release）。

---

## 目录与协议参考

### 目录结构

```text
WiFi-Deck/
├── WiFi-Deck.ino                          # 主控入口：setup() 初始化与 loop() 时间片调度
├── config.h / config.cpp                  # 双槽 A/B (WDK6) Flash 原子读写校验、固件版本与全局参数
├── ble.h / ble.cpp                        # BLE LESC+MITM 配对门禁、NUS 服务、指令队列与 Credit 2/4 流控
├── wifi_scan.h / wifi_scan.cpp            # 2.4G/5G 五态扫描、临时缓冲、scan_seq+BSSID 绑定与 scanMutex 保护
├── wifi_attack.h / wifi_attack.cpp        # 802.11 帧构造、时间片注入、AmebaD 3.1.7 门禁与 PTA 互斥共存
├── sniff.h / sniff.cpp                    # 802.11 混杂抓包、PromiscFlightGuard、双环形日志与 epoch 游标
├── web.h / web.cpp                        # lwIP BSD Socket HTTP 服务、会话鉴权/CSRF、Gzip、ETag 304 与流式响应
├── command.h / command.cpp                # UART / BLE / HTTP 统一命令解析、全局急停锁存与脱敏分发
├── utils.h / utils.cpp                    # 喂狗、MAC 格式化、URL 解码与 String 包装辅助
├── core_logic.h / core_logic.cpp          # 零硬件依赖纯 C++11 安全/协议/双槽存储/五态扫描/BSSID 校验核心
├── webui_gz.h                             # 由 pack_webui.py 生成的 Gzip 压缩 WebUI PROGMEM 头文件
├── tests/
│   ├── firmware/                          # 固件主机侧纯逻辑单测（ASan/UBSan）与互斥/推流隔离测试
│   ├── webui/                             # WebUI 急停回执与会话状态 Node.js 回归测试
│   └── ci/                                # Android Release APK aapt2 门禁自检测试
├── tools/
│   ├── pack_webui.py                      # WebUI 确定性 Gzip 打包与完整性自检脚本
│   └── webui/index.html                   # 板载暗色 WebUI 独立前端源码
├── AndroidApp/                            # Android 客户端 (Kotlin + Jetpack Compose + MVVM)
│   └── app/src/
│       ├── main/java/io/github/xiangwen/wifideck/
│       │   ├── MainActivity.kt            # 权限/蓝牙/定位门禁链与系统蓝牙广播监听
│       │   ├── data/
│       │   │   ├── BleManager.kt          # BLE 扫描、连接、MTU 协商与 GATT 生命周期编排
│       │   │   ├── BleBondHandshakeTracker.kt # LESC+MITM 绑定握手状态机
│       │   │   ├── BleMtuNegotiationTracker.kt # ATT MTU 协商与 Android 14–16 兜底重试状态机
│       │   │   ├── BleWriteEngine.kt      # 有界写队列、原子分批、默认 90 ms，实际写回调等待 1200 ms
│       │   │   ├── BleReconnectTracker.kt # 断线重连状态机（快速直连切扫描 + 退避）与 ACK 追踪
│       │   │   ├── BleProtocol.kt         # BleTransport 契约、UTF-8 分帧、BSSID 分片编解码与诊断脱敏
│       │   │   ├── BleKeepAliveService.kt # connectedDevice 前台保活服务
│       │   │   └── Models.kt              # @Immutable 状态、配置、五态扫描、急停回执与日志模型
│       │   └── ui/
│       │       ├── MainViewModel.kt       # Factory 依赖注入、严格快照校验、75ms 合批与防误攻校验
│       │       ├── MainScreen.kt          # 底部四标签页导航与页面状态保持
│       │       ├── components/            # 顶部遥测仪表盘、门禁弹窗、急停锁存横幅与公共卡片
│       │       ├── tabs/                  # ScanTab / ControlTab / SniffTab / SettingsTab
│       │       └── theme/                 # 暗色主题配色
│       └── test/java/io/github/xiangwen/wifideck/
│           ├── data/BleBondHandshakeTrackerTest.kt
│           ├── data/BleMtuNegotiationTrackerTest.kt
│           ├── data/BleProtocolTest.kt
│           ├── data/BleReconnectTrackerTest.kt
│           ├── data/BleWriteEngineTest.kt
│           ├── data/ModelsTest.kt
│           └── ui/MainViewModelTest.kt
├── docs/
│   ├── hardware/                          # BW16-Kit 官方规格书与原理图 PDF
│   └── screenshots/                       # Android 客户端与 WebUI 界面截图
├── .github/workflows/
│   ├── firmware.yml                       # WebUI Gzip 校验、主机单测与 BW16 镜像门禁 CI
│   ├── android.yml                        # 单元测试、完整 lintDebug 与 Debug/Release APK 构建 CI
│   └── release.yml                        # 统一 Tag 发布门禁（串联 Firmware + Android CI 后发布）
├── LICENSE
└── README.md
```

<details>
<summary>📡 展开查看：完整串口/BLE 控制指令、BLE JSON Lines 协议与 HTTP API</summary>

#### 1. 统一控制指令（UART / BLE 共用，单条上限 219B，串口以 `\r` / `\n` 结尾）
```text
# 扫描与查询
scan                                      results                         info                    help
tx_stats                                  reset_txstats

# 射频测试（BLE/HTTP 强制 @<seq> + BSSID 或 @<seq> all；仅 UART 保留数字下标快捷方式并回显 SSID/BSSID）
start deauther @<seq> <BSSID,...|all>     disassoc @<seq> <BSSID,...|all> single_ap @<seq> <BSSID>
attack_time <ms> @<seq> <BSSID,...|all>   random_attack                   stop [all|deauther] [#rid]
unlock [<epoch>]

# Flood / Jam / 嗅探克隆
beacon_flood                              probe_flood                     signal_jam              deauth_sniff

# 混杂抓包与信道跳频
start sniff                               sniff all|beacon|probe|deauth|eapol|pwnagotchi
sniff_time <ms> [mode]                    stop sniff                      clear_logs
hop on                                    hop off                         set ch <channel>

# 认证配对、参数配置与热点控制（双槽 Flash 校验提交；ap off 仅允许 BLE 与串口）
pair [off]                                unpair
set target [@<seq> <BSSID,...|all>|+@<seq> <BSSID,...>]
set num_frames <n>                        set cycle_delay <ms>            set scan_time <ms>
set start_channel <c>                     set scan_cycles on|off          set led on|off          ap on|off
set ble_name <name>                       set ap_ssid <ssid>              set ap_pass <pass>
set admin_pass <pass>                     reset_config
```

#### 2. BLE GATT（Nordic UART Service，MITM 认证保护，优先协商 LESC）与上行 JSON Lines
- **Service UUID**：`6E400001-B5A3-F393-E0A9-E50E24DCCA9E`
- **RX (Phone → Board)**：`6E400002-B5A3-F393-E0A9-E50E24DCCA9E`（`Write` / `Write Without Response`，需 `AUTHEN` 加密认证）
- **TX (Board → Phone)**：`6E400003-B5A3-F393-E0A9-E50E24DCCA9E`（`Notify`，CCCD 需认证链路后放行）

分片发送中断时，固件先单发换行符再发下一行。Android 丢弃并计数空行、残片和超长行。收到 `id.cfgRid=1` 后，App 使用 `set <key>#<rid> <value>` 或 `reset_config#<rid>`。请求号是非零 32 位无符号整数，确认须匹配连接会话、键名及请求号。旧固件沿用原命令，身份保存按唯一待办和版本核对，超时后需重连核实。串口格式不变。

| `t` 类型 | 用途 | 核心字段 |
|---|---|---|
| `scan_begin` / `scan_end` | 主动扫描起止 | `seq`：扫描代次，`n`：数量，`st`：五态结果，`done`/`tot`：批次数（中止附 `err:1, kept:1` 保旧表） |
| `sync_begin` / `sync_end` | `results` 回读或间隙重扫同步 | `seq`、`n`、`st`、`done`/`tot`（不触发主动扫描超时） |
| `ap` | 单条扫描热点 | `seq`：扫描代次，`i`：索引，`s`：SSID，`b`：BSSID，`c`：信道，`r`：RSSI，`sel`：选中标志 |
| `st` | 每秒或状态变更心跳 | `atk`/`dis`/`bcn`/`prb`/`jam`/`snf`、`snfOn`、`sMode`、`hop`、`ch`、`ok`/`fail`、`rem`、`ap`、`se`（急停代次）、`lk`（锁存状态） |
| `stop_ack` | 设备端急停回执 | `rid`：请求 ID，`epoch`：新急停代次，`locked`：锁存标志，`active`：射频残留标志 |
| `cfg` / `id` | 运行配置与只写身份同步 | `delay`、`scan`、`frames`、`ch`、`sc`、`led`、`ap`、`prov`、`adminSet`、`ver` / `ssid`、`passSet`、`passVer`、`adminSet`、`adminVer`、`ble`（不含明文密码） |
| `cfg_ack` | 配置与改密持久化回执 | `rid`（未指定为 0）、`key`、`ok`（0\|1）、`passVer`、`adminVer`、`apPending`（失败附无秘密 `err`） |
| `log` | 抓包报文与系统提示 | `m`：单行脱敏日志文本 |

#### 3. WebUI HTTP API（`192.168.1.1:80`，同源访问 + Token 会话鉴权）
HTTP 读请求和分段写响应共享 2,500 ms 预算，流式发送期间允许高优急停抢占。单线程服务仍需等待当前连接让出执行权，驱动、Flash 操作及关闭套接字的耗时需实测。

会中断热点的切模请求返回 `202 Accepted`，正文包含 `status="accepted"` 和本次启动期间递增的 `op_id`。重连后核对 `/api/status` 中最近一次的 `op_id`、`op_started` 与当前 `sniffing`。序号不同则结果未知。

| 路由 | 方法 | 说明 |
|---|---|---|
| `/` | `GET` | 内置暗色 WebUI 页面（`Content-Encoding: gzip` 预压缩传输） |
| `/api/auth/status` / `login` / `logout` | `GET` / `POST` | 查询鉴权与锁定态 / 口令登录签发 `X-WD-Token` / 注销当前会话（强制同源 CSRF 头校验） |
| `/api/scan` | `GET` / `POST` | 流式读取扫描表（含 `scan_seq`、`scan_status`、`done_batches`/`total_batches`） / 异步触发扫描（`202 Accepted` 返回 `scan_seq` 与 `scan_attempt_seq`） |
| `/api/status` | `GET` | 查询运行态、急停锁存（`stop_latched`/`stop_epoch`）、五态扫描进度、信道、TX 统计与 `ble_connected`（支持 `If-None-Match` / `304`） |
| `/api/info` 或 `/api/config` | `GET` | 查询配置参数、固件 `version` 与 `pass_set`/`pass_ver`/`admin_set`/`admin_ver`（绝不返回密码明文） |
| `/api/logs` / `/api/logs/clear` | `GET` / `POST` | 零堆流式读取抓包历史（支持 `?since=<seq>&epoch=<ep>`） / 递增 `epoch` 清空日志防旧轮询覆盖 |
| `/api/command` / `/api/target` / `/api/config` | `POST` | 脱敏执行控制指令（禁止 `ap off`，过期代次返回 `409 stale_scan`）、按 `scan_seq`+`bssids` 校验目标、双槽持久化配置（返回 `ap_restart_pending`/`pass_ver`/`admin_ver`） |

</details>

---

## 常见问题排查

1. **上传固件时串口连接超时 / 进不去烧录模式？**  
   确认用的是带数据传输的 USB 线并装好 CH340 驱动；点上传前先手动进下载模式：**按住 `BURN` 不放 → 短按 `RST` → 松开 `BURN`**。
2. **全频段发包或扫描时开发板偶尔自动重启？**  
   双频连续发射瞬态电流较大，电脑前置 USB 口或细长线压降大时容易触发欠压复位，换主板后置 USB 口或独立 5V 供电即可。
3. **全新烧录或恢复默认后搜不到 `WiFi-Deck` 热点？**  
   这是安全待配网态的正常行为：固件已彻底移除公开默认弱口令（`12345678`），未设置自定义密码前默认关闭 SoftAP 与射频发射。请通过串口（`115200`）或已配对的 BLE App 设置 8–63 位自定义热点密码（`set ap_pass <自定义密码>`）后即可激活热点。
4. **App 蓝牙配对失败或扫不到开发板？**  
   请确认：① 已通过串口或授权终端执行 `pair` 开启 60 秒配对窗并输入串口打印的 6 位 PIN；② 若板子已绑定其他手机或重刷过固件导致旧绑定失效，请在手机系统蓝牙里取消配对旧记录，必要时串口执行 `unpair` 后重新 `pair`；③ Android 8–11 扫 BLE 需开启系统“位置信息（GPS）”总开关，且 BW16 同一时间仅允许 1 台手机连接。
5. **在 WebUI 点开始抓包后网页怎么断开了？**  
   芯片进混杂抓包模式时必须关闭热点，从 Web 端发起抓包会自动跑15秒定时抓包，结束后自动拉起热点和80端口，页面会重连并读取结果；想长时间抓包请用蓝牙 App。
6. **急停后点击开始攻击没反应或提示已锁定？**  
   急停触发后会进入安全锁存态（防旧队列指令复活），需先在 App/WebUI 点击解除急停锁（或串口发送 `unlock <epoch>`）后再发起新的测试任务。
7. **改完自定义 Wi-Fi 或 BLE 蓝牙名后需要按 `RST` 吗？**  
   **建议改完按一下板载 `RST` 键。** 新名称与密码在收到 `cfg_ack` 后已通过双槽 Flash 校验落盘（断电不丢），但蓝牙在连接态下不会立刻重广播、手机系统也可能缓存旧名，重启最稳妥。
8. **为什么对部分路由器发 Deauth / Disassoc 完全无效？**  
   常见原因有两类：一是目标网络启用了 **WPA3** 或 **802.11w PMF（受保护管理帧）**，路由器与终端会直接丢弃未认证的伪造管理帧；二是本工具当前仅发送 **AP → 广播** 的 Deauth / Disassoc 帧（不支持定向单播指定 STA MAC），部分终端固件会主动忽略广播解除认证帧。这属于协议防护与工具能力边界，并非硬件或固件故障。

---

## 版本记录

- **v3.1.0**：全链路可靠性与安全边界深度加固、实机并发扫描竞态修复与自动化回归体系扩展（固件与 Android 客户端同步升级至 `v3.1.0` / `versionCode = 310`，与 `v3.0.0` `WDK6` 配置区及正式签名 APK 保持平滑升级兼容）：
  - **急停回执一致性与端到端请求关联**：Android 与 WebUI 均严格校验急停回执完整字段、请求号、连接会话与递增 `stopEpoch`，拒绝残缺、过期或矛盾（`active=true`）确认并将心跳 `st` 仅作状态观察；WebUI 明确区分“本次急停已确认”与“观察到锁存”横幅；BLE 配置保存协议新增 `id.cfgRid=1` 能力与 `set <key>#<rid>` / `reset_config#<rid>` 请求号关联（向下兼容旧固件），杜绝迟到 GATT 回调或旧回执误覆盖状态；GATT 写超时后自动冻结普通写与批量写直至重连恢复，同时保持急停通道独立可用。
  - **Flash 故障恢复、AP 凭据退役与绑定一致性**：`DualSlotFlashStore` 区分空白介质、`COMMIT_UNKNOWN`（提交未知）与 `RECOVERY_READ_ONLY`（故障只读保护），禁止回读异常时误去重或自动保存覆盖可恢复旧槽，支持已验证旧配置补偿及 UART / 已认证 BLE 显式 `reset_config` 重建恢复；区分已保存与已生效 SoftAP 凭据版本，急停时及时退役过期热点，重新配网后废弃旧延迟关热点任务；核对 FTL 与 `WDK6` 首绑状态并支持落盘失败后有界重试，BLE 安全校验核对 `SC` / `MITM` 及 16 字节密钥下限。
  - **HTTP 鉴权收紧、并发扫描/抓包排空与流控修复**：HTTP 统一将非公开路由纳入 `X-WD-Token` 鉴权（拒绝缺失、伪造或重复令牌），单客户端读写共享 `2,500ms` 预算并支持流式发送期高优急停抢占；会中断热点的切模请求改为返回 `202 Accepted` + `op_id`，WebUI 重连后核对 `op_id` / `op_started` 确认结果，并修复 UTF-8 口令长度校验、清日志竞态、同步快照覆盖、配对窗期限清理与注销/401 清屏；固件端引入 `ScopedSecureZero` 擦除请求区/命令槽/Flash 临时副本，强化 `scanMutex` 缺锁快速失败、扫描回调批次代次过滤、混杂模式停止在途回调排空及 AmebaD `3.1.7` 共存互斥门禁；修复并发 `results` 同步在 BLE `scan_end` 推流期间覆盖扫描终态导致的 App 扫频超时竞态。
  - **测试覆盖与发布门禁增强**：`Android CI` `aapt2 dump badging` 校验改为独立退出码、包名与非 `debuggable` 故障关闭门禁；全仓回归测试扩充至固件主机侧 **50 组 / 840 断言**（ASan+UBSan）、固件互斥与推流隔离 **7 项**、WebUI Node.js 回归 **14 项**、Android JVM 单测 **101 项**（`lintDebug` 0 问题）及 CI 门禁自检测试，并完成 BW16 开发板与 Android 实机回归验收。
- **v3.0.0**：零默认弱口令安全架构大升级、AmebaD 3.1.7 底层 4 处致命根因修复与二进制安全门禁、以及三端实机验收加固（固件与 Android 客户端同步升级至 `v3.0.0` / `versionCode = 300`）：
  - **升级提示（v2.x → v3.0.0）**。从有效 WDK3 记录迁移时会保留符合当前规则的自定义热点口令。公开默认口令和无效口令不会沿用，设备进入安全待配网态。记录损坏且无可恢复副本、读取异常或迁移失败时，设备保持热点关闭，请参阅上面的配置区恢复说明。
  - **安全架构全面升级**：彻底退役默认弱密码并引入安全待配网态（`prov=0` 禁用 SoftAP / WebUI / RF）；BLE 请求 **LESC + MITM** 加密认证，在正常可写且校验成功时将首次配对码持久化至 `WDK6`，支持已绑定手机/WebUI 无电脑开启 60s 新机配对交接窗（`pair` / `pair off`）；WebUI 强制会话 Token（`X-WD-Token`）+ 同源 CSRF 鉴权，修改 `ap_pass` / `admin_pass` 后会话即时失效并强制重新认证（`reauth_required`）；引入跨通道全局急停代次锁存（`stop` / `unlock <epoch>`）与 `@<seq> <BSSID>` 强绑定目标校验，全链路移除密码明文回显并脱敏日志。
  - **AmebaD 3.1.7 底层根因修复（4 处）与 CI 安全门禁**：① 隔离 `<errno.h>` / `mbedtls/sha256.h` 避免宏冲突与 `_rtl_vsprintf` HardFault；② `setup()` 前置 `LwIP_Init()` 配合原生热切 SoftAP（`wifi_set_mode` / `wifi_start_ap` / `dhcps_init`），彻底消除首次激活冷 `wifi_off()` 锁死 `GNT_BT=0` 导致 BLE 失联；③ 纯 C++11 路径拆分函数（`extractHttpPathWithoutQueryCstr`）绕开 SDK 链接脚本 `__wrap_strchr`→`_strcmp` 错误别名引发的 WebUI HardFault；④ 移除 `closeWebClient()` 中的 `lwip_shutdown(SHUT_WR)` 与 `delay(5)`，根治 lwIP 2.0.2 半关闭触发 `LAST_ACK`/`TIME_WAIT` `MEMP_TCP_PCB` double-free 与 `tcpip_thread` 死循环看门狗复位；`Firmware CI` 新增 `arm-none-eabi-nm` 与 `arm-none-eabi-objdump` 二进制符号及反汇编安全门禁，主机侧单测扩充至 40 组 / 654 断言（ASan+UBSan）。
  - **AndroidApp 与 WebUI 加固**：修复锁存/未激活状态下扫频卡死、`onCharacteristicWrite` 认证错误恢复、`createBond()==false` 导致的 90s 握手死锁；放宽扫描看门狗至 ≥24s 并修复扫描列表贴顶不漂移；补齐 `MTU=23` 回退兜底与 `CONFIG_ACK` 优先确认；为 App 与 WebUI 恢复出厂默认配置增加二次确认弹窗，修正断连态设置提示文案、表单校验与参数错误区分（避免误报热点重启）。
- **v2.3.0**：WebUI 异步扫描重构、抓包与零堆加固、固件主机侧单测门禁及 Android 正式签名 Release 发布（固件与 Android 客户端同步升级至 `v2.3.0` / `versionCode = 230`）：
  - **WebUI 异步 `202` 扫描与零堆日志流**：将 `POST /api/scan` 及 `/api/command`（`cmd=scan`）改为立即返回 `202 Accepted` 并延后 120ms 在主循环调度双频扫描，`/api/status` 新增 `scanning` / `scan_seq` / `scan_failed` 并混入 FNV-1a ETag，前端改为状态轮询彻底消除默认 10s 超时假报错；重写 `web.cpp::sendLogsJSON()` 移除 4KB `malloc` 快照，改为临界区游标一致性校验 + `128B` 栈缓冲按槽位两遍流式写出，实现 `sendLogsJSON()` 流式热路径零堆分配。
  - **抓包限流、并发与细节加固**：为 `SNIFF_ALL` 下未节流的 `[MGMT] Other subtype` 与 `[EXT] Type` 分支补充独立 300ms 冷却并抽取 `passPromiscThrottle()`，防止 Action/Auth/Assoc 突发帧冲满 24 槽 `sniffLogRing` 并丢弃 EAPOL/Deauth；统一 `scan_done` / `scan_accepting` 临界区读写原语并补充 5GHz CH161 批次约束注释；将 Beacon 帧 TSF 改为 64 位微秒计数；Flash 加载非法 SSID/密码回落默认值时打印串口 `[WARN]`；清理 11 个重构残留死函数（`targetAttack` 及 `web.cpp` 10 个旧 String 封装）。
  - **纯逻辑模块拆分与固件主机侧单测 CI**：抽离零硬件依赖纯 C++11 模块 `core_logic.h/.cpp`，在 `tests/firmware/test_firmware_logic.cpp` 新增 16 组 / 110 条断言的主机侧单测套件（覆盖 `isEAPOL`、`extractSsidCstr`、`sanitizeUtf8BytesToCstr`、`jsonEscapeTruncatedToBuf`、`parseHttpRequestLineCstr`、`parseContentLengthHeaderCstr`、`calcCrc32`、`parseStrictLongCstr`），并接入 `Firmware CI` 以 `g++ -std=c++11 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined` 自动门禁。
  - **Android 正式签名 Release 构建与能力边界文档**：`build.gradle.kts` 接入环境变量与本地 `keystore.properties` 签名配置，`Android CI` 切换为正式签名 + R8 混淆与资源裁剪发布 `app-release.apk`（体积由约 `15.2MB` 降至约 `1.2MB`，经 `apksigner` 验签并强制校验非 `debuggable`）；补充 README 仅支持 AP → 广播帧与 WPA3 / 802.11w PMF 协议防护边界说明。
- **v2.2.1**：全仓库 SonarQube Cloud 静态分析与安全加固（Quality Gate 通过，Security / Reliability / Maintainability 全 **A**，0 告警）：
  - **固件 ABI 与边界安全**：按 Realtek `lib_wlan.a` 真实 `56B` 布局定义 `RltkWlanInfo` 结构体并附 32-bit `static_assert` 保护，消除 `rltk_wlan_info` 越界与严格别名风险；将临界区内 6 处 `volatile` 计数器的复合自增/自减改写为显式读-改-写；新增纯 C++11 零堆分配 `boundedStrLen` / `boundedStrCopy`，统一替换全部 30 处 `strcpy` / `strncpy` / `strlen` 并保持热路径零堆设计。
  - **板载 WebUI 无障碍与语义规范**：将 11 处交互式 Tab / 筛选 Chip 改为原生 `<button type="button">` 并补齐 10 处表单 `<label>` 绑定，同步重新打包 `webui_gz.h` 并通过 `--check` 校验。
  - **Android 与 CI 供应链加固**：Android 清单显式禁用 `allowBackup` 与 `usesCleartextTraffic` 并升级至 `v2.2.1`（`versionCode = 221`）；启用跨平台兼容的 `AndroidApp/gradle.lockfile` 依赖锁定；将 CI 第三方 GitHub Actions 全部固定至完整 40 位 Commit SHA，新增 `.sonarcloud.properties` 排除自动生成头与构建产物。
- **v2.2.0**：根治关闭热点（`ap off`）、双频扫描（`scan`）、混杂抓包（`start sniff`）、双频跳频（`hop on`）、`deauth_sniff` 及 5GHz 发包期间 BLE 超时断连（`0x0108`）与无法重连的底层共存顽疾：
  - **WLAN 热模式切换与 PTA 互斥保护**：`enterStaMode()` 与 `startSoftAP()` 改用 SDK 原生 `wifi_set_mode()` 热切换（配合 `dhcps_deinit()`），彻底消除 `wifi_off()` / `wifi_on()` 反复冷重置射频/PTA 引发蓝牙失联的问题；新增基于驱动内部 `[pcoex+8]` 互斥锁的 `CoexMutexGuard` 保护 `enforceBleCoexPta()` / `restoreBleCoex()`，同步恢复 `0x778=0x01`、`0x6c0/0x6c4=0x55555555`、`0x6c8=0x0000FFFF` 并清除 KM0 `H2C 0x60` PS-TDMA 残留，混杂抓包运行于 `RTW_MODE_STA`；
  - **双频分段扫描与 5GHz BLE 保活**：针对 RTL8720DN 单射频共用本振（`RF_0x18`）特性，将双频扫描重构为 16 批次 `wifi_set_pscan_chan(PSCAN_ENABLE)` 分段扫描（所有 5GHz 批次严格限制为 `≤2` 个信道、批次间回切 2.4GHz `CH 1` 留出 `95ms` BLE 喘息窗口）并移除扫描等待循环内的无锁 PTA 写入；双频跳频重构为 `INTERLEAVED_DUAL_BAND_CHANNELS`（`2:1` 5GHz/2.4GHz 交错，单次 5GHz 驻留 `≤700ms`），新增 5GHz 定频抓包/发包期间的 `maintainBle5GHzKeepalive()` 保活窗口；
  - **BLE 链路协同与 Android 客户端增强**：优化固件 BLE 连接参数协商（`30–50ms` 间隔、`6000ms` 监督超时）并在 1 秒状态心跳 `st` 新增 `ap` 字段防止热点开关回弹；Android 客户端升级至 `v2.2.0`（`versionCode = 220`），增强 GATT 写入繁忙重试与退避容错、补齐重连后配置与扫描结果自愈同步，单元测试扩充至 47 项。
- **v2.1.0**：将单文件固件重构为 9 模块多文件架构，消除扫描临界区动态 `String` 堆分配并改为栈缓冲流式 HTTP JSON 输出；独立维护 `tools/webui/index.html` 并引入 Gzip 预压缩（Flash 缩减约 `28KB`）、`/api/status` ETag `304` 协商与 `/api/logs?since=` 增量日志拉取；打通全端固件与客户端版本号（`v2.1.0`）；Android 端完成 `BleTransport` 依赖注入解耦、`@Immutable` / `LazyRow` 渲染优化并将单元测试扩充至 43 项；新增 Firmware 编译 CI。
- **v2.0**：修复固件 802.11 帧构造边界、混杂模式与扫描并发问题，WebUI 改用直连 lwIP BSD Socket 解决抓包恢复时80端口绑定失败，加入 BLE 抓包分级限流与 `PersistConfig` CRC32 校验；Android 端新增前台保活、断线重连状态机、权限与定位门禁、75ms 日志合批渲染及32个单元测试，CI 接入单测门禁和自动发版。
- **v1.6**：完善 2.4G/5G 全信道跳频与 `ap off` 隐身模式，Android 客户端拆分为四标签页，支持自定义 AP 与 BLE 名称持久化。
- **v1.5**：完成双频扫描/发包/抓包基础固件、内置 WebUI 与初版 BLE Android 客户端。

---

## 参与贡献

项目还在持续完善中，欢迎通过 Issue 反馈不同手机、Android 版本或 BW16 开发板的兼容问题（建议附上串口日志或复现步骤），也欢迎在固件模块化、802.11 帧解析和客户端体验上直接提 Pull Request：

1. Fork 本仓库并从 `main` 新建分支（`feat/xxx` 或 `fix/xxx`）。
2. 提交前请留意：固件端不要在混杂模式或蓝牙回调里阻塞或分配大块内存，确认编译无新增警告；Android 端涉及协议或状态机改动请补充单测并跑通 `./gradlew testDebugUnitTest assembleDebug --no-daemon`。
3. 发起 Pull Request，简单说明改动内容和验证情况即可。

---

## 致谢与协议

- 感谢 [7h30th3r0n3/Evil-BW16](https://github.com/7h30th3r0n3/Evil-BW16)（MIT License）与 [tesa-klebeband/RTL8720dn-Deauther](https://github.com/tesa-klebeband/RTL8720dn-Deauther) 在 RTL8720DN 802.11 底层研究上的开源基础。
- 本项目基于 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 开源。
