# 轻量级局域网异常流量检测系统

这是一个面向本科毕设和竞赛展示的可运行工程原型，采用“规则检测 + 随机森林模型”的双引擎方案，实现局域网流量采集、特征提取、异常检测、日志存储、告警展示和模型结果查询。

当前仓库推荐只使用根目录下的 `.venv` 作为虚拟环境。历史上的 `venv` 已不再作为推荐环境使用，也不应再提交到仓库。

## 系统架构

| 模块 | 作用 | 关键文件 | 可改进点 |
| --- | --- | --- | --- |
| 前端展示 | Vue 单页控制台，展示设备、流量、告警、模型结果 | `web/templates/index.html` | 后续可迁移为独立 Vue/Vite 工程 |
| Flask 后端 | 提供 REST API，调度抓包线程和检测流程 | `app.py` | 增加登录鉴权、分页搜索 |
| 数据采集 | 基于 Scapy 抓包并缓存数据包 | `capture/packet_capture.py` | 支持网卡选择、BPF 过滤配置 |
| 特征提取 | 提取 IP、端口、协议、包长、时间间隔、连接频率等 | `capture/packet_capture.py` | 增加窗口统计、应用层协议识别 |
| 规则检测 | 识别 ARP 欺骗、端口扫描、高频请求、异常连接数 | `core/rules/rule_detector.py` | 阈值改为页面可配置 |
| 模型检测 | 随机森林训练、保存、加载和实时预测 | `core/ml/ml_model.py` | 接入真实 CICIDS 或自采集数据集 |
| 存储告警 | SQLite 保存设备、流量、告警、模型结果、系统配置 | `core/database.py`, `alarm/alarm_manager.py` | 数据归档、索引优化 |

## 项目目录

```text
.
├── app.py
├── alarm/
│   └── alarm_manager.py
├── capture/
│   └── packet_capture.py
├── config/
│   └── settings.py
├── core/
│   ├── database.py
│   ├── detection_engine.py
│   ├── ml/
│   │   └── ml_model.py
│   └── rules/
│       └── rule_detector.py
├── data/
├── scripts/
│   ├── check_env.py
│   └── run_tests.ps1
├── tests/
│   ├── performance_test.py
│   ├── simulate_attack.py
│   └── test_prototype.py
├── web/
│   └── templates/index.html
├── requirements.txt
└── README.md
```

## Windows 环境准备

推荐环境：

- Windows 10/11
- Python 3.12
- PowerShell
- `.venv` 虚拟环境

如果需要真实抓包，还需要：

- 安装 `Npcap`
- 使用管理员权限启动 PowerShell 或命令提示符

如果只是演示接口、单元测试、性能测试或通过 `POST /api/traffic` 模拟流量，则不必强依赖真实抓包权限。

## 创建与激活 .venv

在项目根目录执行：

```powershell
py -3.12 -m venv .venv
```

激活虚拟环境：

```powershell
.\.venv\Scripts\Activate.ps1
```

如果 PowerShell 阻止脚本执行，可在当前终端临时放开：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\.venv\Scripts\Activate.ps1
```

检查当前环境：

```powershell
python scripts\check_env.py
```

## 安装依赖

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

当前 `requirements.txt` 已固定核心依赖版本，便于复现实验环境。

## 启动项目

```powershell
python app.py
```

访问地址：

```text
http://127.0.0.1:5000
```

如果要启动真实抓包，请使用管理员权限终端运行，并确保系统已正确安装 `Npcap`。

## API 与演示

常用接口：

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| `GET` | `/api/health` | 健康检查 |
| `GET` | `/api/interfaces` | 查询可用监听网卡列表 |
| `POST` | `/api/capture/interface` | 切换当前监听网卡 |
| `POST/GET` | `/api/start-capture` | 启动抓包 |
| `POST/GET` | `/api/stop-capture` | 停止抓包 |
| `GET` | `/api/device-stats` | 查询在线/离线/授权设备统计 |
| `GET` | `/api/devices` | 查询设备列表 |
| `POST` | `/api/devices/<id>/authorize` | 授权设备 |
| `POST` | `/api/devices/<id>/unauthorize` | 取消授权 |
| `POST` | `/api/devices/<id>/rename` | 重命名设备 |
| `GET` | `/api/traffic` | 查询历史流量 |
| `POST` | `/api/traffic` | 接收一条流量特征并检测 |
| `POST` | `/api/detect` | 只检测不入库 |
| `GET` | `/api/alarms` | 查询告警 |
| `GET` | `/api/alarm-stats` | 查询告警统计 |
| `GET` | `/api/model/results` | 查询模型检测结果 |
| `POST` | `/api/model/train` | 重新训练随机森林 |
| `GET` | `/api/model/metrics` | 查询模型指标 |

演示流程：

1. 启动后端：`python app.py`
2. 打开页面：`http://127.0.0.1:5000`
3. 点击页面上的模型训练入口，确认模型可用
4. 发送模拟攻击流量

```powershell
python tests\simulate_attack.py scan
python tests\simulate_attack.py arp
python tests\simulate_attack.py freq
python tests\simulate_attack.py ml
```

5. 查看设备列表、实时流量、异常告警和模型检测结果

## 网卡切换

- 系统启动时会自动枚举网卡，并优先推荐局域网网段与高分网卡
- 页面顶部提供“监听网卡”下拉框，可在 `VMnet8`、`WLAN` 等候选网卡之间手动切换
- 如果当前已经在抓包，切换网卡时系统会先停止当前抓包，再切换到新网卡并恢复监听
- 用户手动选择的网卡优先级高于自动推荐

接口说明：

```text
GET  /api/interfaces
POST /api/capture/interface
```

`POST /api/capture/interface` 请求体示例：

```json
{
  "name": "VMware Network Adapter VMnet8"
}
```

## 测试与验证

语法检查：

```powershell
python -m compileall alarm core capture app.py tests
```

单元测试：

```powershell
python -m unittest tests.test_prototype
python -m unittest tests.test_arp_detection
python -m unittest tests.test_device_management
```

性能测试：

```powershell
python -m tests.performance_test
```

一键执行全部检查：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run_tests.ps1
```

## ARP 检测测试

建议在 VMware NAT 或 Host-only 网段内使用 Kali 与 Windows 主机联调。

前端网卡选择：

1. 打开页面后，在顶部“监听网卡”下拉框中选择目标网卡，例如 `VMnet8`、`WLAN`
2. 切换后确认状态栏中的网卡名称与 IP 已更新
3. 启动抓包并观察实时流量来源是否随网卡变化

端口扫描测试：

```bash
nmap -sS <Windows-IP>
```

或直接使用：

```powershell
python tests\simulate_attack.py scan
```

ARP 异常测试：

```powershell
python tests\simulate_attack.py arp
```

在 Kali 中也可使用同网段 ARP 工具构造异常流量，例如反复发送伪造 ARP 响应或大量 who-has 请求，观察系统是否出现以下规则告警：

- `疑似 ARP 欺骗`
- `疑似 ARP 异常`
- `疑似 ARP 扫描`
- `疑似 ARP 洪泛`

当前 ARP 检测逻辑包括：

- 解析 `arp_op`、`arp_psrc`、`arp_hwsrc`、`arp_pdst`、`arp_hwdst`
- 同一 IP 在 60 秒内出现多个 MAC
- 同一 MAC 在 60 秒内声明多个 IP
- 短时间大量未请求的 `is-at` 响应
- 30 秒内请求多个不同目标 IP 的 ARP 扫描
- 30 秒内 ARP 报文总量异常升高的 ARP 洪泛

注意：

- ARP 请求中的广播 MAC 与空 MAC 不会写入设备表
- 如需重点监控网关冒充，可在 [settings.py](</c:/Users/27762/Desktop/毕设/中期代码附件/config/settings.py>) 中手动设置 `CAPTURE_GATEWAY_IP`

## 设备管理

- 设备发现仅记录真实源设备，忽略广播、多播、ARP 扫描目标和无效 MAC/IP
- 在线设备数量按 `ONLINE_TIMEOUT` 实时计算，而不是简单等于设备表总数
- 未授权设备默认会产生 `未授权设备接入` 告警
- 若未授权设备同时触发端口扫描、ARP 扫描、ARP 欺骗等规则，告警等级会提升为 `high`

## 当前验证结果

当前工程核心功能已验证通过，包括语法检查、`AlarmManager`、单元测试、ML 检测结果返回和性能测试。

性能测试结果如下：

- 处理样本数：`1000`
- 总耗时：`2.7124s`
- 平均检测延迟：`0.002712s`
- 吞吐量：`368.68 samples/s`

说明：

- 在 Windows 下，Scapy 导入和抓包能力对权限较敏感。
- 若使用受限终端，测试可能因底层权限限制而卡住；在管理员终端和正确的 `.venv` 环境中验证结果正常。

## 核心数据表

`core/database.py` 启动时会自动创建以下表：

- `devices`：设备信息表，保存 IP、MAC、主机名、授权状态、首次和最近出现时间
- `traffic_logs`：流量日志表，保存五元组、协议、包长、TTL、TCP flags、时间间隔、连接频率和流统计
- `anomaly_alarms`：异常告警表，保存告警级别、内容、检测类型、处理状态和证据
- `model_results`：模型检测结果表，保存预测标签、异常概率、模型版本和特征向量
- `system_config`：系统配置表，保存阈值等可调参数

## 随机森林训练数据格式

训练 CSV 至少包含以下字段：

```text
packet_size,ttl,protocol_code,has_tcp_flags,dst_port,inter_arrival,connection_rate,flow_packet_count,flow_byte_count,label
```

其中：

- `label=0` 表示正常
- `label=1` 表示异常

当前原型会自动生成教学用样本并训练模型，保证首次运行即可演示。

`core/ml/ml_model.py` 中已经预留了后续优化入口，例如：

- 对关键特征做加权
- 根据验证集误报率调整树深
- 继续优化类别不平衡处理
- 基于 `predict_proba` 调整告警阈值

## 论文与答辩落地建议

- 规则引擎负责确定性威胁，如 ARP 欺骗、端口扫描、高频连接
- 随机森林负责异常评分，先完成流程验证，再逐步引入真实流量样本
- “实时性”指标建议同时展示检测延迟、吞吐量、CPU 与内存占用
- 答辩现场更推荐通过 `POST /api/traffic` 或模拟脚本演示，稳定性高于真实攻击流量
# NSL-KDD 小样本训练

将 NSL-KDD 小型数据集文件放到下面的目录：

```text
data/raw/nsl_kdd/KDDTrain+_2.csv
data/raw/nsl_kdd/KDDTest+_2.csv
```

先执行数据适配，把连接级特征近似映射为本系统实时使用的 12 个窗口特征：

```powershell
python scripts/prepare_nsl_kdd_dataset.py --train data/raw/nsl_kdd/KDDTrain+_2.csv --test data/raw/nsl_kdd/KDDTest+_2.csv --output data/datasets/train_nsl_kdd.csv --normal 3000 --attack 3000
```

再执行模型训练：

```powershell
python scripts/train_model.py --data data/datasets/train_nsl_kdd.csv --model data/models/rf_model.joblib --source nsl_kdd_mapped
```

训练完成后重启系统：

```powershell
python app.py
```

说明：

- NSL-KDD 是连接级公开数据集，不包含二层 ARP 信息。
- 当前项目会把它近似映射为现有 12 个实时窗口特征，不改变实时检测特征顺序。
- ARP 扫描、ARP 洪泛、ARP 欺骗仍由规则引擎负责，不依赖 NSL-KDD 模型。
- 该模型更适合补充端口扫描、高频请求、DoS/Probe 类异常的综合评分，不替代规则检测。
