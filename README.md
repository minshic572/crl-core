# crl-core

CRL Core —— 多源软件供应链安全证据管理平台的最小核心实现。

crl-core 从空库初始化，使用全新的最小 schema 基线，并以 `scope_repositories`（仓库级规范
Repository URI 授权集合）作为唯一范围权威。它负责多源 Evidence 发现、原始对象保存、规范身份、
验证、关联、缺口、受控补全和只读 API/UI。

Gitea、Harbor、Runner、Trivy Server、`supply-chain-actions` 和测试应用属于 Provider extension、
可选能力或本地集成环境，不是核心模型的隐式前提。GitHub Attestations、Admission、部署授权和
运行时安全不在核心范围内。

## 快速开始

```bash
python3.11 -c "import crl.api"        # 入口可导入
python3.11 -m crl.api --help          # 只读 API/UI（loopback PoC）
python3.11 -m crl.worker --help       # Operation Worker
python3.11 -m unittest discover -s tests -v
```

数据库从空库迁移：

```python
import sqlite3
from crl import database
conn = sqlite3.connect("data/crl.db")
database.migrate(conn)
```

crl-core **不提供**从归档 CRL 数据库的升级路径；检测到其它迁移谱系时 fail-closed 拒绝启动。

## 配置与运行身份

- `CRL_CONFIG`：配置 JSON 路径（默认 `config.json`）。v1 与 v2 文档由同一入口自动判别。
- `CRL_DATA_DIR`：数据库与对象存储根目录（默认取配置文件的 `runtime.data_dir`）。
- `CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED`：启用仓库纳入
  （`sync-repository-selection`）Operation 的启动门。**默认不设置 = 关闭（fail-closed）**；
  仅当值严格等于 `1` 时，v2 配置下的 Worker 与 API 才允许认领/创建纳入 Operation。
  （该变量此前名为 `CRL_REPOSITORY_SCOPE_OPERATIONS_ENABLED`，仅更名、语义不变。）
- `CRL_ADMIN_TOKEN`：v2 API/Operator 创建 Operation 所需的 Admin Token。启用上述门后，
  缺失或空值一律 fail-closed 拒绝创建。

```bash
CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED=1 CRL_ADMIN_TOKEN=... \
  python3.11 -m crl.worker --config config.v2.json --run-once
```

### 配置主路径

**配置 v2 是当前主路径**：新部署应从 `config_version: 2` 文档开始，并在其中用顶层
`operations` 块声明 Tier 2 补全开关、端点与上限（默认全关）。v1 文档（无
`config_version`）保留为兼容路径，语义与行为不变，不是主路径，也不在本阶段弃用。

`operations` 块只承载非秘密结构：`allowed_operation_types`、`allow_tool_operations`、
`tool.trivy_server_url`、`verifier.verifier_url`、`signing.*` 与
`artifact_evidence_batches.*`。补全端点必须是服务端固定 base URL：HTTPS 必需，明文
HTTP 仅允许字面 loopback（`127.0.0.1` / `::1`），固定服务 path 前缀合法。Token 只从固定
环境选择器读取（`CRL_SIGNER_TOKEN`、`CRL_VERIFIER_TOKEN`、`TRIVY_SERVER_TOKEN`、
`CRL_ADMIN_TOKEN`），文档、样例、日志与 Fixture 中不得出现其值。

示例：`config.v2.developer-alpha.example.json` 给出 `operations` 的**关闭态**，
`config.v2.operations.example.json` 给出**开启态**（工具/端点/verifier）。

## 文档

- `PRODUCT-SCOPE.md` / `CORE-DOMAIN-MODEL.md`：产品与领域合同。
- `AGENTS.md`：工程边界、编码规范、测试与交付规则。
