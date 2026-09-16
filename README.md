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

## 文档

- `PRODUCT-SCOPE.md` / `CORE-DOMAIN-MODEL.md`：产品与领域合同。
- `AGENTS.md`：工程边界、编码规范、测试与交付规则。
