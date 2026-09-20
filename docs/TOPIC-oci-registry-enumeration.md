# 议题：多镜像源接入与通用 OCI 枚举

状态：**讨论记录（未形成批准设计）**。日期：2026-09-20。
本文件只记录讨论结论与未决点，供继续讨论；未取代码改动。若推进实现，须按
`docs/DESIGN-DOC-STANDARD.md` 另行出 T3 设计。

## 1. 背景与目标

- 目标：验证 crl-core 可接入**多个独立镜像源**；在现有通用 OCI 能力上增加**标准枚举**，
  用于接入 Quay 或 Zot。
- 本次明确非目标：
  - 不做 Zot 专属实现（`builtin.zot.v1`）；
  - 不做 Zot 原生观测（如 `_zot/ext/cve`）；
  - 不改动 Harbor 既有枚举与观测能力。

## 2. 事实核查（当前代码为准）

- 适配器/能力模型：`crl/adapters/capabilities.py:37`（`AdapterKind`）、`:48`（`Capability`）、
  `:97`（`BUILTIN_IMPLEMENTATIONS`）；冻结能力矩阵 `crl/adapters/v2_capability_matrix.py:97`。
- v2 适配器 kind 白名单：`crl/config_v2.py:446`（`"gitea" | "github" | "oci" | "harbor"`）。
- 通用 OCI 路径已存在：`builtin.oci-distribution.v1`（`crl/adapters/oci_v2_factory.py:131`），
  凭据类型仅 `none / basic_env / bearer_env`（`crl/config_v2.py:133`），realm 仅 `none / basic_env`
  （`crl/config_v2.py:134`）。
- 多 origin 已被建模并测试：`resolve_local_registry_origin` 按 authority 精确匹配，歧义返回 `None`、
  不跨源回退（`crl/upstream_config.py:539`；测试 `tests/test_v2_trusted_upstream_carrier.py:937`）。
- 枚举当前冻结给 Harbor：`implementation_supports_repository_inventory` 仅认 `builtin.harbor.v1`
  （`crl/adapters/repository_inventory.py:35`），且明确**不探测 catalog 端点**（同文件 `:13`）；
  `run_harbor_inventory` 硬编码 `HarborInventoryReader`（`crl/scope_config_inventory.py:113`、`:147`）。
- OCI Distribution Spec 定义 `GET /v2/_catalog`（分页 `n`/`last`）与 `GET /v2/<name>/tags/list`；
  `_catalog` 为 spec **optional**。crl-core 目前**未实现**标准 OCI 枚举——这是刻意的 MVP 收紧，
  而非标准缺失。

## 3. 讨论结论

1. v2 已原生支持多个独立 OCI 适配器（各自 `id` / `registry_origin` / 凭据 / realm），target 按
   `adapter` 绑定；这是「多镜像源」的既有机制，无需新造。
2. Quay/Zot 作为独立源走通用 OCI 路径即可，不需要 Zot 专属代码。
3. 枚举收敛到**单一** `repository_inventory` 接口（该接口本身已是 provider-agnostic 协议，
   `crl/adapters/repository_inventory.py:132`）；正确方向是**按 implementation 分派 reader**，
   而不是新增第二套接口。
4. **保留** Harbor 的 inventory reader，不删除：其与通用 OCI `_catalog` 能力不等价（见 §4）。
5. 边界（必须守住）：
   - `_catalog` 为 optional，可能被关闭或需管理员权限 → 只能返回 `partial`，**不得对空结果宣称
     authoritative**（沿用 `INVENTORY_NON_AUTHORITATIVE_EMPTY`）。
   - 枚举是**只读发现**，候选经管理员显式勾选才进显式 scope（`crl/scope_config_inventory.py:167`），
     **不参与授权/确认**；范围权威仍是仓库级 `scope_repositories`。

## 4. Harbor inventory 与通用 OCI `_catalog` 的差异

| 维度 | Harbor inventory | 通用 OCI `_catalog` |
| --- | --- | --- |
| 数据源 | `/api/v2.0/projects/...` 原生 API | `/v2/_catalog` + `/tags/list` |
| 分组 | 有 project 分组（`crl/collectors/harbor_inventory.py:276`） | 扁平命名空间，无 project 语义 |
| 完整性 | 逐 project 的 partial / 错误（`project_errors`） | 整表 partial，无分组 |
| 端点可用性 | Harbor 保证 | spec optional，可能被关 / 需管理员权限 |

两者互补，因此保留 Harbor、另加 OCI catalog reader。

## 5. 已决定

- 保留 Harbor inventory 接口/实现。
- 在通用 OCI 能力上新增标准 `_catalog` 枚举，目标接入 Quay/Zot。
- 不做 Zot 专属实现，不做 Zot 原生观测。

## 6. 明日待讨论 / 未决

1. 认证：OCI inventory 如何复用 `registry_credential` + token realm 流程（Harbor 走
   `authorize_harbor`，不可直接套用）。
2. 分派重构：`run_harbor_inventory` → 按 implementation 选择的 `run_inventory`。
3. partial 语义与错误码映射、`_catalog` 分页上限（`n`/`last` 行为跨 registry 不一致，须有界）。
4. 是否以及何时按 `docs/DESIGN-DOC-STANDARD.md` 产出 T3 设计（Adapter/Capability 变更）。
5. 本机验证拓扑：现有 Harbor（`config.container.json:7`，`harbor.crl:5080`）+ 一个 Zot（如 `:5000`），
   编写双源 `config.v2.*.json` 验证证据按 repository authority 正确归源、不串源。
