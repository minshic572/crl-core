# CRL Core

**从一个镜像 Digest 出发，查清它来自哪次构建、有哪些安全证据、哪些已经通过验证。**

CRL Core 是一个多源软件供应链安全证据管理平台。它从 OCI 镜像库和代码托管平台收集事实，保存原始证据，通过同一套评估结果为开发者、安全团队和下游系统提供查询。是否允许部署由下游策略决定。

[接入 Harbor 或通用 OCI Registry](docs/REGISTRY-ONBOARDING.md) · [评估 API](docs/ARTIFACT-ASSESSMENT-API.md) · [开发者指南](docs/DEVELOPER-GUIDE.md) · [架构](docs/ARCHITECTURE.md) · [参与开发](CONTRIBUTING.md)

## 可以用它做什么

| 你想知道 | 在 CRL Core 中查看 |
| --- | --- |
| 同一个 Tag 昨天和今天指向的是同一个镜像吗？ | 按完整 Digest 区分 Artifact，保留 Tag 的历史观测。 |
| 镜像有哪些证据，还缺什么？ | 查看 SBOM、漏洞报告、构建来源（Provenance）、上游来源和供应商签名，区分发现、验证与缺口。 |
| 能否追溯到源码？ | 有足够的来源证据时，通过 Build 和 Source Link 关联代码仓库及完整 Commit SHA。 |
| 哪些镜像需要补全？ | 在 Artifacts 中查看可执行操作。配置相应工具后，可预览并批量提交补全任务。 |
| 如何接入自己的系统？ | 读取 ArtifactAssessment，使用与 UI 一致的证据状态和验证结果。 |

## 快速开始

准备 Python 3.11 或 3.13，在仓库根目录运行以下命令。示例使用独立临时目录，只监听本机，无需先安装 Harbor 或配置扫描工具。

```bash
export CRL_DATA_DIR="$(mktemp -d)"
export CRL_CONFIG="$PWD/docs/registry.example.json"
python3.11 -m crl.api
```

打开 [管理界面](http://127.0.0.1:8090/) 或 [健康检查](http://127.0.0.1:8090/api/v1/healthz)。首次启动会自动建库，列表为空。示例域名仅作占位，以上命令只启动 API。用 Ctrl+C 停止后，按接入指南配置持久目录和 Worker。

**下一步：[接入第一个真实镜像库](docs/REGISTRY-ONBOARDING.md)**。从一个仓库开始，完成清单查询、Scope 纳管、镜像同步和证据查看。

## 配置与运行身份

- `crl.api` 提供 UI、只读查询和操作入队。服务端固定 Registry 地址和凭据来源。
- `crl.worker --loop` 执行同步、验证和补全任务。两个进程使用相同的 v2 配置与数据目录。
- `/scope` 按仓库纳管。只有 Worker 成功写入 `scope_repositories` 才建立范围授权。Application 用于分组，Tag 用于观察。
- 配置文件使用 `config_version: 2`，HTTP API 使用 `/api/v1`。升级、环境变量、定时任务与可选能力见[配置与运行参考](docs/CONFIGURATION.md)。

## 能力边界

可接入 Harbor 和通用 OCI Registry。CRL 从制品 Provenance 追溯 Gitea 或 GitHub 源码，支持 Gitea 按需取源。构建和工作流触发由外部 CI/CD 负责。证据验证、扫描和签名需要相应服务。仅发现一份报告不代表它已通过验证。当前核心不提供 VEX 适用性判断、组件反向影响分析、部署放行或运行时防护。

## 文档与贡献

- [产品范围](PRODUCT-SCOPE.md) · [领域模型](CORE-DOMAIN-MODEL.md) · [术语](docs/TERMINOLOGY.md)
- [逐证据读模型](docs/PER-EVIDENCE-READ-MODEL-PROVENANCE.md) · [证据补全手册](docs/TIER2-COMPLETION-LOCAL-RUNBOOK.md)
- [版本兼容](docs/COMPATIBILITY.md) · [兼容接口](docs/LEGACY-COMPATIBILITY.md) · [退役记录](docs/LEGACY-RETIREMENT.md) · [发布流程](docs/RELEASE.md)
- [开发与测试、DCO 署名](CONTRIBUTING.md) · [工程约定](AGENTS.md) · [私密报告漏洞](SECURITY.md) · [Apache 2.0 许可证](LICENSE)
