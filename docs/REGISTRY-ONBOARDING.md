# 接入第一个镜像库

目标是让一个真实仓库出现在 **Repositories**，并在 **Artifacts** 中按 Digest 查看镜像和外部证据。先选一个有 Tag、镜像数量少的测试仓库，例如 `shop/backend`。只需镜像库读取权限，无需先接入源码、扫描器或签名服务。

## 1. 准备独立配置

以下命令使用 Bash、Python 3.11（也可换成 3.13）。从仓库根目录执行。已有实例请先备份配置，只合并需要的适配器，保留原数据目录和其他配置。不要让两个 Worker 同时使用同一目录。

```bash
mkdir -p "$HOME/.crl-registry/data"
cp -n docs/registry.example.json "$HOME/.crl-registry/config.json"
```

编辑复制出的 `config.json`。例如镜像是 `registry.example.com:5443/shop/backend:stable`，则：

| 字段 | 填写内容 |
| --- | --- |
| `registry_origin` | `https://registry.example.com:5443`，只写协议、主机和非默认端口 |
| 在 Scope 中选择的仓库 | `shop/backend`，包含项目路径 |
| Tag | `stable`，不写入地址或仓库名 |

不要在地址中添加 `/v2/`、Harbor 网页路径、账号或密码。示例使用 HTTPS。若使用内部 CA，确保两个进程的 Python 环境都信任该 CA。

### 通用 OCI Registry

保留[最小样例](registry.example.json)中的 `oci.main`，替换 `registry_origin`。匿名读取可保留 `{"type":"none"}`。需要用户名和密码时，将 `registry_credential` 换成下方 Harbor 示例中的 `basic_env` 对象。

选择台通过 `GET /v2/_catalog` 枚举，再查询仓库的 `tags/list`。请确认服务开放目录接口，且账号可列出仓库、读取标签、清单和相关对象。能拉取一个已知镜像不一定能枚举目录。通用目录结果可能不完整，未列出不代表仓库不存在。

### Harbor

将样例中整个 `adapters` 数组替换为下面的数组，把两处地址改成同一个 Harbor 地址。选择台用 `harbor.main` 读取项目和仓库清单，Worker 用 **同一地址下唯一的 OCI 适配器** 解析镜像并采集证据。只配置 Harbor 适配器可能看得到清单，却无法确认纳管。

```json
[
  {
    "id": "harbor.main",
    "implementation": "builtin.harbor.v1",
    "registry_origin": "https://harbor.example.com",
    "allow_http": false,
    "registry_credential": {
      "type": "basic_env",
      "username_env": "REGISTRY_USER",
      "password_env": "REGISTRY_PASSWORD"
    },
    "token_realms": []
  },
  {
    "id": "oci.main",
    "implementation": "builtin.oci-distribution.v1",
    "registry_origin": "https://harbor.example.com",
    "allow_http": false,
    "registry_credential": {
      "type": "basic_env",
      "username_env": "REGISTRY_USER",
      "password_env": "REGISTRY_PASSWORD"
    },
    "token_realms": []
  }
]
```

如果 Registry 通过 Bearer 挑战要求换取令牌，请让管理员核对可信令牌服务的完整 HTTPS 地址和 `service`。在 **OCI 适配器** 的 `token_realms` 中显式声明。下面仅为格式示例，只有确认该服务可接收对应凭据时才使用。

```json
[
  {
    "realm_url": "https://harbor.example.com/service/token",
    "service": "harbor-registry",
    "credential": {
      "type": "basic_env",
      "username_env": "REGISTRY_USER",
      "password_env": "REGISTRY_PASSWORD"
    }
  }
]
```

接入多个 Registry 时，为每个地址重复上述配置，确保适配器 ID 全局唯一。首次通过 UI 纳管可保留 `targets: []` 和 `verification_policies: []`。不要添加顶层 `applications`，也无需把 `sync-repository-selection` 写入操作白名单。

## 2. 启动 API 和 Worker

打开两个 Bash 终端，都进入仓库根目录。**两个终端分别执行**下面的设置。准备一个独立的 CRL 管理令牌，在两处输入同一值，不要使用镜像库密码作为管理令牌。输入内容不会显示在终端。

```bash
export CRL_CONFIG="$HOME/.crl-registry/config.json"
export CRL_DATA_DIR="$HOME/.crl-registry/data"
export CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED=1
read -rsp 'CRL Admin Token: ' CRL_ADMIN_TOKEN
echo
export CRL_ADMIN_TOKEN
```

仅使用上面的 `basic_env` 时，还需在两个终端分别执行以下命令。配置文件只保存变量名。

```bash
read -rp 'Registry username: ' REGISTRY_USER
read -rsp 'Registry password: ' REGISTRY_PASSWORD
echo
export REGISTRY_USER REGISTRY_PASSWORD
```

终端一启动 API。等[健康检查](http://127.0.0.1:8090/api/v1/healthz)中的 `status` 和 `database` 都为 `ok` 后，再启动 Worker。

```bash
python3.11 -m crl.api
```

终端二启动 Worker，保持两个进程运行。

```bash
python3.11 -m crl.worker --loop
```

若 8090 已被占用，修改 `runtime.listen_port` 并按新端口访问。使用配置中的回环主机地址，避免在 `localhost` 和 `127.0.0.1` 之间切换。改动配置或环境变量后重启两个进程。

## 3. 选择仓库并确认纳管

1. 打开 [Scope 选择台](http://127.0.0.1:8090/scope/)。Harbor 选择 `harbor.main`，通用 OCI 选择 `oci.main`，点击 **Choose**。
2. 点击 **Refetch inventory**，等待结果。展开路径分组，勾选一个仓库，点击 **Apply checked rows in this group**。
3. 点击 **Continue to preview**，核对路径和数量。选择按仓库生效，会处理当前全部 Tag。首次接入建议避免整组选择。
4. 勾选确认框，点击 **Confirm**。在 **Sync operation** 查看任务状态。入队后由 Worker 执行，成功写入范围后才算纳管。选择台确认使用本机会话，无需在表单输入 Admin Token。
5. 返回[主页](http://127.0.0.1:8090/)，在 **Repositories** 核对仓库和状态，在 **Artifacts** 对照镜像库中的完整 Digest。首次纳入默认归到 `default`，之后可调整 Application 分组。

## 4. 检查证据

选择一个 Artifact，进入证据操作区，在 UI 中提供 CRL Admin Token，点击 **Sync evidence**。等待任务结束，查看证据类型、来源和验证状态。可用一个已发布证据的镜像对照检查。

- 仓库里没有关联证据时，可以有镜像而没有 SBOM 或漏洞报告。同步只查找已有内容。
- 新发现的证据可以处于未验证状态。要执行逐证据验证、生成 SBOM、扫描漏洞或批量补全，请继续阅读[补全手册](TIER2-COMPLETION-LOCAL-RUNBOOK.md)。
- Worker 每 60 分钟刷新范围内活跃 OCI 仓库的状态。该刷新不会遍历全部镜像重新发现证据。

## 常见问题

| 现象 | 优先检查 |
| --- | --- |
| 健康检查正常，但仓库列表为空 | 健康检查只说明 API 与数据库可用。检查选择台是否已拉取清单、账号可见范围及目录接口。 |
| 清单可见，确认失败 | 核对同源 OCI 适配器是否恰好一个、仓库是否 inactive，以及纳入开关和管理令牌。 |
| 任务一直排队 | 确认 Worker 使用 `--loop`，两个进程的配置、数据目录、开关和环境变量一致。 |
| 清单正常但采集返回 401/403 | 分别检查 Harbor 清单权限、OCI 拉取权限和令牌服务配置。遇到 `token_realm_not_configured` 时核对完整路径与 service。 |
| 已纳管但没有镜像 | 查看任务中的逐仓库结果，确认存在可解析的 Tag，且账号可读取对应 Manifest。 |

更多配置、运行身份及升级说明见[配置与运行参考](CONFIGURATION.md)。
