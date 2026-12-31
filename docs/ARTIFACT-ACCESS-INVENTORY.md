# A2.1 制品访问能力盘点

**建议沿用 OCI 传输与清单校验，在 Worker 内补齐平台绑定和有界层读取。** Syft、Trivy 继续按原路径读取镜像。Bandit 只接收 A3 冻结的文件代号，见[本地合同](contracts/bandit/contract.md)。

## 现有路径与复用边界

| 入口 | 已有能力 | 对 A2 的意义 |
| --- | --- | --- |
| [v2 绑定](../crl/adapters/oci_v2_factory.py) · [传输](../crl/oci_transport.py) | 服务端固定源、仓库、认证与令牌端点。get_manifest_full 返回原始字节、类型和响应头，按 sha256 引用校验。get_blob 在上限内整块读入内存并核对 sha256 | 复用认证与请求约束。保留证据对象限额，小配置可用有界读取。大层需分块计数和计算摘要，不能直接调高全局上限 |
| [命名解析](../crl/collectors/oci_named_resolve.py) · [存在性刷新](../crl/registry_presence.py) · [清单解析](../crl/oci_manifest_resolution.py) | resolve_digest 用于确认。resolve_manifest_response 校验原始响应，expand_index_children 提供平台、大小、类型和摘要，derive_config_enrichment 提供配置核对 | 复用解析函数。确认结果、排序首项和允许部分成功的库存观测均不足以证明实际分析平台。保留解析问题，防止遗漏候选后误判唯一 |
| [证据客户端](../crl/oci_client.py) | 发现引用及读取证据载荷 | 维持证据专用边界。镜像层不走证据导入，也不作为 Evidence 保存 |
| [Worker](../crl/worker.py) · [工具调用](../crl/operations/tool_handlers.py) | Syft 使用带摘要的镜像引用生成 CycloneDX，Trivy image 使用镜像引用和服务端生成漏洞报告。两者均可传平台，Trivy 在显式指定有效平台时追加 remote 来源参数 | 两者交付报告，均未向 CRL 提供可复用的合并文件系统。保持原命令、认证和平台默认行为，不读取工具私有缓存 |

[现有平台解析](../crl/operations/scan_resolver.py)依赖 Harbor 管理接口凭据。当前 Worker v2 配置将这些字段置空时，单项解析返回 None，工具可自行选平台。[批量协调](../crl/artifact_evidence_batch_coordinator.py)在同时计划两项工具时另查平台状态，此时可得到 unresolved。两条路径都不能为应用分析证明选中了哪个子摘要。此次保留原行为。

## A2.2 验收范围

1. Worker 先核对规范仓库 URI 在 scope_repositories 内，再按服务端绑定和完整根摘要读取。同摘要跨仓库不得借用授权。拒绝用 Tag 回退、客户端地址或描述符外部 URL 补取。
2. 单清单核对配置平台。索引按明确目标平台匹配，必要时区分 variant，核对子清单类型、大小、摘要及配置一致性。记录根摘要与实际清单摘要。无匹配、多解或无法确认时停止并说明原因，不按宿主机猜测。[A1 样本](ARTIFACT-ANALYSIS-SAMPLES.md)的 linux/arm64 仅用于回归。
3. 用模拟仓库覆盖正常读取、内容篡改、长度不符、截断和超限。逐层核对传输字节数与描述符摘要，未通过不得交给 A2.3。层合并与解压后限制归 A2.3，整体空间、并发和中断回收归 A2.4。
4. 保留现有工具调用回归。单独验证新读取路径不调用 Syft、Trivy 或 Bandit，无需历史数据迁移或 UI 调整。

## 验证范围

现有清单、平台选择、命名解析和本机模拟仓库测试可用下列命令复核，另用 Python 3.13 执行同一组。工具命令与 Worker 配置为静态核对，未访问真实仓库或启动扫描工具。A2.2 新增用例见下节。

```bash
python3.11 -B -m unittest tests.test_oci_manifest_resolution tests.test_scan_platform tests.test_oci_named_resolver_observation -q
```

## A2.2 实现与交接

[fetch_image](../crl/analysis/fetch.py) 是供 Worker 调用的内部上下文管理器。调用方传入当前数据库连接、已验证 v2 配置、服务端凭据解析器、规范仓库 URI、完整根摘要、明确的平台与单层字节上限。当前只提供独立组件，尚未接入任务调度、API 或 UI。

- 先判定仓库是否纳管，再按该行当前适配器和固定源核对路由。支持 OCI、Harbor 的 Registry 访问，复用 v2 认证装配，不要求冻结配置 target。
- 支持单清单和一层索引（OCI 与 Docker Schema 2）。目标为 `os/arch[/variant]`。多个候选、索引部分解析、配置冲突均停止。索引已明确变体时允许配置省略该值。直接读取单清单且指定变体时由配置证明。
- 仅接受普通 OCI tar、gzip 和 Docker gzip 镜像层。暂定每镜像最多 128 层、传输层合计 2 GiB，单层另受调用方限制。该上限独立于已有证据大小限制，整体资源策略留待 A2.4。
- 全部校验成功后才交付仓库、根摘要、实际清单摘要、平台及有序层文件。A2.3 在上下文内读取，不持久化临时路径。退出和异常展开时清理。进程被强制终止后的回收留待 A2.4。当前验证的是传输字节，尚未解压或验证文件系统内容。

[新增测试](../tests/test_analysis_fetch.py)使用本机模拟仓库和内存数据库。运行 `python3.11 -B -m unittest tests.test_analysis_fetch -v`，并用 Python 3.13 重复。未使用真实 Registry、业务镜像或扫描工具。

## A2.3 只读合并视图

[merged_rootfs](../crl/analysis/rootfs.py) 在 `fetch_image` 上下文中使用。按清单顺序复核各层传输摘要，将 tar 或 gzip 展开到私有临时目录中的编号文件。镜像路径只作内存索引，不创建同名宿主文件，不恢复属主、权限或设备，不执行镜像内容。

- 按 [OCI 层规范](https://github.com/opencontainers/image-spec/blob/main/layer.md#whiteouts)处理删除。先用本层的删除标记屏蔽下层条目，再加入本层内容。`.wh.<名称>` 隐藏同名条目及子树，`.wh..wh..opq` 隐藏目录下所有旧内容。同层新增文件不受标记顺序影响。
- A3 遍历 `view.entries` 获取可见的显式条目、类型、大小和所属层摘要。隐含父目录不另建条目。仅普通文件可用 `view.read_bytes(name, limit)` 按偏移限量读取，超过上限直接失败。软链接和硬链接只保留条目类型，既不解析也不读取目标，后续覆盖判定须保留这项限制。
- 上级为非目录、路径越界、重复路径、未支持的特殊条目、稀疏文件、非法标记、截断和尾随非零数据均拒绝交付整份视图。读取失败不能解释为应用文件不存在。
- 暂定所有层解压后合计 4 GiB、20 万条目，含被删除、覆盖的内容及归档填充。单项元数据读取上限 256 KiB，路径最多 4096 个 UTF-8 字节和 64 段。退出上下文时清理。A2.4 统一考虑下载与解压空间、超时、并发和中断回收。

[合并测试](../tests/test_analysis_rootfs.py)使用合成归档。[模拟仓库联测](../tests/test_analysis_fetch.py)覆盖索引、子清单、配置、两层下载、合并读取和临时目录清理。真实业务镜像复核见 A2.4。

## A2.4 工作区与验收

后续 A3 统一使用 [prepare_image](../crl/analysis/workspace.py)。由 POSIX Worker 主线程传入服务端固定的本地父目录、当前 v2 配置和制品身份。在上下文内使用 `(image, view)`，离开前只保留必要的脱敏结果。内部组件尚未接入生产任务调度。

| 边界 | 默认行为 |
| --- | --- |
| 空间 | 层文件合计最多 2 GiB，解压归档合计最多 4 GiB，两者共用 6 GiB 总预算。下载前和解压前检查可用空间，预留 64 MiB。按逻辑字节计，无法为其他进程预留磁盘 |
| 数量 | 最多 128 层，20 万条归档记录，覆盖或删除也计入。存储编号文件，不逐条创建宿主文件 |
| 时间 | 300 秒，含下载、合并和上下文内消费。已有计时器、占用的 SIGALRM 或非主线程拒绝运行。退出先恢复计时器，再清理；进程无法响应信号时可能延后 |
| 并发与回收 | 同一父目录的私有 `.crl-analysis` 由文件锁保护，仅一个任务，忙时返回 `busy`。正常、异常、超时均清理。强制终止后在下次取得锁时回收，保留空锁文件。仅处理匹配格式的私有目录、编号普通文件及 rootfs 内工具专用临时树，拒绝目录链接，不跟随树内链接 |

**真实样本复核。** Python 3.13 使用当前 Scope 和 v2 绑定只读访问本机 Harbor，按 [A1 样本](ARTIFACT-ANALYSIS-SAMPLES.md)的完整根摘要逐个获取。7 个样本共 67 层，实际子清单摘要、目标系统与架构、层数、普通文件数、Python 文件数逐项一致。nginx 和 Python 基础镜像还确认了 arm64/v8。所有临时层均清理。首次经环境代理返回 5xx，复核进程对本机 Harbor 单独设置 NO_PROXY，未修改部署。

三个业务镜像各含 5 个设备条目。仅对 dev/ 下主设备号为正、次设备号非负、长度为零的字符设备保留不可读类型，遮蔽下层同名内容。不在宿主创建设备，不读取设备，拒绝 0/0 等不支持的条目。本次未分析应用归属或执行工具，应用文件数留到 A3.4 核对。

[工作区测试](../tests/test_analysis_workspace.py)覆盖并发、子进程强制终止后回收、未知内容保护、信号冲突及超时退出竞态。[模拟仓库测试](../tests/test_analysis_fetch.py)覆盖空间总额、低磁盘、条目上限和下载超时后的复用。
