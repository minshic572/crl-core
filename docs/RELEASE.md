# 发布制品与验证流程

状态：公开 Beta 候选发布流程说明。发布密钥与秘密材料始终在仓库外管理，不得提交。

## 制品内容

对一个已冻结的 Git Commit 生成以下候选发布集合：

- `crl-core-<commit>.tar.gz`：`git archive` 生成的源码归档；
- `sbom.cdx.json`：用 Syft 对归档解包目录生成的 CycloneDX SBOM；
- `provenance.json`：SLSA v1 in-toto Statement，`subject` 绑定源码归档的 SHA-256；
- `SHA256SUMS`：归档、SBOM 与 Provenance 的 SHA-256 清单；
- `SHA256SUMS.bundle`：由发布签名密钥对 `SHA256SUMS` 生成的 cosign bundle。

## 本地候选构建与验证

```bash
commit=$(git rev-parse HEAD)
mkdir -p /tmp/crl-release/src
git archive --format=tar.gz --prefix="crl-core-$commit/" "$commit" \
  > "/tmp/crl-release/crl-core-$commit.tar.gz"
tar -xzf "/tmp/crl-release/crl-core-$commit.tar.gz" -C /tmp/crl-release/src
syft "dir:/tmp/crl-release/src" --source-name crl-core --source-version "$commit" \
  -o "cyclonedx-json=/tmp/crl-release/sbom.cdx.json"
# 生成 /tmp/crl-release/provenance.json（subject.digest.sha256 = 归档 SHA-256）
# 生成 /tmp/crl-release/SHA256SUMS（归档、SBOM、Provenance）
COSIGN_PASSWORD=... cosign sign-blob --yes --key "$RELEASE_COSIGN_KEY" \
  --bundle /tmp/crl-release/SHA256SUMS.bundle /tmp/crl-release/SHA256SUMS
```

验证要求：

```bash
cosign verify-blob --key "$RELEASE_TRUSTED_PUBLIC_KEY" \
  --bundle /tmp/crl-release/SHA256SUMS.bundle /tmp/crl-release/SHA256SUMS
(cd /tmp/crl-release && sha256sum -c SHA256SUMS)
```

- 签名验证失败、Digest 不匹配、SBOM 不是有效 CycloneDX 或 Provenance subject
  Digest 不等于归档 Digest 时，发布阻断。
- 发布密钥、Passphrase 与信任公钥轮换按外部密钥管理流程执行；不得将私钥、Passphrase
  或本地环境文件写入仓库、日志、API 或测试 Fixture。

## 当前边界

本仓库当前提供并验证上述候选发布流程；GitHub Release 自动发布流水线与独立的发布密钥
托管/审计属于后续发布工程工作，仍需在公开 Beta 后的平台自身可信性建设中补齐。
