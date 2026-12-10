# 生产签名交接

这一步需要项目所有者参与；不要将生产私钥、子密钥导出文件或口令发到聊天、Issue、PR 或 Git 仓库。测试密钥不升级为生产密钥。

## 当前缺少的条件

2026-12-10 只读检查确认：生产公钥缺失、签名策略关闭、main 未配置分支保护、没有 `repository-signing` environment 或签名 Secrets。组织目前只有一位成员；严格的禁止自行审批方案需要另一位有权限的可信审核人，否则发起者不能完成自己的签名部署审批。

查看就绪状态：

```sh
GH_TOKEN=... python3 scripts/commissioning_readiness.py
```

不要将 token 放在公开脚本中或提交 Git。也可以用本地 JSON snapshot 离线评估，避免网络访问。工具只请求固定仓库的 environment、分支保护和 Secret **名称**，不读取 Secret 值，不配置权限，不生成密钥，不部署。

就绪检查不等于上线批准：Secret 内容、真实签名、部署访问、上游可信来源、历史 by-hash 保留与元数据刷新仍需验收。

## 所有者离线生成（在自己的可信电脑执行）

以下命令仅为交接说明，本仓库工具不会自动执行。主密钥目录保存在离线、备份的存储中，使用强口令；UID/email 由所有者自行选择。

```sh
umask 077
export GNUPGHOME=/path/to/offline/freeide-master
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"
gpg --quick-generate-key 'FreeIDE Repository <your-email>' rsa4096 cert 2y
gpg --with-colons --list-keys
```

从 `fpr` 行确认完整的主指纹；后续用自己的实际值替换 `PRIMARY_FINGERPRINT`，不要复制示例标记。

```sh
gpg --quick-add-key PRIMARY_FINGERPRINT rsa3072 sign 1y
gpg --armor --export PRIMARY_FINGERPRINT > freeide.asc
gpg --with-subkey-fingerprint --list-keys PRIMARY_FINGERPRINT
```

GnuPG 自动生成的撤销证书位于该离线 GNUPGHOME 的 `openpgp-revocs.d/`，与主密钥备份分开保管。公开导出 `freeide.asc` 可以审阅/提交；只需将**公钥文件和完整主指纹**交给维护者，不交主私钥。

创建 CI 用签名子密钥导出（文件是私密材料）：

```sh
gpg --armor --export-secret-subkeys PRIMARY_FINGERPRINT > freeide-ci-subkeys.asc
chmod 600 freeide-ci-subkeys.asc
```

先在自己的**另一临时隔离 keyring** 导入并检查：主密钥必须显示 `sec#`（不可用），签名子密钥必须为可用 `ssb`。也可用脚本的 `validate_secret_listing` 检查已捕获的 `--with-colons --list-secret-keys` 输出；不要把完整私密诊断粘贴到公开处。

不要运行 `--export-secret-keys` 给 CI；不要把带主私钥的离线 GNUPGHOME 同步到 runner。建议专用主身份仅包含所需签名子密钥，便于清晰轮换。

## GitHub 环境交接

1. 公开审阅 `keys/freeide.asc`、完整主指纹、到期日和支持矩阵；确认实际生产算法在 APT/RPM 上通过。
2. 设置 main 分支保护：需要至少一个审批、撤销旧审批、强制 CI、管理员也受约束。先确认团队工作方式，不在单人项目中无意锁死所有写入路径。
3. 创建 `repository-signing` environment：可信审核人、禁止自行审批、禁止管理员绕过、只允许受保护分支。保护规则和 GitHub API 可读性须实际测试。
4. 所有者在 GitHub 网页的 **environment Secrets** 中自行录入 `REPOSITORY_GPG_PRIVATE_KEY`（子密钥导出）和 `REPOSITORY_GPG_PASSPHRASE`。不放 repository-wide Secrets，不通过聊天传递。
5. 公钥、策略和已测试平台按 PR 审核后启用；工具会拒绝未提交或与 HEAD 不同的信任配置。
6. 重新运行就绪检查，再选择明确稳定 tag 手动触发 protected publish。仅成功签名、独立验证和完整 artifact 才允许 Pages 部署。
7. 验证公开 InRelease、RPM 包与 repomd 签名、实际安装器、更新与卸载。上线前确定七日有效期的刷新责任、旧索引 hash/历史版本保留和撤销轮换流程。

当前生成器生产门控只开放 Ubuntu 24.04 amd64 策略。Debian/Fedora 的测试成功不自动启用其他发行版安装器；现有 v0.1.0 的 Fedora GLES 问题不能通过重签修好。

## 交接给助手的公开信息

- 生产公钥文件路径（或公开 PR）与完整主指纹。
- 可信审核人的 GitHub login；确认其实际仓库访问权限。
- 所有者已在受保护 environment 配置签名子密钥及口令的确认（只报告状态）。

收到这些信息后，下一步是审阅公钥与保护配置，并执行明确版本的生产验收。不会覆盖既有正式发行内容。
