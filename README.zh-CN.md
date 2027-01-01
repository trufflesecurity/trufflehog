> **译者说明**：本文为 [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog) 官方英文 README（`main` 分支，对应 v3.101.0）的完整中文翻译。命令、代码块、配置示例与 CLI 输出示例保留英文原文，以便与实际程序输出对照。全部安装命令已于 2027-01-01 逐条实测与核验，核验结果见本 Pull Request 描述。

<p align="center">
  <img alt="GoReleaser Logo" src="https://storage.googleapis.com/trufflehog-static-sources/pixel_pig.png" height="140" />
  <h2 align="center">TruffleHog</h2>
  <p align="center">找出泄露的凭据。</p>
</p>

---

<div align="center">

[![Go Report Card](https://goreportcard.com/badge/github.com/trufflesecurity/trufflehog/v3)](https://goreportcard.com/report/github.com/trufflesecurity/trufflehog/v3)
[![License](https://img.shields.io/badge/license-AGPL--3.0-brightgreen)](/LICENSE)
[![Total Detectors](https://img.shields.io/github/directory-file-count/trufflesecurity/truffleHog/pkg/detectors?label=Total%20Detectors&type=dir)](/pkg/detectors)

</div>

---

# :mag_right: _正在扫描_

<div align="center">

<img src="assets/scanning_logos.svg">

**……以及更多**

想进一步了解 TruffleHog 及其功能与能力，请访问我们的[产品页面](https://trufflesecurity.com/trufflehog?gclid=CjwKCAjwouexBhAuEiwAtW_Zx5IW87JNj97Ci7heFnA5ar6-DuNzT2Y5nIl9DuZ-FOUqx0Qg3vb9nxoClcEQAvD_BwE)。

</div>

# :globe_with_meridians: TruffleHog 企业版

你是否需要持续监控 **Git、Jira、Slack、Confluence、Microsoft Teams、Sharepoint（以及更多）** 中的凭据？我们的企业产品可以帮到你！详情见 <https://trufflesecurity.com/trufflehog-enterprise>。

我们用企业产品的收入资助更多优秀的开源项目，让整个社区受益。

</div>

# 什么是 TruffleHog 🐽

TruffleHog 是功能最强大的凭据**发现、分类、验证**与**分析**工具。这里的「凭据（secret）」指机器用来向另一台机器证明自身身份的凭证，包括 API 密钥、数据库密码、私有加密密钥等。

## 发现 🔍

TruffleHog 可以在许多地方查找凭据，包括 Git、聊天工具、Wiki、日志、API 测试平台、对象存储、文件系统等。

## 分类 📁

TruffleHog 可分类超过 800 种凭据类型，并将其映射回所属的特定身份。它是 AWS 密钥吗？Stripe 密钥？Cloudflare 密钥？Postgres 密码？SSL 私钥？有时仅凭肉眼很难分辨，所以 TruffleHog 会为找到的一切内容进行分类。

## 验证 ✅

对于 TruffleHog 能够分类的每一个凭据，它还可以登录目标服务以确认该凭据是否仍然有效。这一步对于判断是否存在现实且紧迫的风险至关重要。

## 分析 🔬

对于约 20 种最常见的泄露凭据类型，TruffleHog 不只是发一个请求检查凭据能否登录，而是会发送多个请求，尽可能摸清该凭据的全部信息：是谁创建的？能访问哪些资源？对这些资源拥有什么权限？

# :loudspeaker: 加入我们的社区

有问题？有反馈？来 Slack 或 Discord 和我们一起交流吧。

加入我们的 [Slack 社区](https://join.slack.com/t/trufflehog-community/shared_invite/zt-pw2qbi43-Aa86hkiimstfdKH9UCpPzQ)

加入 [Secret Scanning Discord](https://discord.gg/8Hzbrnkr7E)

# :tv: 演示

![GitHub 扫描演示](https://storage.googleapis.com/truffle-demos/non-interactive.svg)

```bash
docker run --rm -it -v "$PWD:/pwd" trufflesecurity/trufflehog:latest github --org=trufflesecurity
```

# :floppy_disk: 安装

有多种安装方式可供选择：

### macOS 用户

```bash
brew install trufflehog
```

### Docker：

<sub><i>_执行以下命令前，请确保 Docker 引擎正在运行：_</i></sub>

#### &nbsp;&nbsp;&nbsp;&nbsp;Unix

```bash
docker run --rm -it -v "$PWD:/pwd" trufflesecurity/trufflehog:latest github --repo https://github.com/trufflesecurity/test_keys
```

#### &nbsp;&nbsp;&nbsp;&nbsp;Windows 命令提示符

```bash
docker run --rm -it -v "%cd:/=\%:/pwd" trufflesecurity/trufflehog:latest github --repo https://github.com/trufflesecurity/test_keys
```

#### &nbsp;&nbsp;&nbsp;&nbsp;Windows PowerShell

```bash
docker run --rm -it -v "${PWD}:/pwd" trufflesecurity/trufflehog github --repo https://github.com/trufflesecurity/test_keys
```

#### &nbsp;&nbsp;&nbsp;&nbsp;M1 与 M2 Mac

```bash
docker run --platform linux/arm64 --rm -it -v "$PWD:/pwd" trufflesecurity/trufflehog:latest github --repo https://github.com/trufflesecurity/test_keys
```

### 二进制发布包

```bash
Download and unpack from https://github.com/trufflesecurity/trufflehog/releases
```

### 从源码编译

```bash
git clone https://github.com/trufflesecurity/trufflehog.git
cd trufflehog; go install
```

### 使用安装脚本

```bash
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin
```

### 使用安装脚本并校验校验和签名（需先安装 cosign）

```bash
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -v -b /usr/local/bin
```

### 使用安装脚本安装指定版本

```bash
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin <ReleaseTag like v3.56.0>
```

> **译者核验注（2027-01-01）**：上述安装方式均已实测或经官方源核验有效（最新 v3.101.0）；从源码构建需要 Go 1.26.0+，`-v` 签名校验需先安装 Cosign。

# :closed_lock_with_key: 校验构建产物

所有产物都附带校验和，且校验和文件使用 cosign 签名。

验证签名需要以下工具：

- [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/)

验证步骤如下：

1. 从 [releases](https://github.com/trufflesecurity/trufflehog/releases) 页面下载所需产物以及以下三个文件：

   - trufflehog\_{version}\_checksums.txt
   - trufflehog\_{version}\_checksums.txt.pem
   - trufflehog\_{version}\_checksums.txt.sig

2. 验证签名：

   ```shell
   cosign verify-blob <path to trufflehog_{version}_checksums.txt> \
   --certificate <path to trufflehog_{version}_checksums.txt.pem> \
   --signature <path to trufflehog_{version}_checksums.txt.sig> \
   --certificate-identity-regexp 'https://github\.com/trufflesecurity/trufflehog/\.github/workflows/.+' \
   --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
   ```

3. 确认签名有效后，即可校验下载产物的 SHA256 校验和是否一致：

   ```shell
   sha256sum --ignore-missing -c trufflehog_{version}_checksums.txt
   ```

将 `{version}` 替换为所下载文件的版本号。

或者，如果你使用安装脚本，可传入 `-v` 选项执行签名验证；运行安装脚本前需先安装 Cosign 二进制文件。

# :rocket: 快速开始

## 1：仅扫描某个仓库中已验证有效的凭据

命令：

```bash
trufflehog git https://github.com/trufflesecurity/test_keys --results=verified
```

预期输出：

```
🐷🔑🐷  TruffleHog. Unearth your secrets. 🐷🔑🐷

Found verified result 🐷🔑
Detector Type: AWS
Decoder Type: PLAIN
Raw result: AKIAYVP4CIPPERUVIFXG
Line: 4
Commit: fbc14303ffbf8fb1c2c1914e8dda7d0121633aca
File: keys
Email: counter <counter@counters-MacBook-Air.local>
Repository: https://github.com/trufflesecurity/test_keys
Timestamp: 2022-06-16 10:17:40 -0700 PDT
...
```

## 2：仅扫描某个 GitHub 组织中已验证有效的凭据

```bash
trufflehog github --org=trufflesecurity --results=verified
```

## 3：扫描 GitHub 组织时排除已归档仓库

```bash
trufflehog github --org=trufflesecurity --exclude-archived
```

## 4：仅扫描某个 GitHub 仓库中已验证有效的凭据，并输出 JSON

命令：

```bash
trufflehog git https://github.com/trufflesecurity/test_keys --results=verified --json
```

预期输出：

```
{"SourceMetadata":{"Data":{"Git":{"commit":"fbc14303ffbf8fb1c2c1914e8dda7d0121633aca","file":"keys","email":"counter \u003ccounter@counters-MacBook-Air.local\u003e","repository":"https://github.com/trufflesecurity/test_keys","timestamp":"2022-06-16 10:17:40 -0700 PDT","line":4}}},"SourceID":0,"SourceType":16,"SourceName":"trufflehog - git","DetectorType":2,"DetectorName":"AWS","DecoderName":"PLAIN","Verified":true,"Raw":"AKIAYVP4CIPPERUVIFXG","Redacted":"AKIAYVP4CIPPERUVIFXG","ExtraData":{"account":"595918472158","arn":"arn:aws:iam::595918472158:user/canarytokens.com@@mirux23ppyky6hx3l6vclmhnj","user_id":"AIDAYVP4CIPPJ5M54LRCY"},"StructuredData":null}
...
```

TruffleHog 还可以用 `--sarif` 代替 `--json` 输出 [SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) 格式。GitHub 代码扫描原生支持 SARIF：上传后，发现的问题会直接显示在 Pull Request 差异与仓库的 Security 标签页中，并跨扫描跟踪「新增/已修复」状态，而不会每次运行都重复报告同一问题。上传方法见下面的 [TruffleHog Github Action](#octocat-trufflehog-github-action) 章节。注意，与其他输出格式不同，SARIF 结果会在整个扫描期间缓存在内存中并于结束时一次性写出，因为 SARIF 要求单个 JSON 文档而非流——对常规扫描没有问题，但产生大量结果的扫描会按比例占用更多内存。

## 5：扫描 GitHub 仓库及其 Issue 与 Pull Request

```bash
trufflehog github --repo=https://github.com/trufflesecurity/test_keys --issue-comments --pr-comments
```

## 6：扫描 S3 存储桶中的高可信度结果（已验证 + 未知）

```bash
trufflehog s3 --bucket=<bucket name> --results=verified,unknown
```

## 7：使用 IAM 角色扫描 S3 存储桶

```bash
trufflehog s3 --role-arn=<iam role arn>
```

## 8：在 Docker 中使用 SSH 认证扫描 GitHub 仓库

```bash
docker run --rm -v "$HOME/.ssh:/root/.ssh:ro" trufflesecurity/trufflehog:latest git ssh://github.com/trufflesecurity/test_keys
```

## 9：扫描单个文件或目录

```bash
trufflehog filesystem path/to/file1.txt path/to/file2.txt path/to/dir
```

## 10：扫描本地 git 仓库

先克隆该 git 仓库，例如 [test keys](git@github.com:trufflesecurity/test_keys.git) 仓库：
```bash
git clone git@github.com:trufflesecurity/test_keys.git
```

从父目录（git 仓库之外）运行 trufflehog：
```bash
trufflehog git file://test_keys --results=verified,unknown
```

为防范本地扫描中的恶意 git 配置（见 CVE-2025-41390），TruffleHog 会先把本地 git 仓库克隆到临时目录再扫描，遵循 [Git 的安全最佳实践](https://git-scm.com/docs/git#_security)。如需指定克隆目标路径（而非临时目录），可使用 `--clone-path` 选项。若想跳过本地克隆直接扫描仓库（仅适用于可信仓库），可使用 `--trust-local-git-config` 选项。

## 11：仅扫描 GCS 存储桶中已验证有效的凭据

```bash
trufflehog gcs --project-id=<project-ID> --cloud-environment --results=verified
```

## 12：仅扫描 Docker 镜像中已验证有效的凭据

可多次使用 `--image` 选项扫描多个镜像。

```bash
# to scan from a remote registry
trufflehog docker --image trufflesecurity/secrets --results=verified

# to scan from the local docker daemon
trufflehog docker --image docker://new_image:tag --results=verified

# to scan from an image saved as a tarball
trufflehog docker --image file://path_to_image.tar --results=verified
```

## 13：在 CI 中扫描

把 `--since-commit` 设为团队合并入的默认分支（例如 `"main"`），把 `--branch` 设为 PR 的分支名（例如 `"feature-1"`）。根据所用的 CI/CD 平台，该值可以动态获取（例如 [Circle CI 中的 CIRCLE_BRANCH](https://circleci.com/docs/variables/) 和 [Travis CI 中的 TRAVIS_PULL_REQUEST_BRANCH](https://docs.travis-ci.com/user/environment-variables/)）。如果 CI/CD 流程已克隆仓库并检出目标分支，使用 `--branch HEAD` 即可。`--fail` 选项在发现有效凭据时返回 183 错误码。

```bash
trufflehog git file://. --since-commit main --branch feature-1 --results=verified,unknown --fail
```

## 14：扫描 Postman 工作区

可多次使用 `--workspace-id`、`--collection-id`、`--environment` 选项扫描多个目标。

```bash
trufflehog postman --token=<postman api token> --workspace-id=<workspace id>
```

## 15：扫描 Jenkins 服务器

```bash
trufflehog jenkins --url https://jenkins.example.com --username admin --password admin
```

## 16：扫描 Elasticsearch 服务器

### 扫描本地集群

使用 TruffleHog 认证本地集群有两种方式：(1) 用户名和密码，(2) 服务令牌。

#### 使用用户名和密码连接本地集群

```bash
trufflehog elasticsearch --nodes 192.168.14.3 192.168.14.4 --username truffle --password hog
```

#### 使用服务令牌连接本地集群

```bash
trufflehog elasticsearch --nodes 192.168.14.3 192.168.14.4 --service-token ‘AAEWVaWM...Rva2VuaSDZ’
```

### 扫描 Elastic Cloud 集群

扫描 Elastic Cloud 上的集群需要 Cloud ID 和 API 密钥。

```bash
trufflehog elasticsearch \
  --cloud-id 'search-prod:dXMtY2Vx...YjM1ODNlOWFiZGRlNjI0NA==' \
  --api-key 'MlVtVjBZ...ZSYlduYnF1djh3NG5FQQ=='
```

## 17. 扫描 GitHub 仓库中的跨 Fork 对象引用与已删除提交

以下命令会枚举 GitHub 仓库中已删除和隐藏的提交，然后扫描其中的凭据。这是一项 alpha 阶段功能。

```bash
trufflehog github-experimental --repo https://github.com/<USER>/<REPO>.git --object-discovery
```

除常规 TruffleHog 输出外，`--object-discovery` 选项还会在新建的 `$HOME/.trufflehog` 目录中生成两个文件：`valid_hidden.txt` 与 `invalid.txt`。它们用于提交枚举过程中的状态跟踪，并为用户提供所有隐藏与已删除提交的完整列表（`valid_hidden.txt`）。若希望在扫描后自动删除这些文件，请添加 `--delete-cached-data` 选项。

**注意**：使用该方法枚举仓库中所有有效提交需要 20 分钟到数小时，取决于仓库大小。我们添加了进度条以提示枚举所需时间；实际的凭据扫描运行极快。

关于跨 Fork 对象引用的更多信息，请[阅读我们的博客文章](https://trufflesecurity.com/blog/anyone-can-access-deleted-and-private-repo-data-github)。

## 18. 扫描 Hugging Face

### 扫描 Hugging Face 模型、数据集、Space 或 Bucket

```bash
trufflehog huggingface \
    --model <model_id> \
    --dataset <dataset_id> \
    --space <space_id> \
    --bucket <bucket_id>
```

### 扫描 Hugging Face 组织或用户下的全部模型、数据集、Space 与 Bucket

```bash
trufflehog huggingface --org <orgname> --user <username>
```

扫描组织或用户时，还可以用 `--skip-all-models`、`--skip-all-datasets`、`--skip-all-spaces`、`--skip-all-buckets` 跳过整类资源，或用 `--ignore-models <model_id>`、`--ignore-datasets <dataset_id>`、`--ignore-spaces <space_id>`、`--ignore-buckets <bucket_id>` 跳过特定资源。

### 扫描讨论与 PR 评论

```bash
trufflehog huggingface --model <model_id> --include-discussions --include-prs
```

## 19. 扫描标准输入

```bash
aws s3 cp s3://example/gzipped/data.gz - | gunzip -c | trufflehog stdin
```

# :question: 常见问题

- 我只看到 `🐷🔑🐷  TruffleHog. Unearth your secrets. 🐷🔑🐷` 然后程序就退出了，怎么回事？
  - 这表示没有检测到任何凭据。
- 扫描 GitHub 组织时为什么很慢？
  - 未认证的 GitHub 扫描存在速率限制。要提高限额，请通过 `--token` 选项提供个人访问令牌。
- 提示某个私钥已验证，是什么意思？
  - 「已验证」表示 TruffleHog 通过对目标服务的 API 测试确认该凭据有效。对于私钥，我们确认了该密钥可实际用于 SSH 或 SSL 认证。更多细节见我们的 Driftwood 博客文章：[Blog post](https://trufflesecurity.com/blog/driftwood-know-if-private-keys-are-sensitive/)。
- 有没有简单的方法忽略特定凭据？
  - 如果被扫描的数据源[支持行号](https://github.com/trufflesecurity/trufflehog/blob/d6375ba92172fd830abb4247cca15e3176448c5d/pkg/engine/engine.go#L358-L365)，可以在包含凭据的那一行添加 `trufflehog:ignore` 注释来忽略该凭据。
- 我还能找出带有 `trufflehog:ignore` 标记的凭据吗？
  - 传入 `--no-ignore-tag` 可让结果即使带有 `trufflehog:ignore` 注释也照常报告。这在复核此前已被接受的发现时很有用。

# :newspaper: v3 有哪些新变化？

TruffleHog v3 使用 Go 完全重写，带来了许多强大的新特性。

- **新增 700 多种凭据检测器，支持向各自的 API 主动验证**。
- 新增对 **GitHub、GitLab、Docker、文件系统、S3、GCS、Circle CI 与 Travis CI 的原生扫描支持**。
- 借助我们的 [Driftwood](https://trufflesecurity.com/blog/driftwood) 技术，可针对数百万 GitHub 用户与**数十亿** TLS 证书**即时验证私钥**。
- 可扫描二进制文件、文档及其他文件格式
- 提供 GitHub Action 与 pre-commit hook 形式

## 什么是凭据验证？

对于检测到的每一个疑似凭据，我们都实现了针对其所属 API 的程序化验证。验证可消除误报，并提供三种结果状态：

- **verified**：通过 API 测试确认凭据有效且仍在生效
- **unverified**：检测到凭据但未确认有效（可能已失效、已过期，或验证被禁用）  
- **unknown**：尝试验证但因网络或 API 故障等错误而失败

例如，[AWS 凭据检测器](pkg/detectors/aws/access_keys/accesskey.go) 会调用 AWS API 的 `GetCallerIdentity` 来验证 AWS 凭据是否仍然有效。

# :memo: 用法

TruffleHog 为每一个你可能想扫描的数据源都提供了子命令：

- git
- github
- gitlab
- huggingface
- docker
- s3
- filesystem（文件与目录）
- syslog
- circleci
- travisci
- gcs（Google Cloud Storage）
- postman
- jenkins
- elasticsearch
- stdin
- multi-scan

每个子命令都有各自的选项，可通过给子命令传入 `--help` 查看：

```
$ trufflehog git --help
usage: TruffleHog [<flags>] <command> [<args> ...]

TruffleHog is a tool for finding credentials.


Flags:
  -h, --[no-]help                Show context-sensitive help (also try --help-long and --help-man).
      --log-level=0              Logging verbosity on a scale of 0 (info) to 5 (debug). Can be
                                 disabled with "-1".
      --[no-]profile             Enables profiling and sets a pprof and fgprof server on :18066.
  -j, --[no-]json                Output in JSON format.
      --[no-]json-legacy         Use the pre-v3.0 JSON format. Only works with git, gitlab,
                                 and github sources.
      --[no-]github-actions      Output in GitHub Actions format.
      --[no-]sarif               Output in SARIF format for upload to GitHub code scanning (e.g.
                                 via github/codeql-action/upload-sarif).
      --concurrency=12           Number of concurrent workers.
      --[no-]no-verification     Don't verify the results.
      --results=RESULTS          Specifies which type(s) of results to output: verified (confirmed
                                 valid by API), unknown (verification failed due to error),
                                 unverified (detected but not verified), filtered_unverified
                                 (unverified but would have been filtered out). Defaults to
                                 verified,unverified,unknown.
      --[no-]no-color            Disable colorized output
      --[no-]allow-verification-overlap
                                 Allow verification of similar credentials across detectors
      --[no-]filter-unverified   Only output first unverified result per chunk per detector if there
                                 are more than one results.
      --filter-entropy=FILTER-ENTROPY
                                 Filter unverified results with Shannon entropy. Start with 3.0.
      --config=CONFIG            Path to configuration file.
      --[no-]print-avg-detector-time
                                 Print the average time spent on each detector.
      --[no-]no-update           Don't check for updates.
      --[no-]fail                Exit with code 183 if results are found. Scan errors still exit 0
                                 unless --fail-on-scan-errors is also set.
      --[no-]fail-on-scan-errors
                                 Exit with code 1 if any error occurs during the scan (e.g. a commit
                                 or file could not be read).
      --verifier=VERIFIER ...    Set custom verification endpoints.
      --[no-]custom-verifiers-only
                                 Only use custom verification endpoints.
      --detector-timeout=DETECTOR-TIMEOUT
                                 Maximum time to spend scanning chunks per detector (e.g., 30s).
      --archive-max-size=ARCHIVE-MAX-SIZE
                                 Maximum size of archive to scan. (Byte units eg. 512B, 2KB, 4MB)
      --archive-max-depth=ARCHIVE-MAX-DEPTH
                                 Maximum depth of archive to scan.
      --archive-timeout=ARCHIVE-TIMEOUT
                                 Maximum time to spend extracting an archive.
      --include-detectors="all"  Comma separated list of detector types to include. Protobuf name or
                                 IDs may be used, as well as ranges.
      --exclude-detectors=EXCLUDE-DETECTORS
                                 Comma separated list of detector types to exclude. Protobuf name
                                 or IDs may be used, as well as ranges. IDs defined here take
                                 precedence over the include list.
      --[no-]no-verification-cache
                                 Disable verification caching
      --[no-]force-skip-binaries
                                 Force skipping binaries.
      --[no-]force-skip-archives
                                 Force skipping archives.
      --[no-]skip-additional-refs
                                 Skip additional references.
      --user-agent-suffix=USER-AGENT-SUFFIX
                                 Suffix to add to User-Agent.
      --[no-]version             Show application version.

Commands:
help [<command>...]
    Show help.

git [<flags>] <uri>

    Find credentials in git repositories.

github [<flags>]
    Find credentials in GitHub repositories.

github-experimental --repo=REPO [<flags>]
    Run an experimental GitHub scan. Must specify at least one experimental sub-module to run:
    object-discovery.

gitlab --token=TOKEN [<flags>]
    Find credentials in GitLab repositories.

filesystem [<flags>] [<path>...]
    Find credentials in a filesystem.

s3 [<flags>]
    Find credentials in S3 buckets.

gcs [<flags>]
    Find credentials in GCS buckets.

syslog --format=FORMAT [<flags>]
    Scan syslog

circleci --token=TOKEN
    Scan CircleCI

docker [<flags>]
    Scan Docker Image


travisci --token=TOKEN
    Scan TravisCI

postman [<flags>]
    Scan Postman

elasticsearch [<flags>]
    Scan Elasticsearch

jenkins --url=URL [<flags>]
    Scan Jenkins

huggingface [<flags>]
    Find credentials in HuggingFace datasets, models, spaces and buckets.

stdin
    Find credentials from stdin.

multi-scan
    Find credentials in multiple sources defined in configuration.

json-enumerator [<path>...]
    Find credentials from a JSON enumerator input.

analyze
    Analyze API keys for fine-grained permissions information.
```

例如，扫描 `git` 仓库时可从以下命令开始：

```
trufflehog git https://github.com/trufflesecurity/trufflehog.git
```

## 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 未发现结果。包括扫描中遇到错误的情形，除非设置了 `--fail-on-scan-errors`。 |
| `183` | 发现了结果（仅在使用 `--fail` 时）。 |
| `1` | 致命错误，例如仓库无法克隆或打开，或在设置 `--fail-on-scan-errors` 时扫描出错。 |

如果把 TruffleHog 用作 CI、pre-commit、pre-receive 的门禁，请**同时**使用 `--fail` 和 `--fail-on-scan-errors`。只使用 `--fail` 时，无法读取提交的扫描会以 0 退出，看起来像「干净通过」。

## 配置

TruffleHog 支持通过 `--config` 选项提供的配置文件定义[自定义正则检测器](#custom-regex-detector-alpha)与多个数据源。正则检测器可用于任何子命令，而配置中定义的数据源仅用于 `multi-scan` 子命令。

数据源的配置格式见 Truffle Security 的[数据源配置文档页面](https://trufflesecurity.com/docs/connect-sources)。

GitHub 数据源配置示例与[选项参考](https://docs.trufflesecurity.com/github#Fvm1I)：

```yaml
sources:
- connection:
    '@type': type.googleapis.com/sources.GitHub
    repositories:
    - https://github.com/trufflesecurity/test_keys.git
    unauthenticated: {}
  name: example config scan
  type: SOURCE_TYPE_GITHUB
  verify: true
```

你可以在 `sources` 键下定义多个连接（如上），TruffleHog 会并发扫描所有数据源。

若只想查看某一个数据源的调试日志，可为它添加 `debug: true`。该数据源会输出全部调试日志，其他数据源仍保持正常日志级别。这在多个数据源中某一个行为异常时非常有用：

```yaml
sources:
- connection:
    '@type': type.googleapis.com/sources.GitHub
    repositories:
    - https://github.com/trufflesecurity/test_keys.git
    unauthenticated: {}
  name: example config scan
  type: SOURCE_TYPE_GITHUB
  debug: true
```

要为所有数据源开启调试日志，请改用 `--debug`（等同于 `--log-level=5`）。

## S3

S3 数据源除了支持 IAM 用户外，还支持扮演 IAM 角色进行扫描，让用户无需为每个 AWS 账户硬编码凭据即可扫描多个账户。

TruffleHog 初始使用的 IAM 身份，必须在每个待扮演 IAM 角色的[信任策略](https://aws.amazon.com/blogs/security/how-to-use-trust-policies-with-iam-roles/)中作为主体拥有 `AssumeRole` 权限。

使用本地设置的凭据（或在 EC2 实例上使用实例元数据）扫描指定存储桶：

```bash
trufflehog s3 --bucket=<bucket-name>
```

使用扮演的角色扫描指定存储桶：

```bash
trufflehog s3 --bucket=<bucket-name> --role-arn=<iam-role-arn>
```

可以传入多个角色作为独立参数。以下命令会尝试扫描每个角色在 S3 API 中有权限列出的所有存储桶：

```bash
trufflehog s3 --role-arn=<iam-role-arn-1> --role-arn=<iam-role-arn-2>
```

### 将扫描范围缩小到特定对象

大型存储桶中往往包含大量根本不值得扫描的数据，例如归档、媒体与构建产物。有两组选项可将这些对象排除在扫描之外；两者都会在对象下载**之前**匹配对象键，因此被跳过的对象不会产生 GET 请求成本。

仅扫描一个或多个键前缀下的对象：

```bash
trufflehog s3 --bucket=<bucket-name> --include-prefix=infra/ --include-prefix=services/
```

跳过某个键前缀下的对象：

```bash
trufflehog s3 --bucket=<bucket-name> --exclude-prefix=projects/archived/
```

两个前缀选项可以组合使用，以扫描某个子树同时排除其中一部分。匹配排除前缀的对象总会被跳过，即使它同时匹配包含前缀：

```bash
trufflehog s3 --bucket=<bucket-name> --include-prefix=src/ --exclude-prefix=src/vendor/
```

前缀按字面匹配，而非 glob，也不受路径边界限制。`--include-prefix=log` 会同时匹配 `logs/app.txt` 与 `logs-archive/app.txt`。

文件扩展名单独过滤，书写时不要带前导点：

```bash
trufflehog s3 --bucket=<bucket-name> --exclude-extension=zip --exclude-extension=mp4
```

```bash
trufflehog s3 --bucket=<bucket-name> --include-extension=tf --include-extension=yaml
```

与前缀选项不同，`--include-extension` 和 `--exclude-extension` 不能同时使用，因为指定要扫描的扩展名本身就已经排除了其他所有扩展名；两者同时传入会在启动时失败。

扩展名匹配不区分大小写，因此 `--exclude-extension=zip` 也会跳过 `BACKUP.ZIP`。键中完全没有扩展名的对象（例如 `Makefile`）不会匹配任何条目：设置 `--include-extension` 时会被跳过，只设置 `--exclude-extension` 时会被保留。

使用 `--include-extension` 时要注意两点。点文件被视为「全部是扩展名」，所以 `.env` 的扩展名是 `env`，任何不包含 `env` 的包含列表都会跳过存储桶中的所有 `.env` 文件；由于 `.env` 是凭据的常见藏身之处，除非你确实想跳过它们，否则应加上 `--include-extension=env`。另外，只有最后一个扩展名生效，因此 `backup.tar.gz` 的扩展名是 `gz`：`--exclude-extension=tar.gz` 不会匹配任何对象，而 `--exclude-extension=gz` 有效。

这些选项也仅作用于对象键，不作用于归档内部的文件。`--exclude-extension=mp4` 会跳过存储桶中的 `clip.mp4`，但不会跳过打包在 `media.zip` 里的 `clip.mp4`；排除 `zip` 则会完全跳过整个归档。

TruffleHog 会让 S3 只列出包含前缀下的键，因此覆盖大存储桶一小部分的前缀可以很快列出；排除前缀与扩展名在列出之后应用，因此能降低下载成本，但不能降低列举成本。

前缀与扩展名会共同生效：对象必须同时满足两者才会被扫描，因此下面的命令会扫描 `src/main.tf`，但跳过 `src/bundle.zip` 与 `docs/guide.tf`：

```bash
trufflehog s3 --bucket=<bucket-name> --include-prefix=src/ --exclude-extension=zip
```

这些选项用于缩小单个存储桶内的对象范围。若要缩小要扫描哪些存储桶，请使用 `--bucket` 或 `--ignore-bucket`；与前缀选项不同，这两者不能同时使用。

退出码：

- 0：无错误且未发现结果。
- 1：遇到错误，部分数据源可能未完成扫描。
- 183：无错误但发现了结果，仅在使用 `--fail` 选项时返回。

## :octocat: TruffleHog GitHub Action

### 通用用法

```
on:
  push:
    branches:
      - main
  pull_request:

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
    - name: Checkout code
      uses: actions/checkout@v4
      with:
        fetch-depth: 0
    - name: Secret Scanning
      uses: trufflesecurity/trufflehog@main
      with:
        extra_args: --results=verified,unknown
```

在上面的示例配置中，我们对所有发往 `main` 的 PR 与推送扫描仍在生效的凭据，仅扫描所引用提交中的代码变更。若要扫描整个分支，请见下方的「高级用法」章节。

### 浅克隆

如果你将 TruffleHog 集成到独立工作流中，且没有同时运行其他 CI/CD 工具，建议使用[浅克隆](https://git-scm.com/docs/git-clone#Documentation/git-clone.txt---depthltdepthgt)以加快工作流。示例：

```
...
      - shell: bash
        run: |
          if [ "${{ github.event_name }}" == "push" ]; then
            echo "depth=$(($(jq length <<< '${{ toJson(github.event.commits) }}') + 2))" >> $GITHUB_ENV
            echo "branch=${{ github.ref_name }}" >> $GITHUB_ENV
          fi
          if [ "${{ github.event_name }}" == "pull_request" ]; then
            echo "depth=$((${{ github.event.pull_request.commits }}+2))" >> $GITHUB_ENV
            echo "branch=${{ github.event.pull_request.head.ref }}" >> $GITHUB_ENV
          fi
      - uses: actions/checkout@v3
        with:
          ref: ${{env.branch}}
          fetch-depth: ${{env.depth}}
      - uses: trufflesecurity/trufflehog@main
        with:
          extra_args: --results=verified,unknown
...
```

根据事件类型（push 或 PR）计算提交数量，然后加 2，以便引用代码变更之前的基线提交。把该整数与相关分支一并传给 checkout action 的 `fetch-depth` 选项，即可显著缩短检出时间。

### 金丝雀检测

TruffleHog 可静态检测 [https://canarytokens.org/](https://canarytokens.org/) 金丝雀令牌。

![image](https://github.com/trufflesecurity/trufflehog/assets/52866392/74ace530-08c5-4eaf-a169-84a73e328f6f)

### 高级用法

```yaml
- name: TruffleHog
  uses: trufflesecurity/trufflehog@main
  with:
    # Repository path
    path:
    # Start scanning from here (usually main branch).
    base:
    # Scan commits until here (usually dev branch).
    head: # optional
    # Extra args to be passed to the trufflehog cli.
    extra_args: --log-level=2 --results=verified,unknown
    # Scan with a specific TruffleHog version (default: latest).
    version:
    # Docker image to pull. Override to use a registry mirror (default: ghcr.io/trufflesecurity/trufflehog).
    image:
```

若要指定具体的 `base` 与 `head` 引用，可使用 `base` 参数（对应 TruffleHog CLI 的 `--since-commit` 选项）与 `head` 参数（对应 CLI 的 `--branch` 选项）。我们仅建议在默认行为不生效的特定场景下使用这两个参数。

若想把结果上传到 GitHub 代码扫描，可直接运行带 `--sarif` 的 TruffleHog，并把输出传给 `github/codeql-action/upload-sarif`：

```yaml
- name: TruffleHog
  run: trufflehog filesystem . --sarif --no-verification > results.sarif
- name: Upload SARIF results
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

#### 高级用法：扫描整个分支

```
- name: scan-push
        uses: trufflesecurity/trufflehog@main
        with:
          base: ""
          head: ${{ github.ref_name }}
          extra_args: --results=verified,unknown
```

## TruffleHog GitLab CI

### 示例用法

```yaml
stages:
  - security

security-secrets:
  stage: security
  allow_failure: false
  image: alpine:latest
  variables:
    SCAN_PATH: "." # Set the relative path in the repo to scan
  before_script:
    - apk add --no-cache git curl jq
    - curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin
  script:
    - trufflehog filesystem "$SCAN_PATH" --results=verified,unknown --fail --json | jq
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
```

在上面的示例流水线中，我们扫描仓库所有目录与文件中仍在生效的凭据。该任务仅在流水线来源为 merge request 事件时运行，即创建新的 Merge Request 时触发。

## Pre-commit Hook

TruffleHog 可用于 pre-commit hook，在凭据离开你的电脑之前就阻止其泄露。

更多信息见 [pre-commit hook 文档](PreCommit.md)。

## 自定义正则检测器（alpha）

TruffleHog 支持自定义正则表达式的检测与验证。检测至少需要设置一个**正则表达式**和一个**关键字**。关键字是出现在待检测正则之中或附近的固定字面量标识。为了给验证提供最大灵活性，可使用包含正则匹配结果的 webhook。

TruffleHog 会向配置的 webhook 端点发送包含正则匹配内容的 JSON POST 请求；若端点返回 `200 OK` 状态码，则认为该凭据已验证。若因网络/API 错误导致验证失败，则结果标记为 unknown。

自定义检测器支持多种过滤机制：熵值、针对完整匹配项的正则、针对捕获到的凭据的正则，以及针对凭据（有捕获组时为捕获组，无捕获组时为完整匹配项）检查的排除词表。注意，如果自定义检测器设置了多个 `regex`（本例中为 `hogID` 与 `hogToken`），过滤规则会分别应用于每个正则。[这里](examples/generic_with_filters.yml)是一个使用这些过滤器的自定义检测器示例。

`verify` 部分是可选的——如果省略它，匹配结果仍会作为 unverified 报告，且无需 webhook。这使得自定义检测器很适合标记 `.properties`、`.env` 或 `.yaml` 等配置文件中的通用硬编码凭据（例如 `*.password=`、`*.secret=`），而这些是 TruffleHog 内置的已验证检测器不会捕获的。[这里](examples/generic_config_secrets.yml)是针对该场景调优的示例。

**注意：** 此功能处于 alpha 阶段，可能发生变化。

### 正则检测器示例

[这里](/pkg/custom_detectors/CUSTOM_DETECTORS.md)介绍了如何搭建带验证服务器的自定义正则检测器。

## 通用 JWT 检测

TruffleHog 支持对其发现的一部分通用 JWT 进行检测与验证。具体来说，如果 JWT 使用公钥密码学而非 HMAC，且能获取到公钥，TruffleHog 就能判断该 JWT 是否仍然有效。

## :mag: 分析

TruffleHog 支持对凭据进行更深入的分析，查看其权限及可访问的资源。

```bash
trufflehog analyze
```

# :heart: 贡献者

本项目的存在归功于所有贡献者。[[参与贡献](CONTRIBUTING.md)]。

<a href="https://github.com/trufflesecurity/trufflehog/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=trufflesecurity/trufflehog" />
</a>

# :computer: 参与贡献

非常欢迎贡献！请先阅读我们的[贡献指南](CONTRIBUTING.md)。

我们不再接受针对 TruffleHog v2 的贡献，但相关代码仍可在 `v2` 分支中找到。

## 新增凭据检测器

我们发布了一些[文档与工具，帮助你开始添加新的凭据检测器](hack/docs/Adding_Detectors_external.md)。让我们一起改进检测能力！

# 作为库使用

目前 trufflehog 正处于密集开发阶段，无法对其公开 API 的稳定性作出任何保证。

# 许可证变更

自 v3.0 起，TruffleHog 以 AGPL 3 许可证发布，见 [`LICENSE`](LICENSE)。TruffleHog v3.0 未沿用此前代码库，但在命令行接口上刻意保持了向后兼容。此版本之前的工作仍以 GPL 2.0 许可证保留在本仓库历史以及先前的包发布与标签中。今后我们接受贡献需已完成 CLA。
