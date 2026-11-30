# CVEHunter — 项目教训（时间倒序）

## 2026-11-30

### `docker.io` 不含 compose，Builder 直接炸
现象：`docker compose` → `unknown command`。Builder 全是 shell out 到 `docker compose`。
处置：`apt-get install -y docker-compose-v2`（Ubuntu noble 仓库，2.40.3）。
教训：环境自检要看 **插件**，不能只看 `docker version` / `docker ps`。

### CVE-2021-41773 的 lab 默认不可打
现象：遍历请求全 403（`AH01630 client denied`），flag 读不到，exploiter 在
CGI RCE 上绕 12 轮。
根因：官方 `httpd:2.4.49` 镜像自带 `<Directory /> Require all denied`；
真正受该 CVE 影响的部署是 root 目录 `Require all granted`。Builder prompt
原来只写了 Log4Shell/JNDI 两个例子，没覆盖 httpd。
处置：`builder.py` 的 "Vulnerability-activation rules" 增补 Apache 2.4.49/2.4.50
条目 + "flag 必须能被该漏洞原语读到，不能靠放宽其它权限" 一条。

### `git_clone_and_diff` 对非默认分支上的修复提交必失败
现象：`fatal: ambiguous argument '<sha>~1..<sha>'`。`git clone --depth 50
--single-branch` 只拿默认分支，修复 commit 经常不在上面。
处置：改成 `git init` + `fetch --depth 2 origin <sha>`，保留深度克隆作为兜底；
root commit 用 `diff-tree --root -p`。补了 3 条本地仓库测试（`tests/test_git_ops.py`）。

### 用 `importlib.reload` 测环境变量会把整条 pytest 卡死
现象：单跑 `test_config.py` 正常，混在整套里时 `test_pipeline.py` 每条从 0.03s
变成 100s，全量从 2s 变 6 分钟。
处置：别 reload 模块；把逻辑抽成 `apply_model_name_overrides(models)` 再测它。

### 本地 `.env` 会污染"看起来自洽"的测试
现象：`test_dashboard_submit_bypasses_api_key` 401，因为 `.env` 里
`CVEHUNTER_DASHBOARD_PASSWORD` 优先级高于 API key。
处置：测试里显式把 `dashboard_password` 置空；新写的 config 测试也要先把
相关 env 变量显式 set，因为 `load_dotenv()` 不覆盖已存在的 env。

### 补丁环境从来没被打过补丁（负向对照是空的）
现象：`insert_flag` 只写进 vulnerable 容器，patched 容器里没有 flag；而
`exploiter.py` 的 `fails_on_patched = flag not in patched_stdout` 因此在有 patched
网络时**恒为 true**，`judge.py` 拿它当"漏洞专用性"证据。
另一层：compose 用 `build:` 时版本写在 Dockerfile 的 `FROM` 上，只替换 compose 里的
`image:` 字符串是空操作 → "patched" 项目重新构建的还是同版本镜像。
处置：`EnvironmentSpec.patched_project_name/patched_container_name`；
`_ensure_control_flag` 在跑对照前把同一个 flag 写进 patched 容器（写不进就记
`unavailable`，绝不记 `passed`）；builder 对 `build:` 的 compose 重写 Dockerfile 的
`FROM`，两者都没得替换时直接不建对照环境。
教训：**任何"对照组"都要先证明它被武装过**，否则 `passed` 是伪证。

### 探针的判定规则要覆盖非 HTTP 步骤
现象：Builder prompt 让模型用 `RESULT 0 <step>` 标注 shell 类步骤，但捕获规则只认
HTTP 200 → rce 类靶机一律判 `failed`，默认强制下直接被拦死。
处置：完成态 = HTTP 2xx 或 `RESULT 0`；连不上用 `RESULT ERR` 表示"没查到"，落
`unverified` 而不是 `failed`；对照组没连上不算通过。
教训：**"没查到"和"查到了没结果"必须分开**，否则一次网络抖动就是一次误杀。
