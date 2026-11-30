# CVEHunter — 当前进度（起手必读）

最后更新：2026-11-30

## 跑通了什么

本机已具备完整运行条件，端到端流水线可以真跑（collect → research → build → exploit → judge）：

- Docker Engine 29.1.3 + **Compose v2 插件**（`docker-compose-v2` 2.40.3，本次补装；`docker.io` 不带 compose）
- Python venv `.venv`（`pip install -e ".[dev]"` 已完成），95+ 测试通过
- LLM 走本机网关 `http://127.0.0.1:3425`（Anthropic Messages 协议兼容，服务 `deepseek/*`、`openai/*`）
  - `.env` 里 `ANTHROPIC_BASE_URL` + `CHEAP/SMART/HEAVY_MODEL_NAME` 三个覆盖项
  - cheap=`deepseek/deepseek-flash`，smart/heavy=`deepseek/deepseek-v4-pro`

## 已验证的实跑结果（CVE-2021-41773）

| 轮次 | 结果 | 说明 |
| --- | --- | --- |
| run1 | 失败，score 5.0 | Builder 生成的 httpd 配置保留 `<Directory /> Require all denied`，遍历全 403，环境不可打 |
| run2 | 成功，score 9.0 | 同代码（builder prompt 未改），环境恰好正确，2 次尝试读到 flag |
| run3 | 成功，score 8.5 | 带 builder prompt 修复，14 次尝试（前 12 次在试 CGI RCE 弯路），flag 命中 |

产物目录：`artifacts/<CVE>/`（cve_package / exploit_recipe / environment_spec / exploit_result /
judgement_report / run_metadata / pipeline.log）+ `pocs/<CVE>.py`。

## Exploitability gate（2026-11-30）

Builder 现在会先证明靶机真的能打，再交给 Exploiter（`src/cvehunter/tools/exploitability.py`）：

- 判定：`verified` / `unverified` / `failed`，落在 `environment_spec.json` 的
  `exploitability_check` 上；`failed` 在 `EXPLOITABILITY_GATE_ENFORCED=true`（默认）下拦死流程
- 文件读取类（path_traversal / lfi）有内置探针（深度 1..6、两种编码、/icons 与 /cgi-bin）；
  其余类型靠 Builder 自己写的探针，写不出来就记 `unverified`，不硬拦
- 负向对照是真的：patched 容器先写入同一个 flag，再跑同一条探针；对照组没连上不算通过

实跑记录（本机，CVE-2021-41773）：

| 场景 | 结果 |
| --- | --- |
| 直接对 stock `httpd:2.4.49`（`Require all denied`）跑 gate | `failed`，证据是 403 页面 |
| 手工搭 vuln 2.4.49 + patched 2.4.51（都放同一 flag） | `verified`，`negative_control: passed` |
| 完整流水线 run6 | gate `unverified`（2.4.51 该配置下仍可遍历 → 特殊性未证），Exploiter 仍打穿，Judge 9.5 |
| 完整流水线 run4/run5（修复前） | gate 拦下/误判，暴露了"patched 没真打补丁"和"捕获规则只认 200"两个真缺陷 |

CVE-2026-110264（GitLab CE 19.x，CWE-190，CVSS 10）实跑：

- Collector 反复 git 失败（GitLab 仓库拉不动），仍凑出 CVEPackage
- Builder 产出 Ruby 3.4.11 + GitLab 风格搜索端点；flag 插入报 `container is not running`
- Builder 自写探针只证明"漏洞代码路径可达"，flag 抓不到 → gate 记 **`unverified`**（理由写清），
  **没有**误报 `verified`，也没有硬拦；流程走到 Judge 得 0.0，PoC 落 `pocs/`

## 已知待办（按价值）

1. ~~Builder 缺确定性校验~~ 已做（见上）；剩余缺口：探针端口仍取 compose 里第一个
   published 端口（`expose:`-only 或多端口服务会探错端口）；对照环境健康检查只告警、
   不重试；探针超时（默认 60s）低于内置探针最坏耗时，超时会丢 stdout。
2. Exploiter 浪费尝试：先试 CGI RCE 再回到 file-read；且有 3 次把日志/配置片段
   当代码交回（"LLM returned no viable Python code"）。建议 prompt 里按原语排序，
   或对"没有代码块"的回复强制重问一轮。
3. `tests/` 里约 30 条 E501（历史遗留）；`mypy src/` 有 90 条既有报错，未清理。
4. Dashboard/API 未在本机起服务验证过（`make serve` 后走 basic auth）。

## 常用命令

```bash
cd ~/Documents/cvehunter
.venv/bin/python -m cvehunter.cli status
.venv/bin/python -m cvehunter.cli run CVE-2021-41773
.venv/bin/python -m cvehunter.cli resume CVE-2021-41773
.venv/bin/python -m pytest -q          # 2s 级
make serve                             # 127.0.0.1:8000/dashboard/
```

重跑同一 CVE 前要清干净：`docker compose ls -a` → `docker compose -p <proj> down -v -v`，
并删 `artifacts/checkpoints.db*`（thread_id 就是 CVE ID，不清会 resume 旧状态）。
