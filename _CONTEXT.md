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

## 已知待办（按价值）

1. Builder 缺确定性校验：没有"构建完就验证环境可被打"的 smoke check，
   同一 CVE 三次结果不一致（env 是否可打全靠 LLM 一次写对）。建议：按 vuln type
   做一条最小验证（如 path_traversal：容器内请求应 200 读到 `/etc/passwd`）。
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
