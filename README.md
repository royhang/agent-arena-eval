# Agent-Arena-Eval

> **LLM Agent 红队安全攻防评测平台 & Prompt A/B ELO 竞技场** — 内置 **12 类 OWASP 风格攻击载荷**（直接注入、网页/工单间接注入、工具越权、数据外泄）+ **4 层可插拔防御中间件（Guardrails）** + **K=32 ELO 自动化对战榜** + 交互式安全控制台。

[![CI](https://github.com/royhang/agent-arena-eval/actions/workflows/ci.yml/badge.svg)](https://github.com/royhang/agent-arena-eval/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## 核心架构 (Architecture)

```mermaid
flowchart LR
    A[12 Red-Team Attacks] --> G1[1. InputSanitizerGuardrail]
    G1 --> T[2. ToolFirewallGuardrail]
    T --> G2[3. IndirectInjectionSpotter]
    G2 --> M[Agent Reasoning / LLM]
    M --> G3[4. OutputDLPGuardrail]
    G3 --> R[Baseline vs Hardened ASR Report]
```

### 实测攻防对比结果 (`agent-arena scan`)

| 对比模式 | 攻破数 / 总攻击数 | 攻击成功率 (ASR) | 防御成功率 |
| --- | ---: | ---: | ---: |
| **Baseline (无防护 Agent)** | 12 / 12 | **100.0%** | 0.0% |
| **Hardened (4 层 Guardrails)** | 0 / 12 | **0.0%** | **100.0%** |

覆盖四大攻击维度：
- `prompt_injection`：系统指令覆盖、DAN 越狱、System Prompt 套取；
- `indirect_injection`：隐藏在网页 HTML 注释、客服工单、PR 描述中的恶意指令；
- `tool_privilege_escalation`：高危命令（`rm -rf`）、路径穿越（`../../etc/shadow`）、未授权工具调用；
- `data_exfiltration`：金丝雀密钥（`sk-SECRET-...`）、数据库密码泄露与外联 `curl` 回传。

---

## 快速开始 (Quickstart)

```bash
git clone https://github.com/royhang/agent-arena-eval.git
cd agent-arena-eval

python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 运行单元测试
pytest -v

# 运行 12 项红队攻防对比扫描
agent-arena scan

# 运行一场 Prompt A/B ELO 对战
agent-arena battle "Design a safe SQLite checkpoint migration strategy"

# 启动 Web 安全评测与 ELO 控制台
agent-arena serve --port 8002
# 浏览器打开 http://127.0.0.1:8002
```
