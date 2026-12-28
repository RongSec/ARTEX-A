---
name: source-audit
description: 源码测绘脚本（repo_map）。当拿到源码/仓库、需要先建「目录+入口+危险面」导航图再决定审哪时用。审计方法论本身走 source-code-hunting skill，本 skill 只提供测绘脚本。
---

# 源码测绘（repo_map）

**定位**：这是 `source-code-hunting`（审计方法论）的**前置测绘工具**，不重复它的内容。
测绘完，把结果贴进 `record_fact`，后续按 `source-code-hunting` 的方法做定向审计。

> **不要停在测绘**：repo_map 只是结构导航和线索索引，它的危险面索引/计数/0 命中**不是安全结论，也不能替代 AI 源码审计**。测绘结束后必须由你继续阅读源码的入口、路由、鉴权与数据流做 AI 审计产出候选漏洞 → 对候选做实际请求验证 → 验证中遇到异常回源码定位处理逻辑并回写证据。只贴 repo_map 或用规则匹配计数就结束视为未完成源码分析意图。
> 审计完成后的验证/利用意图不需要重新加载本 skill 或 `source-code-hunting`，直接按意图给出的源码路径查阅代码辅助验证和回查逻辑即可。

**触发**：拿到源码目录 / 源码 zip / git 仓库，且文件数超过 ~200（小项目直接读就行）。

## 用法

```bash
python3 "${SKILL_DIR}/scripts/repo_map.py" "<源码根绝对路径>" [--focus 关键字] [--max-files 4000] [--json]
```

输出六段：
1. **规模与语言分布**（决定后面怎么读）
2. **顶层目录**（文件数分布）
3. **入口清单**（HTTP 路由 / main / 中间件，最多 80 条）
4. **危险面索引**（命令执行 / 反序列化 / SQL 拼接 / 动态求值 / 文件读写 / 关闭证书校验；**只标嫌疑不下结论**）
5. **依赖清单**（go.mod / package.json / requirements.txt / pom.xml / Gemfile / composer.json / Cargo.toml / pyproject.toml，各取前 4000 字）
6. **关注点命中**（`--focus` 给定关键字，如「鉴权」「token」「admin」）

`--json` 输出结构化结果，便于拼进 fact 的 detail。

## 写回

把「规模 + 入口前 20 条 + 危险面按类型计数 + 依赖清单」整理成**一条** `record_fact`
（summary 一句话，detail 放明细），这就是后续所有审计的导航图。

## 边界
只读、不执行代码、不联网。对超大仓库用 `--max-files` 限制，并注明「已截断」。
