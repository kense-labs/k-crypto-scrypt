# 有限域契约验证

- 实现提交 `4d42a9b7321e0bffde7e6966f04574a02900530a`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为按 https://www.rfc-editor.org/rfc/rfc7914 实现纯 K scrypt，复用 PBKDF2-HMAC-SHA256，逐路运行 ROMix 和 Salsa20/8。调用方限制逻辑工作区与派生长度之和及核心调用计数。核对入口仅在预期匹配后追加。限额不含分配器及栈开销。实验后端未经独立审计，未保证时序或物理擦除。
- [独立判据及枚举](model.k) 生成 150 个观察值，期望为真的有 30 个，为假的有 120 个。
- 输入边界为五个 N、三种 r、两种 p，交叉正好满足预算、差一个字节、差一次调用、非法 N 和非法 p。对照 Python 3.12 hashlib.scrypt 的 33 字节固定值。另测 RFC 7914 空输入向量、替换字节、大整数、双路调用与重放。测试参数不代表部署建议。
- 契约文件 SHA-256 为 `597446209779a06cad02554379fd41f421d53e1afc7b2e186dee31af35064c46`。

## 结果

```text
states: 299 generated, 150 distinct, 0 left on queue, depth 2
actions (times enabled): Done=149 Evaluate=149
VERDICT: PASS
states: 301 generated, 151 distinct, 0 left on queue, depth 2
actions (times enabled): Done=150 Evaluate=150
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `- p - 2 < n` 改为 `- p - 2 <= n` 后，第 0 号观察值出现反例。预期 1，实际 0，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
