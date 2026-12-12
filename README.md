# k-crypto-scrypt

K0329 · 内存密集派生 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

按 https://www.rfc-editor.org/rfc/rfc7914 实现纯 K scrypt，复用 PBKDF2-HMAC-SHA256，逐路运行 ROMix 和 Salsa20/8。调用方限制逻辑工作区与派生长度之和及核心调用计数。核对入口仅在预期匹配后追加。限额不含分配器及栈开销。实验后端未经独立审计，未保证时序或物理擦除。

## 使用与验证

在消费项目运行 `k add kense-labs/k-crypto-scrypt` 和 `k lock`，然后在源码中使用 `import crypto_scrypt;`。

[实现](crypto_scrypt.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

五个 N、三种 r、两种 p，交叉正好满足预算、差一个字节、差一次调用、非法 N 和非法 p。对照 Python 3.12 hashlib.scrypt 的 33 字节固定值。另测 RFC 7914 空输入向量、替换字节、大整数、双路调用与重放。测试参数不代表部署建议。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
