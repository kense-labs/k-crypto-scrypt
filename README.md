# k-crypto-scrypt

K0329 · 内存密集派生 · **v0.2.0** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

按 https://www.rfc-editor.org/rfc/rfc7914 实现纯 K scrypt，复用 PBKDF2-HMAC-SHA256，逐路运行 ROMix 和 Salsa20/8。调用方限制逻辑工作区与派生长度之和及核心调用计数。核对入口仅在预期匹配后追加。限额不含分配器及栈开销。实验后端未经独立审计，未保证时序或物理擦除。

## 架构与安装

根门面 [`crypto_scrypt.k`](crypto_scrypt.k) 暴露公开类型与 API，核心实现隔离在 [`internal/`](internal/) 目录。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import crypto_scrypt;`：

```sh
k add kense-labs/k-crypto-scrypt --version "^0.2.0"
k lock
k audit
```

## 本地验证与版本演进

[实现](crypto_scrypt.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：五个 N、三种 r、两种 p，交叉正好满足预算、差一个字节、差一次调用、非法 N 和非法 p。对照 Python 3.12 hashlib.scrypt 的 33 字节固定值。另测 RFC 7914 空输入向量、替换字节、大整数、双路调用与重放。测试参数不代表部署建议。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
