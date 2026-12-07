# .NET_Reactor_py — .NET Reactor（Eziriz）Python CLI 等价引擎

原程序：`dotNET_Reactor.exe` + `dotNET_Reactor.Console.exe` + `biz_bundle.dll`
（Eziriz .NET Reactor 核心保护引擎，当前安装目录 `D:\Program Files\.NET Reactor\`）。

## 原程序结构（x64dbg / 静态分析）

- `dotNET_Reactor.exe`：托管（managed）PE，`_CorExeMain` 入口，由 `mscoree.dll`
  装载。本体即被保护的程序自身（.NET Reactor 也用于保护 .NET 程序）。
- `biz_bundle.dll`：native C++ 引擎，导出
  `InitializeBundle` / `GetBundleInfo` / `CreateBundleHandler` /
  `UnInitializeBundle`，负责文件操作、密码学（OpenSSL CRYPTOGAMS 内嵌
  AES/SHA/RC4/ChaCha20/…）、进程/控制台管理。反汇编见 `biz_bundle`
  函数区（`InitializeBundle` @0x525CF6C0 等）。
- 本 CLI 用纯标准库复刻其**核心能力**（见下），MSIL 引擎独立实现。

## 实现范围（全量反编译 + 改写）

- **完整 MSIL 反汇编引擎**：`netreactor/opcodes.py`（ECMA-335 全操作码表，
  单字节 + `0xFE` 双字节前缀、操作数编码、分支/switch 目标解析）、
  `netreactor/msil.py`（方法体指令流解析 → `MethodBody`）、
  `netreactor/assembler.py`（指令 → 字节码 回写，含 round-trip）。
- **PE / CLR 元数据读取器**：`netreactor/metadata.py`（PE32/PE32+、
  CLI 头、`#Strings`/`#Blob`/`#~` 流、全部 45 张元数据表、方法体
  tiny/fat 头解码、`MethodDef` 名/签名/RVA 解析）。
- **混淆变换**：`netreactor/obfuscator.py`（标识符重命名、字符串 XOR
  加密、控制流、死代码注入）。
- **许可证管理**：`netreactor/licensing.py`（对齐 SDK `License.dll` /
  `LicenseGen.dll`：评估锁 / 到期日锁 / 使用次数锁 / 实例数锁 / 硬件锁 /
  附加 key-value + 硬件 ID + HMAC 签名容器）。
- **堆栈去混淆**：`netreactor/stacktrace.py`（等价 SDK `StackTraceDeobfuscator`）。
- **保护管线**：`netreactor/protector.py`（PE 解析 → 模型 → 变换 → 输出
  + 完整性页脚 + 映射表）。
- **CLI**：`main.py`（本目录，复用同仓 `dnlib_py` 引擎做快速列举，
  用 `netreactor` 包做完整 MSIL 反汇编/混淆/许可证）。
  `run_cli.py` 与 `netreactor/cli.py` 为独立可运行的 argparse 版本。

## 用法

```
python main.py <assembly>                     列出 类型/方法/字段
python main.py <assembly> --method <name>      反汇编某方法 IL
python main.py <assembly> --disasm            全量 MSIL 反汇编
python main.py <assembly> -o out.exe --rename-classes --rename-methods \
                 --encrypt-strings --anti-tamper --control-flow --dead-code
python main.py <assembly> -o out.exe --license lic.license --eval-lock 30 \
                 --hardware-lock --key-value "Name=Acme"
python main.py lic.license --license-subcommand check
```

独立 CLI（同功能，argparse 子命令形式）：

```
python run_cli.py inspect <assembly>
python run_cli.py disasm <assembly>
python run_cli.py obfuscate <assembly> -o out.exe --encrypt-strings --anti-tamper
python run_cli.py license generate -o lic --eval-lock 30 --hardware-id ABC
python run_cli.py license check lic
```

## 验证

- 61 项单元测试：`python -m unittest discover -s tests`（无第三方依赖）。
- 对真实目标 `dotNET_Reactor.exe` / `dotNET_Reactor.Console.exe`：
  元数据表（`MethodDef`/`TypeDef`/`Field`/`MemberRef`…）+ `#Strings`
  正确解析；MSIL 引擎对每个方法体逐指令反汇编，分支目标 / `switch` /
  `ldc.*` 操作数全部解析成功（见 `disasm` 输出）。
- 无第三方依赖，纯标准库（MSIL 引擎独立实现，PE 列举复用 `dnlib_py`）。

## 诚实说明

完整 .NET Reactor（含方法体虚拟化、MSIL 加密的字节码加密层、反虚拟机
逃逸、native 壳）无法逐行移植。本 CLI 覆盖**标识符/字符串/控制流混淆、
许可证、反调试/反篡改标记、堆栈去混淆、完整 MSIL 反汇编与元数据读取**
这一主集，是原工具能力的忠实子集 + 等价反汇编引擎。
