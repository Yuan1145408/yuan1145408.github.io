# 附录 B　错误速查手册

按"错误发生在哪个阶段"分类。看到报错时先定位阶段，再查表。

**通用排查顺序**：

1. 只读**第一条** error，后面的多半是连锁反应；
2. 看**文件名:行号:列号**，直接跳过去；
3. 确认这一行和**上一行**都在看（漏分号报在下一行）；
4. 看不懂就把报错信息原样搜索，别自己改关键词。

## B.1 编译期错误

### 语法类

| 报错原文（GCC / MSVC） | 原因 | 修法 |
|---|---|---|
| `expected ';' before '}'` / `C2143: 语法错误: 缺少";"` | 上一行漏分号 | 看报错行的**上一行**末尾 |
| `stray '\xxx' in program` / `C2018: 未知字符` | 用了中文标点（`；`、`，`、`（）`、`""`） | 全角改半角 |
| `expected primary-expression before ')'` | 括号里空着，或少传参数 | 检查函数调用参数 |
| `'xxx' was not declared in this scope` / `C2065: 未声明的标识符` | 变量/函数名拼错，或没 include | 查拼写，补 `#include` |
| `no matching function for call to 'f(...)'` / `C2664` | 参数类型/个数不匹配 | 看候选签名，检查实参 |
| `expected unqualified-id before ...` | 在类外写成员函数忘了 `类名::` | 补 `Box<T>::` |
| `a function-definition is not allowed here before '{'` | 函数嵌套定义（C++ 不允许） | 把内层函数移到外面 |
| `invalid use of 'void'` | 对 `void` 做运算或声明 `void` 变量 | 检查函数是否返回 `void` |

### 类型类

| 报错 | 原因 | 修法 |
|---|---|---|
| `cannot convert 'const char*' to 'int'` | 把字符串赋给了整数 | 用 `std::stoi` / `std::string` |
| `invalid conversion from 'const char*' to 'char*'` | 字面量是只读的 | 用 `const char*` 或 `std::string` |
| `narrowing conversion of '3.99' from 'double' to 'int'` | `{}` 初始化时的窄化 | 改 `=` 或显式 `static_cast` |
| `no viable conversion from 'X' to 'Y'` | 没有对应的构造函数/转换运算符 | 补构造或显式转换 |
| `call of overloaded 'f(int)' is ambiguous` | 多个重载同样匹配 | 显式 `static_cast` 或改设计 |
| `invalid operands to binary expression` | 运算符两侧类型不支持 | 检查是否漏了 `#include` 或需要重载 |
| `'xxx' does not name a type` | 类型名拼错，或忘了 `typename` | 模板中加 `typename` |

### const / 访问权限类

| 报错 | 原因 | 修法 |
|---|---|---|
| `passing 'const X' as 'this' argument discards qualifiers` | 在 `const` 对象上调了非 `const` 成员函数 | 给成员函数加 `const` |
| `assignment of read-only member` | 给 `const` 成员赋值 | 用初始化列表 |
| `'xxx' is private within this context` | 访问了 private 成员 | 用公开接口，或加 `friend` |
| `cannot bind non-const lvalue reference to an rvalue` | 非 const 引用绑了临时值 | 改 `const T&` 或传变量 |

### 模板类

| 报错 | 原因 | 修法 |
|---|---|---|
| 几百行 `template argument deduction/substitution failed` | 模板约束不清晰 | 用 concept 约束，或看最后一层"required from" |
| `'T' is not a class, namespace, or enumeration` | 缺 `typename` | `typename T::value_type` |
| `wrong number of template arguments` | `<>` 里参数个数不对 | 对照声明检查 |
| `explicit specialization of ... after instantiation` | 特化写在实例化之后 | 把特化移到前面 |
| `no matching function ... candidate template ignored` | 推导不出 `T` | 显式指定 `<T>` |

### 其他

| 报错 | 原因 | 修法 |
|---|---|---|
| `#include <xxx> No such file or directory` | 头文件名错 / 没装库 / 路径不对 | 查拼写，加 `-I` |
| `'iostream' file not found`（Clang） | 同上 | 同上 |
| `error: use of undeclared identifier 'nullptr'` | 用了 C++98 模式 | 加 `-std=c++17` |
| `'auto' not allowed here` | 老标准 | 升级 `-std` |
| `structured bindings only available with -std=c++17` | 同上 | 同上 |

## B.2 链接期错误

| 报错 | 原因 | 修法 |
|---|---|---|
| `undefined reference to 'foo'` / `LNK2019: 无法解析的外部符号` | 只声明没定义；`.cpp` 没参与编译；库没链接 | 补实现、加文件到构建、加 `-l` |
| `undefined reference to 'vtable for X'` | 虚函数声明了没定义（含纯虚的析构） | 补虚函数实现 |
| `multiple definition of 'foo'` / `LNK2005` | 函数定义写在头文件且被多次包含 | 加 `inline`，或移到 `.cpp` |
| `undefined reference to 'std::thread::...'` | 没加 `-pthread` | 加 `-pthread`（编译和链接都要） |
| `cannot find -lxxx` | 库路径不对 | `-L` 指定目录 |
| `relocation R_X86_64_32 against ... recompile with -fPIC` | 动态库没加 `-fPIC` | 编译时加 `-fPIC` |
| `undefined symbol: _Z3addii` | C/C++ 混编没加 `extern "C"` | 在 C 头文件声明外加 `extern "C" { }` |
| 链接顺序问题 | 依赖者在前、被依赖者在后（不对） | GCC 要求**被依赖的库放后面** |
| `duplicate symbol`（macOS） | 同 `multiple definition` | 同上 |

**链接错误定位流程**：

1. 抄下缺失的符号名；
2. `nm 目标文件 | grep 符号` 看它到底在不在；
3. 在 → 说明没参与链接（检查命令/CMake）；
4. 不在 → 说明没编译或名字被修饰了（用 `c++filt` 还原）。

## B.3 运行时崩溃

| 现象 | 常见原因 | 定位手段 |
|---|---|---|
| `Segmentation fault` / `0xC0000005` | 空指针解引用、越界、栈溢出、访问已释放内存 | 调试器看栈；ASan |
| `free(): invalid pointer` | `delete` 了非 `new` 的地址，或指针已偏移 | ASan；检查 `new[]`/`delete[]` 配对 |
| `double free or corruption` | 重复释放 | 明确所有权；用智能指针 |
| `pure virtual method called` | 构造/析构中调用了纯虚函数 | 移出构造/析构 |
| `std::bad_alloc` | 内存不足，或申请了荒谬的大小 | 检查 `new` 的参数 |
| `std::out_of_range` | `at()` / `substr()` 越界 | 检查下标与长度 |
| `std::invalid_argument` | `stoi` 等解析失败 | 校验输入 |
| `terminate called after throwing an instance of ...` | 异常没被捕获 | `main` 里加 `try-catch` 兜底 |
| `stack overflow` | 递归太深 / 局部数组太大 | 改迭代 / 用堆 |
| 程序无输出直接退出 | 返回了非零码 / 在别处 `exit` | 检查退出码，加日志 |
| 结果随机变化 | 未初始化变量、UB、数据竞争 | 开 ASan + UBSan；初始化所有变量 |

**崩溃排查的黄金三步**：

1. **看调用栈**，找到第一个属于你代码的帧；
2. **看那一行的指针/下标/容器大小**；
3. **问"它为什么可能是空/越界/已释放"**。

## B.4 逻辑错误（能跑但结果不对）

这类最耗时间，因为没有报错。

| 现象 | 可能原因 | 检查点 |
|---|---|---|
| 小数结果被截断 | 整数除法 | 至少一个操作数转 `double` |
| 结果差 1 | off-by-one | 边界用 `<` 还是 `<=` |
| 循环少跑/多跑一次 | 同上 | 打印 `i` 的首末值 |
| 累加结果偏差 | 浮点误差累积 | 用整数计数，或 Kahan 求和 |
| `if` 永远为真 | `=` 写成 `==` | 开 `-Wall` |
| 无符号减法得巨大值 | 下溢 | 改用有符号类型 |
| 排序结果乱 | 比较器不满足严格弱序 | 用 `<` 不用 `<=` |
| `map` 大小莫名增长 | `operator[]` 插入 | 用 `find` / `contains` |
| 遍历时删除导致漏删/崩溃 | 迭代器失效 | `it = v.erase(it)` |
| 改了函数参数外面没变 | 值传递 | 改 `T&` |
| 改了对象但读出来是旧值 | 拷贝了一份 | 检查是否按值传递/返回 |
| `sizeof` 结果不对 | 数组退化为指针 | 传长度或用容器 |
| 输出顺序错乱 | 多线程无同步 / `map` vs `unordered_map` | 加锁；需要顺序用 `map` |
| 中文截断成乱码 | 按字节切 UTF-8 | 在字符边界切 |
| 表格对不齐 | `setw` 按字节计宽 | 自己算显示宽度 |

## B.5 输入输出问题

| 现象 | 原因 | 修法 |
|---|---|---|
| `getline` 读到空串 | 前面 `>>` 留下换行 | `cin.ignore(...)` 或全程 `getline` |
| 输入字母后无限循环 | 流处于 fail 状态 | `clear()` + `ignore()` |
| 文件打不开没提示 | 没检查流 | `if (!in) { ... }` |
| 写完文件内容不全 | 缓冲区没刷 | `close()` 或 `flush()` |
| 二进制文件损坏 | 没加 `std::ios::binary` | 加 `std::ios::binary` |
| 中文输出乱码 | 控制台代码页非 UTF-8 | 源文件存 UTF-8 BOM，或 `/utf-8` |
| 大量输出很慢 | 每次 `std::endl` 刷缓冲 | 用 `\n` |
| `setw` 只生效一次 | 它本来就是一次性的 | 每次都写 |
| 十六进制一直生效 | `hex` 是持久状态 | 显式 `std::dec` |

## B.6 构建与环境问题

| 现象 | 原因 | 修法 |
|---|---|---|
| `g++: command not found` | 没装 / 不在 PATH | 装编译工具，配 PATH，重开终端 |
| `cl` 找不到 | 不在开发者命令提示符里 | 用 "x64 Native Tools Command Prompt" |
| 改了代码结果没变 | 跑的是旧的可执行文件 | 确认输出路径与运行路径一致 |
| CMake 报找不到包 | 包没装或没指定路径 | `find_package(... REQUIRED)` 看详细报错，设 `CMAKE_PREFIX_PATH` |
| 增量编译不生效 | 依赖没声明 | 用 CMake，别手写命令 |
| `-O0` 正常 `-O2` 崩 | 代码里有 UB | 开 UBSan/ASan 定位，别关优化了事 |
| 本机能跑别人机器崩 | `-march=native` / 依赖本机库 | 去掉 `-march=native`，静态链接或带库 |
| 编译极慢 | 头文件太重 / 模板实例太多 | 前置声明、PCH、减少模板组合、`ccache` |

## B.7 五个"看起来像编译器 bug"的真相

1. **"这段代码在别的编译器上能跑"** → 你依赖了未定义行为或编译器扩展。
2. **"加了打印就好了"** → 典型的 UB/竞态，打印改变了内存布局或时序。
3. **"Debug 正常 Release 崩"** → UB 被优化暴露。**不是优化器的错。**
4. **"这个变量值自己变了"** → 越界写破坏了它，或者有别的线程在改。
5. **"同样的代码昨天还能编译"** → 环境变了（标准版本、库版本、头文件搜索路径）。

**遇到这五种情况，第一反应应该是"我的代码有问题"，而不是"编译器有问题"。** 这个心态差异，决定了你排查效率的高低。

## B.8 报错信息怎么读：一个完整例子

```
In file included from /usr/include/c++/13/vector:66,
                 from main.cpp:2:
/usr/include/c++/13/bits/stl_vector.h: In instantiation of 'void std::vector<_Tp, _Alloc>::push_back(const value_type&) [with _Tp = Widget; _Alloc = std::allocator<Widget>; value_type = Widget]':
main.cpp:12:15:   required from here
/usr/include/c++/13/bits/stl_vector.h:1281:28: error: no matching function for call to 'Widget::Widget(const Widget&)'
 1281 |         { _Alloc_traits::construct(this->_M_impl, _M_finish, __x); }
      |           ~~~~~~~~~~~~~~~~~^~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
main.cpp:5:5: note: candidate: 'Widget::Widget(Widget&&)'
main.cpp:5:5: note: candidate: 'Widget::Widget(Widget&&)'  (deleted)
```

**逐层读**：

1. 最上面两行是"这个错误发生在哪个头文件的包含链里"——**跳过**，那是噪音；
2. `In instantiation of 'void std::vector<Widget>::push_back(...)'`——**关键**：出问题的是 `vector<Widget>::push_back`；
3. `main.cpp:12:15: required from here`——**你的代码在第 12 行调用了它**；
4. `error: no matching function for call to 'Widget::Widget(const Widget&)'`——**真正的原因**：`push_back` 需要拷贝构造 `Widget`，但没有可用的拷贝构造；
5. `note: candidate: Widget::Widget(Widget&&) (deleted)`——**为什么没有**：你声明了移动构造，编译器就不再生成拷贝构造。

**结论**：要么补 `Widget(const Widget&) = default;`，要么用 `emplace_back` / `std::move`。

**读报错的诀窍**：从下往上看 note，找到"最像人话"的那句；再回到中间找 `required from here` 定位自己的代码。标准库内部的模板展开全是噪音。
