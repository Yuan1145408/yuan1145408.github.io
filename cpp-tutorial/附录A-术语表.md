# 附录 A　术语表（中英对照）

按主题分组。每条包含英文、中文、一句话解释，以及首次出现的章节。查不到的词，先看这个表；还是没有，再看第 19 章末尾的资源列表。

## A.1 构建与工具链

| 英文 | 中文 | 解释 | 章 |
|---|---|---|---|
| compiler | 编译器 | 把源码翻译成机器码的程序 | 1 |
| linker | 链接器 | 把多个目标文件和库拼成可执行文件 | 1 |
| preprocessor | 预处理器 | 纯文本替换器，处理 `#include`、`#define` | 1 |
| translation unit | 编译单元 | 一个 `.cpp` 预处理后的结果，编译器一次处理一个 | 1 |
| object file | 目标文件 | 编译产物，含机器码与符号表（`.o` / `.obj`） | 1 |
| symbol | 符号 | 函数或变量的名字，链接器靠它配对引用与定义 | 1 |
| name mangling | 名字修饰 | 编译器把参数类型编码进符号名以支持重载 | 16 |
| undefined reference | 未定义引用 | 链接期错误：用了但找不到定义 | 1 |
| ODR | 单一定义规则 | 同一实体全程序只能有一个定义 | 16 |
| include guard | 头文件保护 | 防止头文件被同一编译单元重复包含 | 4 |
| forward declaration | 前置声明 | 只声明类型存在，不给出完整定义 | 16 |
| static library | 静态库 | 链接时复制进可执行文件的库（`.a` / `.lib`） | 16 |
| shared library | 动态库 | 运行时加载的库（`.so` / `.dll`） | 16 |
| ABI | 二进制接口 | 函数调用约定、对象布局等二进制层面的约定 | 16 |
| toolchain | 工具链 | 编译器 + 链接器 + 标准库的统称 | 1 |

## A.2 语言基础

| 英文 | 中文 | 解释 | 章 |
|---|---|---|---|
| declaration | 声明 | 告诉编译器"有这么个东西" | 4 |
| definition | 定义 | 真正分配存储或给出实现 | 4 |
| lvalue | 左值 | 有名字、可取地址的表达式 | 7 |
| rvalue | 右值 | 临时值，不能取地址 | 7 |
| undefined behavior (UB) | 未定义行为 | 标准不作保证，任何结果都可能发生 | 0 |
| implementation-defined | 实现定义 | 标准允许各编译器自行决定，但必须一致 | 2 |
| integral promotion | 整型提升 | 小整型参与运算前先转成 `int` | 2 |
| narrowing conversion | 窄化转换 | 可能丢失信息的类型转换 | 2 |
| value semantics | 值语义 | 赋值即拷贝整个对象（C++ 默认） | 10 |
| reference semantics | 引用语义 | 赋值只复制引用，多个变量指向同一对象 | 10 |
| scope | 作用域 | 名字可见的代码范围 | 4 |
| lifetime | 生命周期 | 对象从构造到析构的时间段 | 4 |
| shadowing | 遮蔽 | 内层同名变量遮住外层 | 4 |
| literal | 字面量 | 直接写在代码里的值，如 `42`、`"abc"` | 2 |
| escape sequence | 转义序列 | 反斜杠开头的特殊字符表示，如 `\n` | 1 |

## A.3 内存与资源

| 英文 | 中文 | 解释 | 章 |
|---|---|---|---|
| stack | 栈 | 自动管理的内存区，存局部变量与调用帧 | 7 |
| heap | 堆 | 手动管理的内存区，`new` 从这里分配 | 7 |
| free store | 自由存储区 | C++ 标准对 `new` 所用内存的称呼 | 7 |
| memory leak | 内存泄漏 | 分配了但永不释放 | 7 |
| dangling pointer | 悬空指针 | 指向已销毁对象的指针 | 6 |
| wild pointer | 野指针 | 未初始化的指针 | 6 |
| double free | 重复释放 | 对同一块内存 `delete` 两次 | 6 |
| use-after-free | 释放后使用 | 对象已释放还继续访问 | 7 |
| buffer overflow | 缓冲区溢出 | 写入超出分配空间 | 5 |
| RAII | 资源获取即初始化 | 资源生命周期绑定对象生命周期 | 7 |
| ownership | 所有权 | 谁负责释放某个资源 | 7 |
| smart pointer | 智能指针 | 自动管理堆对象的 RAII 包装 | 7 |
| reference counting | 引用计数 | 记录有多少个所有者，归零时释放 | 7 |
| cycle | 循环引用 | 两个对象互相持有，引用计数永不归零 | 7 |
| move semantics | 移动语义 | 把资源从临时对象"偷"过来，避免拷贝 | 7 |
| copy elision | 复制省略 | 编译器直接构造目标对象，省掉拷贝 | 7 |
| RVO | 返回值优化 | 函数返回值直接构造在调用处 | 7 |
| alignment | 对齐 | 对象地址必须是某值的整数倍 | 2 |
| padding | 填充 | 为满足对齐而插入的空字节 | 2 |

## A.4 面向对象

| 英文 | 中文 | 解释 | 章 |
|---|---|---|---|
| class | 类 | 数据与操作的封装单位 | 8 |
| object / instance | 对象 / 实例 | 由类创建出的具体实体 | 8 |
| member variable | 成员变量 | 类内部的数据 | 8 |
| member function | 成员函数 | 类内部的操作，也叫方法 | 8 |
| encapsulation | 封装 | 隐藏实现细节，只暴露接口 | 8 |
| invariant | 不变量 | 对象在任何公开操作后都成立的条件 | 8 |
| constructor | 构造函数 | 对象创建时自动调用 | 8 |
| destructor | 析构函数 | 对象销毁时自动调用 | 8 |
| default constructor | 默认构造函数 | 可不带参数调用的构造函数 | 8 |
| copy constructor | 拷贝构造函数 | 用同类型对象初始化新对象 | 8 |
| move constructor | 移动构造函数 | 从右值"窃取"资源构造新对象 | 7 |
| explicit | 显式 | 禁止构造函数或转换运算符的隐式调用 | 8 |
| delegation | 委托构造 | 一个构造函数调用另一个 | 8 |
| inheritance | 继承 | 派生类复用基类的接口与实现 | 9 |
| base class / derived class | 基类 / 派生类 | 被继承者 / 继承者 | 9 |
| polymorphism | 多态 | 同一接口，运行时调用不同实现 | 9 |
| virtual function | 虚函数 | 支持运行时动态绑定的成员函数 | 9 |
| pure virtual | 纯虚函数 | 只声明不实现，强制派生类实现 | 9 |
| abstract class | 抽象类 | 含纯虚函数、不能实例化的类 | 9 |
| interface | 接口 | 只有纯虚函数和虚析构的抽象类 | 9 |
| override | 重写标记 | 让编译器检查是否真的重写了基类虚函数 | 9 |
| vtable | 虚函数表 | 存放虚函数地址的表，实现动态绑定 | 9 |
| object slicing | 对象切片 | 派生类对象按值赋给基类，派生部分被切掉 | 9 |
| RTTI | 运行时类型信息 | `dynamic_cast`、`typeid` 依赖的机制 | 9 |
| composition | 组合 | "有一个"，用成员对象实现复用 | 9 |
| operator overloading | 运算符重载 | 给自定义类型定义运算符语义 | 10 |
| functor | 函数对象 | 重载了 `operator()` 的类 | 10 |

## A.5 泛型与标准库

| 英文 | 中文 | 解释 | 章 |
|---|---|---|---|
| template | 模板 | 参数化类型/值的代码模板 | 11 |
| instantiation | 实例化 | 编译器为具体类型生成代码 | 11 |
| specialization | 特化 | 为特定类型提供不同实现 | 11 |
| partial specialization | 偏特化 | 只固定部分模板参数 | 11 |
| variadic template | 可变参数模板 | 接受任意个模板参数 | 11 |
| fold expression | 折叠表达式 | 把参数包展开成运算符链 | 11 |
| SFINAE | 替换失败并非错误 | 模板重载决议的经典技巧，现多用 concepts | 11 |
| concept | 概念 | C++20 对模板参数的约束 | 11 |
| container | 容器 | 存数据的标准结构 | 12 |
| iterator | 迭代器 | 泛化的指针，连接容器与算法 | 12 |
| iterator invalidation | 迭代器失效 | 容器修改后旧迭代器不可再用 | 12 |
| algorithm | 算法 | 对区间操作的通用函数 | 13 |
| predicate | 谓词 | 返回布尔值的可调用对象 | 13 |
| lambda | 匿名函数 | 就地定义的可调用对象 | 13 |
| capture | 捕获 | lambda 访问外部变量的方式 | 13 |
| allocator | 分配器 | 容器底层的内存管理策略 | 12 |
| adapter | 适配器 | 改变接口的包装（`stack`、`queue`） | 12 |
| view | 视图 | 不拥有数据的惰性序列（ranges） | 13 |

## A.6 错误处理

| 英文 | 中文 | 解释 | 章 |
|---|---|---|---|
| exception | 异常 | 跳出正常流程的错误信号 | 14 |
| throw | 抛出 | 发出异常 | 14 |
| catch | 捕获 | 处理异常 | 14 |
| stack unwinding | 栈展开 | 抛异常时逐层退出并析构局部对象 | 14 |
| exception safety | 异常安全 | 异常发生后对象仍处于有效状态 | 14 |
| basic guarantee | 基本保证 | 不泄漏、状态有效，但内容可能变 | 14 |
| strong guarantee | 强保证 | 失败时完全回滚 | 14 |
| nothrow guarantee | 不抛保证 | 承诺绝不失败 | 14 |
| noexcept | 不抛说明 | 声明函数不会抛异常 | 14 |
| assertion | 断言 | 检查"逻辑上不可能"的条件 | 14 |
| error code | 错误码 | 用返回值表示错误 | 14 |

## A.7 并发与性能

| 英文 | 中文 | 解释 | 章 |
|---|---|---|---|
| thread | 线程 | 程序内的独立执行流 | 19 |
| concurrency | 并发 | 多个任务在时间上重叠执行 | 19 |
| parallelism | 并行 | 多个任务真正同时执行 | 19 |
| data race | 数据竞争 | 多线程无同步地访问同一数据且有人写 | 19 |
| mutex | 互斥量 | 保证同一时刻只有一个线程进入临界区 | 19 |
| deadlock | 死锁 | 互相等待对方持有的资源，永远不前进 | 19 |
| livelock | 活锁 | 都在动但没人前进 | 19 |
| critical section | 临界区 | 需要互斥访问的代码段 | 19 |
| atomic | 原子操作 | 不可分割、不会被中断的操作 | 19 |
| memory order | 内存序 | 控制原子操作之间的可见性与顺序 | 19 |
| spurious wakeup | 虚假唤醒 | 条件变量可能在条件不满足时醒来 | 19 |
| thread pool | 线程池 | 复用固定数量的工作线程 | 19 |
| cache line | 缓存行 | CPU 缓存的最小加载单位（通常 64 字节） | 19 |
| cache locality | 缓存局部性 | 访问的数据在空间/时间上集中 | 19 |
| AoS / SoA | 结构数组 / 数组结构 | 两种内存布局策略 | 19 |
| false sharing | 伪共享 | 两个线程改不同变量但落在同一缓存行 | 19 |
| profiling | 性能剖析 | 测量各函数耗时占比 | 16 |
| hotspot | 热点 | 占用大部分运行时间的代码 | 16 |

## A.8 工程实践

| 英文 | 中文 | 解释 | 章 |
|---|---|---|---|
| unit test | 单元测试 | 针对最小可测单元的自动化测试 | 17 |
| fixture | 测试夹具 | 多个测试共享的准备/清理代码 | 17 |
| mock | 模拟对象 | 测试用的假实现 | 17 |
| dependency injection | 依赖注入 | 把依赖从外部传入，而不是内部创建 | 17 |
| TDD | 测试驱动开发 | 先写测试再写实现 | 17 |
| coverage | 覆盖率 | 被测试执行到的代码比例 | 17 |
| refactoring | 重构 | 不改变外部行为地改进结构 | 17 |
| code review | 代码评审 | 同伴检查代码质量 | 17 |
| CI | 持续集成 | 每次提交自动构建与测试 | 17 |
| CD | 持续交付 | 自动发布到可交付状态 | 17 |
| semver | 语义化版本 | 主版本.次版本.修订号 的约定 | 17 |
| static analysis | 静态分析 | 不运行程序就检查代码 | 16 |
| sanitizer | 运行时检查器 | ASan/UBSan/TSan 等动态检测工具 | 16 |
| lint | 代码检查 | 找出风格与潜在问题 | 16 |

## A.9 常见缩写

| 缩写 | 全称 | 含义 |
|---|---|---|
| STL | Standard Template Library | 标准模板库 |
| RAII | Resource Acquisition Is Initialization | 资源获取即初始化 |
| UB | Undefined Behavior | 未定义行为 |
| ODR | One Definition Rule | 单一定义规则 |
| POD | Plain Old Data | 无构造/虚函数的简单数据（现已细分为 trivial/standard-layout） |
| CTAD | Class Template Argument Deduction | 类模板实参推导（C++17） |
| SFINAE | Substitution Failure Is Not An Error | 替换失败不算错误 |
| CRTP | Curiously Recurring Template Pattern | 奇异递归模板模式（静态多态） |
| RVO / NRVO | (Named) Return Value Optimization | 返回值优化 |
| ABI | Application Binary Interface | 二进制接口 |
| TDD | Test-Driven Development | 测试驱动开发 |
| CI | Continuous Integration | 持续集成 |
| ASan / UBSan / TSan | Address / Undefined Behavior / Thread Sanitizer | 三类运行时检查器 |
| LTO | Link Time Optimization | 链接时优化 |
| PIC | Position Independent Code | 位置无关代码 |
| SSO | Small String Optimization | 短字符串优化 |
| SoA / AoS | Struct of Arrays / Array of Structs | 两种内存布局 |

## A.10 几个容易混淆的词

**声明 vs 定义**：声明是"我保证有这么个东西"，定义是"它就在这里"。一个定义可以有多个声明，反之不行。

**参数 vs 实参**：形参（parameter）是函数签名里的变量，实参（argument）是调用时传进去的值。

**重载 vs 重写 vs 隐藏**：
- 重载（overload）：同名不同参数，编译期决议；
- 重写（override）：派生类重新实现基类虚函数，运行期决议；
- 隐藏（hide）：派生类同名函数遮住基类所有同名函数（包括不同参数的），除非 `using` 引入。

**拷贝 vs 移动**：拷贝是"复制一份，源不变"，移动是"把资源搬走，源变空"。移动不是"更快"，而是"不复制"。

**浅拷贝 vs 深拷贝**：浅拷贝只复制指针（两个对象共享同一块内存），深拷贝复制指针指向的内容。默认生成的拷贝是浅拷贝。

**未定义行为 vs 实现定义 vs 未指定行为**：
- 未定义（UB）：标准什么都不保证；
- 实现定义：标准要求编译器选定一种行为并写进文档（如 `sizeof(int)`）；
- 未指定：标准给出若干允许的行为，编译器每次可以任选（如函数参数的求值顺序）。
