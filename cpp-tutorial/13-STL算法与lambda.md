# 第 13 章　STL 算法与 lambda

## 学习目标

学完本章，你应当能够：

1. 写出 lambda 表达式，正确使用值捕获与引用捕获，说清各自的陷阱；
2. 用 `std::function` 存可调用对象，知道它的性能代价；
3. 熟练使用查找（`find`、`find_if`、`any_of`）、排序（`sort`、`stable_sort`、`partial_sort`）、变换（`transform`、`for_each`）、累计（`accumulate`、`reduce`）、删除（`remove_if`、`erase_if`）、分区（`partition`）六类算法；
4. 把"手写 for 循环"改写成算法组合，判断何时该改、何时不该；
5. 用 C++20 的 ranges 写出更简洁的管道式代码；
6. 用匿名函数实现自定义比较、谓词、变换，替代函数指针。

## 13.1 lambda：就地定义的匿名函数

### 基本语法

```cpp
auto add = [](int a, int b) { return a + b; };
std::cout << add(3, 4);       // 7
```

结构：

```
[capture](parameters) -> return_type { body }
   ↑          ↑            ↑
 捕获列表    参数列表    返回类型（可省略）
```

返回类型通常可以省略（编译器从 `return` 语句推导）：

```cpp
auto square = [](int x) { return x * x; };          // 返回 int
auto hello  = []{ std::cout << "hi\n"; };            // 返回 void
```

### 捕获列表

lambda 可以访问外部变量，但要显式"捕获"：

```cpp
int factor = 3;

auto byValue = [factor](int x) { return x * factor; };      // 值捕获：拷贝一份
auto byRef   = [&factor](int x) { return x * factor; };     // 引用捕获

factor = 10;
byValue(2);      // 6（用的是捕获时的 3）
byRef(2);        // 20（读的是当前的 10）
```

| 写法 | 含义 |
|---|---|
| `[]` | 不捕获任何外部变量 |
| `[x]` | 值捕获 `x` |
| `[&x]` | 引用捕获 `x` |
| `[=]` | 值捕获所有用到的变量（不推荐） |
| `[&]` | 引用捕获所有用到的变量（常见但危险） |
| `[=, &x]` | 默认值捕获，`x` 用引用 |
| `[&, x]` | 默认引用捕获，`x` 用值 |
| `[this]` | 捕获当前对象指针（成员函数里） |
| `[*this]`（C++17） | 捕获对象副本 |
| `[x = expr]`（C++14） | 初始化捕获，可移动对象 |

**捕获的两个致命陷阱**：

**① 引用捕获 + 生命周期**：

```cpp
std::function<int()> makeCounter() {
    int count = 0;
    return [&count]() { return ++count; };   // 悬空引用！
}
```

`count` 在函数返回后销毁，lambda 里的引用悬空，调用是 UB。

**② 值捕获 + 不可修改**：

```cpp
int x = 0;
auto f = [x]() { ++x; };      // 编译错误：值捕获的变量默认是 const
auto g = [x]() mutable { ++x; };   // 加 mutable 可以改，但改的是副本
```

`mutable` 让 lambda 能修改自己的副本，但**外部变量不受影响**。绝大多数情况下加 `mutable` 说明你在用错方式，应该改用引用捕获（并保证生命周期）或返回新值。

**捕获的实用建议**：

- **短生命周期、立即使用** → `[&]` 最方便（比如传给 `std::sort` 的比较器）；
- **要存起来以后用** → 用值捕获，或 `[x = std::move(obj)]` 移动进来；
- **绝对不要**返回引用捕获局部变量的 lambda。

### 泛型 lambda（C++14）

```cpp
auto twice = [](auto x) { return x * 2; };
twice(3);              // 6
twice(1.5);            // 3.0
```

`auto` 参数让 lambda 成为"模板函数"，每种参数类型生成一个版本。写通用工具时非常方便。

### 立即调用的 lambda（IIFE）

```cpp
const auto config = []{
    Config c;
    c.load("config.json");
    c.validate();
    return c;
}();                   // 注意末尾的 ()
```

用于"需要一个复杂初始化过程，但只想得到一个 `const` 变量"的场景。

## 13.2 std::function：类型擦除的可调用对象

```cpp
#include <functional>

std::function<int(int, int)> op = [](int a, int b) { return a + b; };
op = [](int a, int b) { return a * b; };     // 可以换
```

`std::function` 能装**任何**签名匹配的可调用对象：函数指针、lambda、函数对象、成员函数绑定。

**代价**：

- 有类型擦除开销（间接调用，通常无法内联）；
- 可能堆分配（捕获太多时）；
- 比模板参数慢，比函数指针也慢一点。

**使用原则**：

| 场景 | 用什么 |
|---|---|
| 作为参数立即使用 | **模板参数** `template <typename F>` 或 `auto` 参数（零开销） |
| 需要存进容器、作为成员、运行时替换 | `std::function` |
| 纯函数、无状态 | 函数指针 |

```cpp
// 好：模板参数，零开销，能内联
template <typename F>
void repeat(int n, F f) { for (int i = 0; i < n; ++i) f(); }

// 需要存起来时才用 std::function
class Button {
public:
    void onClick(std::function<void()> cb) { cb_ = std::move(cb); }
private:
    std::function<void()> cb_;
};
```

## 13.3 常用算法

算法都在 `<algorithm>` 和 `<numeric>` 里，操作的是**迭代器区间 `[first, last)`**。

### 查找

```cpp
#include <algorithm>

std::vector<int> v{1, 2, 3, 4, 5};

// find：找值
auto it = std::find(v.begin(), v.end(), 3);
if (it != v.end()) std::cout << "位置 " << (it - v.begin());

// find_if：找第一个满足条件的
auto it2 = std::find_if(v.begin(), v.end(), [](int x) { return x > 2; });

// find_if_not：找第一个不满足的

// count / count_if
std::count(v.begin(), v.end(), 3);                          // 出现次数
std::count_if(v.begin(), v.end(), [](int x) { return x % 2 == 0; });

// any_of / all_of / none_of
std::any_of(v.begin(), v.end(), [](int x) { return x > 4; });   // 有任何一个 > 4？
std::all_of(v.begin(), v.end(), [](int x) { return x > 0; });   // 全部都 > 0？
std::none_of(v.begin(), v.end(), [](int x) { return x < 0; });  // 没有 < 0 的？

// 在有序区间里二分查找（要求已排序）
std::binary_search(v.begin(), v.end(), 3);                  // bool
auto range = std::equal_range(v.begin(), v.end(), 3);       // [first, last)
auto lb = std::lower_bound(v.begin(), v.end(), 3);           // 第一个 >= 3
auto ub = std::upper_bound(v.begin(), v.end(), 3);           // 第一个 > 3
```

`lower_bound` / `upper_bound` 是 O(log n)，但要**保证区间有序**。这是最常见的性能陷阱：对无序 `vector` 用 `binary_search` 会得到错误结果。

### 排序

```cpp
std::sort(v.begin(), v.end());                                  // 升序，O(n log n)
std::sort(v.begin(), v.end(), std::greater<int>{});             // 降序
std::sort(v.begin(), v.end(), [](int a, int b) { return a > b; });// 降序（lambda）

std::stable_sort(v.begin(), v.end(), cmp);   // 稳定排序：相等元素保持原顺序

std::partial_sort(v.begin(), v.begin() + 3, v.end());   // 只排前 3 个
std::nth_element(v.begin(), v.begin() + 5, v.end());    // 第 6 小的就位，O(n)

std::reverse(v.begin(), v.end());
std::is_sorted(v.begin(), v.end());           // 是否已排序
```

**`sort` 不保证稳定**（相等元素的相对顺序可能变）。需要稳定就 `stable_sort`，代价是更多内存。

**比较器必须满足"严格弱序"**：

```cpp
// 错误：用了 <=
std::sort(v.begin(), v.end(), [](int a, int b) { return a <= b; });   // UB！

// 正确
std::sort(v.begin(), v.end(), [](int a, int b) { return a < b; });
```

原因：`a <= b` 在 `a == b` 时返回 `true`，违反"不可自反"（`cmp(a,a)` 必须为 `false`）。这会让排序算法陷入未定义行为，可能崩溃或死循环。

**多字段排序**：

```cpp
struct Student { std::string name; int score; int age; };

// 按分数降序，分数相同按年龄升序，再相同按名字升序
std::sort(students.begin(), students.end(),
    [](const Student& a, const Student& b) {
        if (a.score != b.score) return a.score > b.score;
        if (a.age != b.age)     return a.age < b.age;
        return a.name < b.name;
    });
```

C++20 更简洁：

```cpp
std::sort(students.begin(), students.end(),
    [](const Student& a, const Student& b) {
        return std::tie(b.score, a.age, a.name) < std::tie(a.score, b.age, b.name);
    });
```

用 `std::tie` 造元组，天然按字典序比较。注意降序字段要**交换位置**（`b.score` 在前），这个技巧有点绕但非常简洁。

### 变换与遍历

```cpp
#include <algorithm>

// for_each：对每个元素做事
std::for_each(v.begin(), v.end(), [](int x) { std::cout << x << " "; });

// transform：把结果写到另一处（或原地）
std::vector<int> out(v.size());
std::transform(v.begin(), v.end(), out.begin(), [](int x) { return x * 2; });

// 原地变换
std::transform(v.begin(), v.end(), v.begin(), [](int x) { return x * x; });

// 两个序列合并变换
std::transform(a.begin(), a.end(), b.begin(), out.begin(),
               [](int x, int y) { return x + y; });
```

**注意 `transform` 不会自动扩容**，`out` 必须先有足够的空间。要么 `resize`，要么用 `std::back_inserter`：

```cpp
std::vector<int> out;
std::transform(v.begin(), v.end(), std::back_inserter(out),
               [](int x) { return x * 2; });
```

`back_inserter` 返回一个"插入迭代器"，赋值时会调 `push_back`。

### 累计

```cpp
#include <numeric>

int sum = std::accumulate(v.begin(), v.end(), 0);         // 初值 0
int product = std::accumulate(v.begin(), v.end(), 1, std::multiplies<int>{});

std::string joined = std::accumulate(
    words.begin(), words.end(), std::string{},
    [](std::string acc, const std::string& w) {
        return acc.empty() ? w : acc + "," + w;
    });
```

**陷阱：初值类型决定返回类型。**

```cpp
std::vector<double> d{1.5, 2.5};
auto s = std::accumulate(d.begin(), d.end(), 0);      // int！结果是 4，不是 4.0
auto s2 = std::accumulate(d.begin(), d.end(), 0.0);   // double，正确
```

初值写 `0` 就是 `int`，所有 `double` 累加过程中被截断。这是个非常隐蔽的 bug，**累加浮点一定写 `0.0`**。

### 删除

```cpp
// remove：把"要保留的"移到前面，返回新的逻辑结尾（不改变 size！）
auto newEnd = std::remove(v.begin(), v.end(), 3);
v.erase(newEnd, v.end());          // 真正删除

// remove_if
auto newEnd2 = std::remove_if(v.begin(), v.end(),
                              [](int x) { return x % 2 == 0; });
v.erase(newEnd2, v.end());

// C++20：一步到位
std::erase(v, 3);
std::erase_if(v, [](int x) { return x % 2 == 0; });
```

**`remove` 为什么不删元素**：因为算法只拿到迭代器，不知道容器的 `erase`。它只能把保留的元素往前挪，返回新结尾。这个"remove-erase 惯用法"是 STL 的经典坑，**记住必须配 `erase`**。

### 分区与其他

```cpp
// partition：按谓词分成两组（不保证组内顺序）
std::partition(v.begin(), v.end(), [](int x) { return x % 2 == 0; });

// stable_partition：保持组内相对顺序
std::stable_partition(v.begin(), v.end(), pred);

// unique：去除相邻重复（需先排序）
std::sort(v.begin(), v.end());
auto last = std::unique(v.begin(), v.end());
v.erase(last, v.end());

// fill / iota
std::fill(v.begin(), v.end(), 0);
std::iota(v.begin(), v.end(), 1);          // 填 1,2,3,...

// min/max
auto [mn, mx] = std::minmax({3, 1, 4, 1, 5});
```

## 13.4 算法 vs 手写循环

**什么时候该用算法**：

```cpp
// 手写
int count = 0;
for (int x : v) if (x > 10) ++count;

// 算法
int count = std::count_if(v.begin(), v.end(), [](int x) { return x > 10; });
```

算法的优势：

1. **意图明确**：`count_if` 一眼看出"数满足条件的"，循环要看完整才懂；
2. **不易出错**：不用管边界、迭代器递增；
3. **可能更快**：库实现有优化（比如 `find` 用 `memchr` 加速）。

**什么时候手写循环更好**：

```cpp
// 算法写法很别扭
std::for_each(v.begin(), v.end(), [&](int x) {
    if (x > 0) { sum += x; count++; }
});

// 循环更清楚
for (int x : v) {
    if (x > 0) { sum += x; ++count; }
}
```

**判断标准**：如果算法 + lambda 比循环更长、更难读，就用循环。**算法不是宗教信仰**，可读性优先。

**一个中间态：用 `auto` 和范围 for 简化循环**：

```cpp
for (const auto& [key, value] : m) { ... }        // 结构化绑定
for (auto& item : items) { if (item.active) ... }
```

## 13.5 C++20 ranges

ranges 把"容器"和"算法"结合得更自然，支持**管道**：

```cpp
#include <ranges>
#include <vector>
#include <iostream>

namespace rv = std::ranges::views;

std::vector<int> v{1, 2, 3, 4, 5, 6, 7, 8, 9, 10};

// 取偶数 → 平方 → 取前 3 个 → 输出
for (int x : v | rv::filter([](int n) { return n % 2 == 0; })
               | rv::transform([](int n) { return n * n; })
               | rv::take(3)) {
    std::cout << x << " ";          // 4 16 36
}

// 直接对容器调用算法，不用写 begin/end
std::ranges::sort(v);
std::ranges::sort(v, std::greater{});
auto it = std::ranges::find(v, 3);
bool has = std::ranges::contains(v, 3);      // C++23
```

**ranges 的优势**：

- 不用写 `v.begin(), v.end()`；
- 视图（view）是**惰性求值**的，不会创建中间容器；
- 管道语法接近函数式，表达力强。

**注意**：view 是**惰性的、不拥有数据**的。写 `auto view = v | rv::filter(...)` 后如果 `v` 被销毁，view 就悬空。需要保存结果时用 `std::ranges::to<std::vector>()`（C++23）或手动拷贝。

**如果你的编译器不支持 C++20 ranges**，等价写法是算法嵌套，可读性会差不少——这也是升级编译器的动力之一。

## 13.6 典型示例

### 示例一：日志过滤与统计（管道式处理）

```cpp
#include <algorithm>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

struct LogEntry {
    std::string level;
    std::string message;
    int line;
};

std::vector<LogEntry> parseLogs(const std::string& text) {
    std::vector<LogEntry> logs;
    std::istringstream iss(text);
    std::string line;
    int n = 0;
    while (std::getline(iss, line)) {
        ++n;
        auto pos = line.find(' ');
        if (pos == std::string::npos) continue;
        logs.push_back({line.substr(0, pos), line.substr(pos + 1), n});
    }
    return logs;
}

int main() {
    auto logs = parseLogs(
        "INFO 启动完成\n"
        "WARN 配置缺失\n"
        "ERROR 连接超时\n"
        "ERROR 重试失败\n"
        "INFO 已退出\n");

    // 统计各级别数量
    for (const char* level : {"INFO", "WARN", "ERROR"}) {
        auto n = std::count_if(logs.begin(), logs.end(),
            [level](const LogEntry& e) { return e.level == level; });
        std::cout << level << ": " << n << "\n";
    }

    // 收集所有 ERROR 并输出
    std::vector<LogEntry> errors;
    std::copy_if(logs.begin(), logs.end(), std::back_inserter(errors),
                 [](const LogEntry& e) { return e.level == "ERROR"; });

    for (const auto& e : errors)
        std::cout << "第 " << e.line << " 行: " << e.message << "\n";
}
```

注意 `count_if` 里 lambda 捕获了 `level`（值捕获），这样每次循环用当前值，不会因为 `level` 变化而出错。

### 示例二：学生成绩多字段排序与统计

```cpp
#include <algorithm>
#include <iostream>
#include <numeric>
#include <string>
#include <vector>

struct Student {
    std::string name;
    int score;
};

int main() {
    std::vector<Student> students{
        {"张三", 88}, {"李四", 95}, {"王五", 72}, {"赵六", 95}, {"钱七", 60}
    };

    // 按分数降序，同分按名字升序
    std::sort(students.begin(), students.end(),
        [](const Student& a, const Student& b) {
            if (a.score != b.score) return a.score > b.score;
            return a.name < b.name;
        });

    for (const auto& s : students)
        std::cout << s.name << " " << s.score << "\n";

    // 平均分
    double avg = std::accumulate(
        students.begin(), students.end(), 0.0,
        [](double acc, const Student& s) { return acc + s.score; }) / students.size();

    // 最高分与最低分
    auto [mn, mx] = std::minmax_element(
        students.begin(), students.end(),
        [](const Student& a, const Student& b) { return a.score < b.score; });

    std::cout << "平均: " << avg << "\n"
              << "最高: " << mx->score << " (" << mx->name << ")\n"
              << "最低: " << mn->score << " (" << mn->name << ")\n";
}
```

`std::accumulate` 的初值写 `0.0` 而不是 `0`——这是前面强调过的坑。

### 示例三：把"命令表"做成数据

```cpp
#include <functional>
#include <iostream>
#include <map>
#include <string>

int main() {
    std::map<std::string, std::function<void()>> commands;

    commands["help"] = []{ std::cout << "可用命令: help, hello, quit\n"; };
    commands["hello"] = []{ std::cout << "你好！\n"; };
    commands["quit"] = []{ std::cout << "再见\n"; };

    std::string cmd;
    while (std::cin >> cmd) {
        auto it = commands.find(cmd);
        if (it != commands.end()) it->second();
        else std::cout << "未知命令: " << cmd << "\n";
    }
}
```

把命令和实现用 `map<string, function>` 绑定，新增命令只需加一行，`switch` 都不用写。这是"数据驱动"的典型手法，第 18 章的命令行工具项目会用到。

## 13.7 常见错误清单

| 现象 | 原因 | 修法 |
|---|---|---|
| 排序后崩溃/结果错 | 比较器用了 `<=` | 用 `<`，满足严格弱序 |
| `remove` 后元素还在 | 忘了配 `erase` | `v.erase(std::remove(...), v.end())` |
| `accumulate` 浮点结果被截断 | 初值是 `0`（int） | 写 `0.0` |
| lambda 返回后崩溃 | 引用捕获了局部变量 | 改值捕获或延长生命周期 |
| `transform` 越界 | 输出区间没空间 | `resize` 或 `back_inserter` |
| `binary_search` 结果错 | 区间没排序 | 先 `sort` |
| `mutable` lambda 改了外部变量没生效 | 改的是副本 | 用引用捕获 |
| `std::function` 性能差 | 类型擦除无法内联 | 改模板参数 |
| ranges view 悬空 | view 不拥有数据 | 立即消费或拷贝结果 |

## 13.8 练习题

★ 13-1　用 `std::find` 在一组整数中查找某个值，输出下标或"未找到"。

★ 13-2　用 `std::count_if` 统计一个 `vector<string>` 中长度大于 5 的字符串个数。

★ 13-3　用 `std::sort` + lambda 把一组整数按"绝对值大小"排序。

★★ 13-4　用 `std::transform` 把一个 `vector<int>` 全部转成字符串，存进 `vector<string>`。

★★ 13-5　用 `std::accumulate` 计算一个 `vector<double>` 的平均值、方差。注意初值类型。

★★ 13-6　用 `std::remove_if` + `erase` 删除 `vector<int>` 中所有负数，再用 C++20 的 `std::erase_if` 写一遍对比。

★★ 13-7　实现 13.6 节的学生成绩程序，再增加"按分数段统计人数"和"输出前 3 名"。

★★ 13-8　用 `std::partition` 把一个整数数组分成"偶数在前、奇数在后"，再用 `stable_partition` 保持各自原有顺序，对比输出。

★★ 13-9　用 `std::map<std::string, std::function<...>>` 实现一个简单的命令行计算器，支持 `add`、`sub`、`mul`、`div`，参数从标准输入读。

★★★ 13-10　用 C++20 ranges 实现：读入一段文本，过滤出长度 ≥ 4 的单词，全部转小写，去重，按字典序输出。如果编译器不支持 ranges，用传统算法实现，并比较两种写法的行数。

★★★ 13-11　实现一个"通用过滤器"：`template <typename Pred> std::vector<T> filterVector(const std::vector<T>& v, Pred p)`，要求用 `std::copy_if` 实现，并对 `std::vector<std::string>` 和 `std::vector<int>` 各测一次。

## 13.9 阶段小结

- **lambda 是就地定义的函数**：`[捕获](参数){ 函数体 }`。值捕获拷贝、引用捕获共享，**引用捕获 + 局部变量 = 悬空**。
- `mutable` 让 lambda 能改自己的副本，通常说明用法有问题。
- `std::function` 能存任意可调用对象，但有类型擦除开销；**参数位置优先用模板参数**。
- 高频算法：`find`/`find_if`、`count`/`count_if`、`any_of`/`all_of`、`sort`/`stable_sort`、`transform`、`accumulate`、`remove_if` + `erase`、`partition`。
- **比较器必须满足严格弱序**（用 `<` 不用 `<=`），否则 UB。
- **`remove` 不删元素**，必须配 `erase`；C++20 用 `std::erase_if` 一步到位。
- **`accumulate` 的初值类型决定结果类型**，浮点写 `0.0`。
- C++20 ranges 提供惰性视图和管道语法，可读性更好，但要注意 view 不拥有数据。
- 算法不是宗教：**可读性优先**，算法比循环更清楚时才用。

### 本章在整体中的位置

```
第 12 章  STL 容器
   ▼
第 13 章  STL 算法与 lambda ── 用声明式代码代替手写循环
   ▼
第 14 章  异常处理 ── 出了错，如何优雅地退出
```

到这里，"一切正常"的代码你已经能写得很漂亮了。但真实程序会遇到：文件打不开、网络断了、用户输入乱码、内存不够。下一章讲异常处理，以及更重要的一件事——**什么时候该抛异常，什么时候该返回错误码，什么时候该直接让程序崩**。错误处理策略选错，整个项目的代码风格都会被带歪。
