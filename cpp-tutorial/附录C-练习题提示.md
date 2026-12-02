# 附录 C　练习题提示与参考思路

这里不给"完整答案"，而是给**思路、关键片段和常见坑**。自己写出来才算学会；卡住超过 30 分钟再看提示，看完关掉重写一遍。

## C.1 第 0 章

**0-3 装环境**：如果 `g++ --version` 有输出但编译报找不到 `iostream`，说明只装了 `gcc` 没装 `g++`（Linux）。Windows 上如果 `cl` 找不到，一定是没在"开发者命令提示"里。

**0-4 去掉 `std::`**：答案是"名字查找"。`cout` 定义在 `std::` 命名空间里，不加限定符编译器找不到它。这个机制叫**限定查找**，第 2 章会讲。

## C.2 第 1 章

**1-4 命令行计算面积**：关键是把字符串转数字并处理异常。

```cpp
try {
    double w = std::stod(argv[1]);
    double h = std::stod(argv[2]);
    if (w <= 0 || h <= 0) { std::cerr << "必须为正数\n"; return 1; }
    std::cout << w * h << "\n";
} catch (const std::exception&) {
    std::cerr << "参数不是数字\n";
    return 1;
}
```

坑：`std::stod("12abc")` 会返回 12 而不报错。要严格校验，用第二个参数看解析到哪。

**1-7 输出二进制**：

```cpp
for (int i = 31; i >= 0; --i) std::cout << ((n >> i) & 1);
```

坑：负数右移是算术右移，会补 1，结果看起来"全是 1"。要按无符号处理：`unsigned u = static_cast<unsigned>(n);`。

## C.3 第 2 章

**2-3 秒转时分秒**：

```cpp
int h = s / 3600;
int m = (s % 3600) / 60;
int sec = s % 60;
std::cout << h << ":" << std::setw(2) << std::setfill('0') << m
          << ":" << std::setw(2) << std::setfill('0') << sec;
```

坑：`setfill` 是持久的，后面所有输出都会补 0，记得改回 `' '`。

**2-7 倒序遍历**：`v.size() - 1` 在 `v` 为空时得到 `SIZE_MAX`，直接越界。修法一：用 `int`；修法二：

```cpp
for (std::size_t i = v.size(); i-- > 0; ) { total += v[i]; }
```

**2-8 精确除法**：

```cpp
std::cout << a / b << ".";
long long r = a % b;
for (int i = 0; i < 10; ++i) {
    r *= 10;
    std::cout << r / b;
    r %= b;
}
```

坑：`a`、`b` 是 `int` 时 `r * 10` 可能溢出，用 `long long`。

## C.4 第 3 章

**3-7 计算器**：用 `switch` 分发运算符，`do-while` 包住整个流程。

```cpp
switch (op) {
    case '+': result = a + b; break;
    case '-': result = a - b; break;
    case '*': result = a * b; break;
    case '/':
        if (b == 0) { std::cerr << "除数不能为 0\n"; continue; }
        result = a / b;
        break;
    default: std::cerr << "未知运算符\n"; continue;
}
```

坑：`continue` 在 `do-while` 里会跳到条件判断处，不是死循环，但容易看错。

**3-9 完数**：

```cpp
for (int n = 2; n <= 1000; ++n) {
    int sum = 1;
    for (int d = 2; d * d <= n; ++d) {
        if (n % d == 0) {
            sum += d;
            if (d != n / d) sum += n / d;
        }
    }
    if (n > 1 && sum == n) { /* 输出 */ }
}
```

坑：`1` 不是完数（它的真因子和为 0）；`d * d <= n` 避免重复计因子。

**3-11 打印日历**：分三步——算该月 1 号是周几（用蔡勒公式或从 1900-01-01 累加）、算该月天数、按 7 列输出并对齐。

```cpp
int daysInMonth(int y, int m) {
    static const int d[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (m == 2 && isLeap(y)) return 29;
    return d[m - 1];
}
```

## C.5 第 4 章

**4-4 幂函数**：

```cpp
double power(double base, int exp) {
    bool neg = exp < 0;
    if (neg) exp = -exp;
    double r = 1;
    while (exp--) r *= base;
    return neg ? 1.0 / r : r;
}
```

坑：`exp = INT_MIN` 时 `-exp` 溢出。生产代码要特判。

**4-9 成绩统计读文件**：用 `std::ifstream`，`while (in >> v)` 读整数；如果每行一个，用 `getline` + `stoi`。

**4-11 全排列**：回溯模板：

```cpp
void permute(std::string& s, int k, std::vector<std::string>& out) {
    if (k == static_cast<int>(s.size())) { out.push_back(s); return; }
    for (int i = k; i < static_cast<int>(s.size()); ++i) {
        std::swap(s[k], s[i]);
        permute(s, k + 1, out);
        std::swap(s[k], s[i]);        // 回溯：恢复现场
    }
}
```

要字典序输出，先 `std::sort(s.begin(), s.end())`。**别忘了恢复现场**，否则结果错乱。

## C.6 第 5 章

**5-5 去重保序**：

```cpp
std::vector<int> out;
for (int x : in) {
    if (std::find(out.begin(), out.end(), x) == out.end()) out.push_back(x);
}
```

O(n²)，数据量小时够用。要 O(n) 且保序，用 `unordered_set` 记录"已见"。

**5-8 大数加法**：

```cpp
std::string addBig(const std::string& a, const std::string& b) {
    std::string r;
    int i = a.size() - 1, j = b.size() - 1, carry = 0;
    while (i >= 0 || j >= 0 || carry) {
        int s = carry;
        if (i >= 0) s += a[i--] - '0';
        if (j >= 0) s += b[j--] - '0';
        r.push_back(static_cast<char>('0' + s % 10));
        carry = s / 10;
    }
    std::reverse(r.begin(), r.end());
    return r;
}
```

坑：`a.size() - 1` 在空串时是 `SIZE_MAX`，要用 `int` 存下标。

**5-9 变位词**：统计每个字母出现次数，两个数组比较即可 O(n)。或用排序后比较（O(n log n)，但代码短）。

**5-11 最长回文**：中心扩展，注意奇数长度和偶数长度两种中心。

```cpp
int expand(const std::string& s, int l, int r) {
    while (l >= 0 && r < (int)s.size() && s[l] == s[r]) { --l; ++r; }
    return r - l - 1;
}
```

## C.7 第 6 章

**6-5 找最大元素指针**：

```cpp
int* findMax(int* first, int* last) {
    if (first == last) return last;
    int* best = first;
    for (int* p = first + 1; p != last; ++p)
        if (*p > *best) best = p;
    return best;
}
```

坑：空区间必须返回 `last`，调用方要判断。

**6-9 返回局部数组**：两处错误——`int arr[100]` 是局部数组，函数返回后销毁；`n` 可能大于 100 导致越界。修法：`new int[n]` 并让调用方 `delete[]`，或返回 `std::vector<int>`（推荐）。

**6-10 单链表反转**：

```cpp
Node* reverse(Node* head) {
    Node* prev = nullptr;
    while (head) {
        Node* next = head->next;
        head->next = prev;
        prev = head;
        head = next;
    }
    return prev;
}
```

三个指针的走位要画图，光看代码容易晕。

## C.8 第 7 章

**7-9 用 `unique_ptr` 实现 BST 删除**：删除有两个孩子的节点时，用右子树最小节点替换：

```cpp
std::unique_ptr<Node> remove(std::unique_ptr<Node> node, int v) {
    if (!node) return nullptr;
    if (v < node->value)      node->left  = remove(std::move(node->left), v);
    else if (v > node->value) node->right = remove(std::move(node->right), v);
    else {
        if (!node->left)  return std::move(node->right);
        if (!node->right) return std::move(node->left);
        Node* minRight = node->right.get();
        while (minRight->left) minRight = minRight->left.get();
        node->value = minRight->value;
        node->right = remove(std::move(node->right), minRight->value);
    }
    return node;
}
```

这是"用 `unique_ptr` 写递归数据结构"的标准范式：**参数按值收 `unique_ptr`，返回 `unique_ptr`**，所有权在递归中自然转移。

## C.9 第 8 章

**8-5 Stack 抛异常**：

```cpp
int pop() {
    if (data_.empty()) throw std::out_of_range("栈为空");
    int v = data_.back();
    data_.pop_back();
    return v;
}
```

坑：先 `pop_back` 再取 `back()` 就取不到了；抛异常前不能改变状态（强保证）。

**8-9 手写 String**：核心是**五个特殊成员函数**。最容易错的三处：

1. 拷贝赋值要处理**自赋值**：`if (this == &other) return *this;`
2. 移动构造要把源**置空**，否则析构时双重释放；
3. `operator+` 要正确分配 `len1 + len2 + 1` 字节。

用 ASan 跑一遍，泄漏和越界都会被抓出来。

## C.10 第 9 章

**9-9 插件系统**：接口 + 容器 + 工厂。

```cpp
class PluginManager {
public:
    void add(std::unique_ptr<IPlugin> p) { plugins_.push_back(std::move(p)); }
    void runAll() {
        for (auto& p : plugins_) {
            std::cout << "运行 " << p->name() << "\n";
            p->execute();
        }
    }
private:
    std::vector<std::unique_ptr<IPlugin>> plugins_;
};
```

真插件用 `dlopen` / `LoadLibrary` 加载 `.so`/`.dll`，靠 C 接口（`extern "C"`）避免 ABI 问题。**C++ 类跨编译器边界不安全**，因为 vtable 布局、名字修饰都可能不同。

**9-10 虚函数 vs `std::function`**：虚函数每次调用一次间接跳转；`std::function` 多一层类型擦除（可能堆分配）。测 100 万次排序，差距通常在 10%~30%，取决于能否内联。

## C.11 第 10 章

**10-3 Fraction 补 `operator++`**：

```cpp
Fraction& operator++() { return *this += Fraction(1, 1); }
Fraction operator++(int) { Fraction old = *this; ++*this; return old; }
```

坑：后置返回**旧值**，前置返回**引用**。

**10-8 BigInt**：用 `std::vector<int>` 存十进制位（低位在前），乘法用双重循环 + 进位。注意处理前导零。

**10-9 单位系统**：

```cpp
template <typename Tag>
struct Quantity {
    double value;
    explicit Quantity(double v) : value(v) {}
};

using Meter = Quantity<struct MeterTag>;
using Second = Quantity<struct SecondTag>;

Meter operator/(Meter m, Second s) { return Meter{m.value / s.value}; }
```

编译期就能拦住 `Meter + Second`，零运行时开销。这就是"零开销抽象"。

## C.12 第 11 章

**11-9 编译期排序**：用模板元编程的插入排序：

```cpp
template <int... Ns> struct Sort;

template <> struct Sort<> { using type = std::integer_sequence<int>; };

template <int H, int... T> struct Sort<H, T...> {
    // 把 H 插入到 Sort<T...> 的结果里
};
```

实现起来很绕，目的是理解"模板是图灵完备的"。实际项目里用 `constexpr` 函数排序更简单：

```cpp
constexpr auto sorted = []{
    std::array<int, 5> a{3, 1, 4, 1, 5};
    // C++20 起 constexpr 里可以用 std::sort
    return a;
}();
```

## C.13 第 12 章

**12-5 LRU**：核心是 `list` + `unordered_map<key, iterator>`，`get` 命中时 `splice` 到头部。注意 `splice` 不使迭代器失效，这是能工作的前提。

**12-9 滑动窗口最大值**：

```cpp
std::vector<int> maxSlidingWindow(const std::vector<int>& nums, int k) {
    std::deque<int> dq;          // 存下标，对应值递减
    std::vector<int> out;
    for (int i = 0; i < (int)nums.size(); ++i) {
        while (!dq.empty() && dq.front() <= i - k) dq.pop_front();   // 移出窗口
        while (!dq.empty() && nums[dq.back()] <= nums[i]) dq.pop_back(); // 保持递减
        dq.push_back(i);
        if (i >= k - 1) out.push_back(nums[dq.front()]);
    }
    return out;
}
```

## C.14 第 13 章

**13-5 方差**：

```cpp
double mean = std::accumulate(v.begin(), v.end(), 0.0) / v.size();
double var = std::accumulate(v.begin(), v.end(), 0.0,
    [mean](double acc, double x) { return acc + (x - mean) * (x - mean); }) / v.size();
```

坑：初值写 `0.0`；两遍遍历（先均值再方差），不要试图一遍算完（数值不稳定）。

**13-10 ranges 版**：

```cpp
auto words = text
    | std::views::split(' ')
    | std::views::transform([](auto r) { return std::string(r.begin(), r.end()); })
    | std::views::filter([](const std::string& w) { return w.size() >= 4; })
    | std::views::transform([](std::string w) {
          std::ranges::transform(w, w.begin(), ::tolower); return w; });
```

去重需要 `std::set`，ranges 里没有现成的 `unique` 视图（C++23 的 `views::chunk_by` 可以近拟）。

## C.15 第 14 章

**14-8 强异常保证**：

```cpp
void setData(std::vector<int> newData) {   // 按值：先拷贝，失败不影响 *this
    data_ = std::move(newData);             // 移动赋值，不抛
}
```

**这就是"拷贝并交换"的简化版**。关键在参数按值传——拷贝发生在进入函数之前，失败时 `this` 还没动过。

**14-9 retry**：

```cpp
template <typename F>
auto retry(int times, F f) -> decltype(f()) {
    for (int i = 0; ; ++i) {
        try { return f(); }
        catch (...) { if (i + 1 >= times) throw; }
    }
}
```

坑：返回 `void` 时 `return f();` 合法（`return void表达式` 是允许的），所以模板能同时支持两种情况。

## C.16 第 15 章

**15-5 文件复制**：

```cpp
std::ifstream in(src, std::ios::binary);
std::ofstream out(dst, std::ios::binary);
std::vector<char> buf(64 * 1024);
while (in.read(buf.data(), buf.size()) || in.gcount() > 0) {
    out.write(buf.data(), in.gcount());
}
```

坑：`read` 读到文件尾时 `gcount()` 可能小于缓冲区大小，必须按实际读到的字节写。

**15-9 保序配置**：用 `std::vector<std::pair<std::string, std::string>>` 而不是 `map`，同时用 `unordered_map` 做索引加速查找。

## C.17 第 16 章

**16-5 空指针崩溃**：Debug 版能看到 `this=0x0`；Release 版可能直接跳到奇怪的地方（因为编译器假设不会为空）。**这就是"UB 让 bug 表现变形"的典型例子。**

**16-8 reserve 对比**：不 `reserve` 时 100 万次 `push_back` 大约有 20 次扩容，每次搬移全部元素，总搬移量约 200 万次；`reserve` 后一次分配，零搬移。实测通常快 1.5~3 倍。

## C.18 第 17 章

**17-8 罗马数字 TDD**：先写 `toRoman(1) == "I"`，跑红；实现；再写 `toRoman(4) == "IV"`，跑红（因为简单实现会给出 `IIII`）；改实现。**这个过程中的"红"就是 TDD 的价值**——它逼你先想清 4 和 9 的特殊规则。

## C.19 第 19 章

**19-8 线程池**：

```cpp
class ThreadPool {
public:
    explicit ThreadPool(std::size_t n) {
        for (std::size_t i = 0; i < n; ++i) {
            workers_.emplace_back([this] {
                while (true) {
                    std::function<void()> task;
                    {
                        std::unique_lock lock(mtx_);
                        cv_.wait(lock, [this] { return stop_ || !tasks_.empty(); });
                        if (stop_ && tasks_.empty()) return;
                        task = std::move(tasks_.front());
                        tasks_.pop();
                    }
                    task();
                }
            });
        }
    }

    template <typename F>
    auto submit(F f) -> std::future<decltype(f())> {
        using R = decltype(f());
        auto p = std::make_shared<std::packaged_task<R()>>(std::move(f));
        auto fut = p->get_future();
        {
            std::lock_guard lock(mtx_);
            tasks_.emplace([p] { (*p)(); });
        }
        cv_.notify_one();
        return fut;
    }

    ~ThreadPool() {
        {
            std::lock_guard lock(mtx_);
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& w : workers_) w.join();
    }

private:
    std::vector<std::thread> workers_;
    std::queue<std::function<void()>> tasks_;
    std::mutex mtx_;
    std::condition_variable cv_;
    bool stop_ = false;
};
```

三个关键点：任务用 `std::function` 擦除类型；用 `packaged_task` 把返回值接到 `future`；析构时先设 `stop_` 再 `notify_all`，让所有 worker 退出。

**用 TSan 跑一遍**，能发现漏锁的地方。
