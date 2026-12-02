# 第 12 章　STL 容器与迭代器

## 学习目标

学完本章，你应当能够：

1. 说出 STL 六大组件的分工（容器、算法、迭代器、函数对象、适配器、分配器）；
2. 在 `vector`、`deque`、`list`、`array`、`map`、`set`、`unordered_map`、`unordered_set` 之间做出正确选择，并说出复杂度；
3. 用迭代器遍历容器、配合算法使用，说清五类迭代器的能力差异；
4. 准确判断"什么操作会让迭代器失效"，避免 UB；
5. 用 `map` / `unordered_map` 解决实际问题（词频、索引、缓存）；
6. 用容器适配器（`stack`、`queue`、`priority_queue`）表达数据结构语义。

## 12.1 STL 是什么

STL（Standard Template Library）是 C++ 标准库的核心，由六个部分组成：

| 组件 | 作用 | 例子 |
|---|---|---|
| **容器**（container） | 存数据的结构 | `vector`、`map`、`list` |
| **算法**（algorithm） | 对区间做操作 | `sort`、`find`、`transform` |
| **迭代器**（iterator） | 连接容器与算法的"指针" | `v.begin()`、`++it` |
| **函数对象**（functor） | 可调用对象 | `std::less`、lambda |
| **适配器**（adapter） | 改变接口 | `stack`、`queue`、`reverse_iterator` |
| **分配器**（allocator） | 管理内存 | `std::allocator`（几乎不用自己写） |

**核心设计思想：容器和算法通过迭代器解耦。**

`std::sort` 不知道自己在排 `vector` 还是 `deque`，它只要求"给我一对随机访问迭代器"。这就是为什么 100 多个算法 × 10 多个容器，只需要 100 多个算法，而不是 1000 多个组合。

## 12.2 序列容器

序列容器按**位置**组织元素，保持插入顺序。

### vector：动态数组（默认选择）

```cpp
#include <vector>

std::vector<int> v{1, 2, 3};
v.push_back(4);              // 末尾追加，均摊 O(1)
v.pop_back();                // 删除末尾，O(1)
v[0];                        // O(1)，不检查越界
v.at(0);                     // O(1)，越界抛异常
v.insert(v.begin() + 1, 9);  // 中间插入，O(n)
v.erase(v.begin());          // 删除，O(n)
v.size(); v.empty(); v.clear();
v.reserve(100);              // 预分配容量
v.shrink_to_fit();           // 请求收缩容量
```

**内存布局**：连续。所以：

- 随机访问 O(1)；
- 遍历极快（缓存友好）；
- 中间插入/删除要移动后续元素，O(n)；
- 扩容时所有元素搬移，**所有指针/引用/迭代器失效**。

**这是 90% 场景该用的容器。** 除非有明确理由，否则选 `vector`。

### deque：双端队列

```cpp
#include <deque>
std::deque<int> d{1, 2, 3};
d.push_front(0);        // 头部插入，O(1)
d.push_back(4);         // 尾部插入，O(1)
d[2];                   // 随机访问，O(1)
```

内部是"分段连续"的数组，所以：

- 两端插入删除 O(1)；
- 随机访问 O(1)（略慢于 `vector`，多一次间接寻址）；
- 中间插入 O(n)；
- 不保证整体连续（不能传给要 `T*` 的 C 接口）。

**用途**：需要在头部频繁插入的场景（比如滑动窗口、任务队列）。

### list：双向链表

```cpp
#include <list>
std::list<int> l{1, 2, 3};
l.push_front(0);
l.push_back(4);
auto it = l.begin();
++it;
l.insert(it, 99);       // 在 it 前插入，O(1)
l.erase(it);            // 删除，O(1)
l.splice(l.end(), other);   // 拼接另一个链表，O(1)
l.sort();               // 成员函数版排序（不能用 std::sort）
```

**优势**：任意位置插入删除 O(1)（前提是已经拿到迭代器）。
**劣势**：不支持随机访问（`l[2]` 不行），遍历慢（节点分散，缓存不友好），每个节点多两个指针的内存开销。

**在现代 CPU 上，`list` 往往比 `vector` 慢**——即使算法复杂度看起来更优，因为缓存未命中的代价远大于移动几个元素。**除非你在做大量中间插入删除且元素很大，否则别用 `list`。**

### forward_list：单向链表

```cpp
#include <forward_list>
std::forward_list<int> fl{1, 2, 3};
fl.push_front(0);         // 只有头插
fl.insert_after(fl.begin(), 99);
```

比 `list` 省一个指针，但只能单向遍历。用得很少。

### array：固定大小数组

```cpp
#include <array>
std::array<int, 5> a{1, 2, 3, 4, 5};
a.size();          // 5，编译期常量
a[0]; a.at(0); a.front(); a.back();
a.fill(0);
```

零开销封装，`sizeof` 和裸数组一样。**能用 `array` 就别用裸数组。**

## 12.3 关联容器

关联容器按**键**组织元素，自动排序（有序容器）或哈希（无序容器）。

### map：有序键值对

```cpp
#include <map>

std::map<std::string, int> age;
age["Tom"] = 20;              // 插入或修改，O(log n)
age["Jerry"] = 18;
age.at("Tom");                // 20，不存在抛异常
age.count("Tom");             // 1 或 0
age.find("Tom");              // 返回迭代器，找不到返回 end()

for (const auto& [name, a] : age) {
    std::cout << name << ": " << a << "\n";     // 按 key 字典序输出
}
```

**底层是红黑树**，所有操作 O(log n)，**迭代顺序按 key 升序**。

**`operator[]` 的陷阱**：如果 key 不存在，它会**插入一个默认值**！

```cpp
std::map<std::string, int> m;
int x = m["unknown"];         // m 里多了一个 {"unknown", 0}
std::cout << m.size();        // 1，不是 0
```

只想查询不想插入，用 `find` 或 `contains`（C++20）：

```cpp
if (auto it = m.find("key"); it != m.end()) {
    std::cout << it->second;
}

if (m.contains("key")) { }    // C++20
```

### set：有序集合

```cpp
#include <set>
std::set<int> s{3, 1, 4, 1, 5};    // 自动去重 + 排序
// s 的内容：{1, 3, 4, 5}
s.insert(2);
s.erase(3);
s.count(1);                        // 1 或 0
if (s.contains(4)) { }             // C++20
```

`set` 就是"只有 key 没有 value 的 map"。常用于去重、判断存在、维护有序集合。

### multimap / multiset：允许重复键

```cpp
std::multimap<std::string, int> m;
m.insert({"a", 1});
m.insert({"a", 2});       // 允许重复 key
m.equal_range("a");       // 返回 [first, last) 区间，遍历所有 "a"
```

**注意**：`multimap` / `multiset` **没有 `operator[]`**（一个 key 对应多个值，没法返回单个）。

### unordered_map / unordered_set：哈希表

```cpp
#include <unordered_map>

std::unordered_map<std::string, int> freq;
freq["apple"]++;                    // 平均 O(1)
freq.contains("apple");             // C++20
freq.reserve(1000);                 // 预分配桶，避免 rehash
```

**底层是哈希表**，平均 O(1)，最坏 O(n)（所有元素冲突）。**迭代顺序不确定**。

**选型：需要有序遍历用 `map`，只做查找用 `unordered_map`。** 后者通常快 2~5 倍。

自定义类型作 key 需要提供哈希函数：

```cpp
struct Point { int x, y; bool operator==(const Point&) const = default; };

struct PointHash {
    std::size_t operator()(const Point& p) const {
        return std::hash<int>{}(p.x) ^ (std::hash<int>{}(p.y) << 1);
    }
};

std::unordered_map<Point, std::string, PointHash> m;
```

`std::map` 只需要 `operator<`，`unordered_map` 需要 `operator==` + 哈希函数。**这是选择时的重要考量**。

## 12.4 容器适配器

适配器不是新容器，而是**给已有容器换一个接口**。

### stack：后进先出

```cpp
#include <stack>
std::stack<int> st;
st.push(1);
st.push(2);
st.top();       // 2
st.pop();       // 删除栈顶（无返回值！）
st.empty(); st.size();
```

**注意 `pop()` 返回 `void`**，要取栈顶得先 `top()` 再 `pop()`。这是为了异常安全（如果返回值拷贝抛异常，元素已经弹出就丢了）。

默认底层容器是 `deque`，可以指定：`std::stack<int, std::vector<int>>`。

### queue：先进先出

```cpp
#include <queue>
std::queue<int> q;
q.push(1);
q.push(2);
q.front();      // 1
q.back();       // 2
q.pop();        // 删除队首
```

### priority_queue：优先队列（堆）

```cpp
#include <queue>
std::priority_queue<int> pq;        // 默认大顶堆
pq.push(3); pq.push(1); pq.push(4);
pq.top();                            // 4
pq.pop();
pq.top();                            // 3

// 小顶堆
std::priority_queue<int, std::vector<int>, std::greater<int>> minHeap;
```

底层是 `vector` + 堆算法，`push`/`pop` O(log n)，`top` O(1)。

**典型用途**：Top-K 问题、Dijkstra 最短路、任务调度。

```cpp
// 求最大的 3 个数：维护一个大小为 3 的小顶堆
std::priority_queue<int, std::vector<int>, std::greater<int>> top3;
for (int x : data) {
    top3.push(x);
    if (top3.size() > 3) top3.pop();      // 弹出最小的
}
```

## 12.5 选型表

| 需求 | 容器 | 关键复杂度 |
|---|---|---|
| 默认，随机访问，末尾增删 | `vector` | 末尾 O(1)，中间 O(n) |
| 固定大小 | `array` | 全部 O(1) |
| 两端增删 | `deque` | 两端 O(1) |
| 频繁中间插入删除 | `list` | 已知位置 O(1)，查找 O(n) |
| 有序键值，范围查询 | `map` | O(log n) |
| 有序去重集合 | `set` | O(log n) |
| 快速查找，不关心顺序 | `unordered_map` | 平均 O(1) |
| 快速去重 | `unordered_set` | 平均 O(1) |
| 后进先出 | `stack` | O(1) |
| 先进先出 | `queue` | O(1) |
| 每次取最大/最小 | `priority_queue` | O(log n) |

**一个实用建议**：先写 `vector`，性能不够再换。过早选"最优容器"往往是错的，因为真实瓶颈常在别处。

## 12.6 迭代器

迭代器是**泛化的指针**，提供"遍历容器"的统一接口。

```cpp
std::vector<int> v{1, 2, 3, 4, 5};

for (auto it = v.begin(); it != v.end(); ++it) {
    std::cout << *it << " ";       // *it 取元素
}

auto it = v.begin();
*it;             // 第一个元素
++it;            // 下一个
it + 2;          // 随机访问（仅 vector/deque/array 支持）
it[2];           // 同上
```

**半开区间 `[begin, end)`**：`end()` 指向"最后一个元素的下一个位置"，**不能解引用**。好处是空区间就是 `begin == end`，不需要特判。

### 五类迭代器

| 类别 | 能力 | 例子 |
|---|---|---|
| 输入（input） | 只读、单向、单遍 | `istream_iterator` |
| 输出（output） | 只写、单向、单遍 | `ostream_iterator` |
| 前向（forward） | 读写、单向、多遍 | `forward_list`、`unordered_map` |
| 双向（bidirectional） | 读写、可后退 | `list`、`map`、`set` |
| 随机访问（random access） | 支持 `+n`、`[]`、比较大小 | `vector`、`deque`、`array` |

算法对迭代器有要求：`std::sort` 需要随机访问，所以 **`std::list` 不能用 `std::sort`**（它有成员 `sort()`）。

### 常用迭代器操作

```cpp
v.begin();  v.end();          // 正向
v.cbegin(); v.cend();         // const 版本（只读）
v.rbegin(); v.rend();         // 反向

std::vector<int> v{1, 2, 3, 4, 5};
for (auto rit = v.rbegin(); rit != v.rend(); ++rit)
    std::cout << *rit << " ";      // 5 4 3 2 1

// 用 std::next / std::prev / std::advance
auto it = v.begin();
std::advance(it, 3);               // 前进 3 步（对 list 是 O(n)）
auto it2 = std::next(v.begin(), 2); // 返回新迭代器，不修改原迭代器
auto it3 = std::prev(v.end());      // 最后一个元素
```

**`std::next` vs `std::advance`**：前者返回新迭代器（更安全），后者修改传入的迭代器。

## 12.7 迭代器失效：最危险的知识点

**容器修改后，之前拿到的迭代器、指针、引用可能失效，继续使用是 UB。**

### vector

| 操作 | 失效范围 |
|---|---|
| `push_back` / `emplace_back` | **未扩容**：只有 `end()` 失效；**扩容**：全部失效 |
| `insert` / `erase` | 插入/删除点之后的所有迭代器 |
| `reserve` / `shrink_to_fit` | 全部失效（可能重新分配） |
| `clear` | 全部失效 |

```cpp
std::vector<int> v{1, 2, 3};
int& ref = v[0];
v.push_back(4);          // 可能扩容，ref 悬空
ref = 99;                // UB
```

### 遍历时删除元素的正确写法

```cpp
// 错误：erase 后 it 失效，++it 是 UB
for (auto it = v.begin(); it != v.end(); ++it) {
    if (*it % 2 == 0) v.erase(it);
}

// 正确：用 erase 的返回值
for (auto it = v.begin(); it != v.end(); ) {
    if (*it % 2 == 0) it = v.erase(it);      // erase 返回下一个有效迭代器
    else ++it;
}
```

C++20 更简单：

```cpp
std::erase_if(v, [](int x) { return x % 2 == 0; });
```

### map / set

| 操作 | 失效范围 |
|---|---|
| `insert` | 不失效（红黑树节点不移动） |
| `erase` | 只有被删元素的迭代器失效 |
| `operator[]` | 可能插入新节点，但已有迭代器不失效 |

```cpp
std::map<int, int> m{{1, 1}, {2, 2}, {3, 3}};
for (auto it = m.begin(); it != m.end(); ) {
    if (it->second % 2 == 0) it = m.erase(it);
    else ++it;
}
```

### list

`insert` / `erase` 只影响被操作的元素，其他迭代器**都不失效**。这是 `list` 相对 `vector` 的真正优势。

## 12.8 典型示例

### 示例一：词频统计（两种写法对比）

```cpp
#include <algorithm>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

int main() {
    std::string text = "the quick brown fox jumps over the lazy dog the fox";

    // ① 用 map：结果按字典序输出
    std::map<std::string, int> ordered;
    std::istringstream iss(text);
    std::string w;
    while (iss >> w) ++ordered[w];

    for (const auto& [word, n] : ordered)
        std::cout << word << " " << n << "\n";

    // ② 用 unordered_map + vector 排序：按频率降序
    std::unordered_map<std::string, int> freq;
    std::istringstream iss2(text);
    while (iss2 >> w) ++freq[w];

    std::vector<std::pair<std::string, int>> items(freq.begin(), freq.end());
    std::sort(items.begin(), items.end(),
              [](const auto& a, const auto& b) {
                  return a.second != b.second ? a.second > b.second
                                              : a.first < b.first;
              });

    std::cout << "--- 按频率 ---\n";
    for (const auto& [word, n] : items)
        std::cout << word << " " << n << "\n";
}
```

**两个要点**：

1. 需要"按 key 有序"用 `map`；需要"按 value 排序"只能**先把 map 转成 vector 再排**（`map` 本身不能按 value 排序）。
2. `std::istringstream` 把字符串当输入流用，自动按空白分词——比手写 `split` 简洁。

### 示例二：LRU 缓存（list + unordered_map 的经典组合）

```cpp
#include <list>
#include <optional>
#include <unordered_map>

class LRUCache {
public:
    explicit LRUCache(std::size_t capacity) : cap_(capacity) {}

    std::optional<int> get(int key) {
        auto it = index_.find(key);
        if (it == index_.end()) return std::nullopt;
        // 命中：移到链表头部（最近使用）
        items_.splice(items_.begin(), items_, it->second);
        return it->second->second;
    }

    void put(int key, int value) {
        auto it = index_.find(key);
        if (it != index_.end()) {
            it->second->second = value;
            items_.splice(items_.begin(), items_, it->second);
            return;
        }
        if (items_.size() >= cap_) {
            int oldKey = items_.back().first;
            items_.pop_back();
            index_.erase(oldKey);
        }
        items_.emplace_front(key, value);
        index_[key] = items_.begin();
    }

private:
    std::size_t cap_;
    std::list<std::pair<int, int>> items_;                             // 头部最近使用
    std::unordered_map<int, std::list<std::pair<int,int>>::iterator> index_;
};
```

**为什么用 `list` 而不是 `vector`**：需要在任意位置 O(1) 删除（淘汰尾部），且 `splice` 能把节点移到头部而不动其他节点——这正是 `list` 的强项。这是少数"必须用 `list`"的场景。

`index_` 存的是**指向链表节点的迭代器**，所以能 O(1) 定位。这也说明：**`list` 的迭代器在插入/删除其他元素时不失效**，才能这么用。

### 示例三：用 map 建索引

```cpp
#include <map>
#include <string>
#include <vector>

// 按首字母分组
std::map<char, std::vector<std::string>> groupByFirstLetter(
        const std::vector<std::string>& words) {
    std::map<char, std::vector<std::string>> groups;
    for (const auto& w : words) {
        if (!w.empty()) groups[w[0]].push_back(w);
    }
    return groups;
}
```

`map<char, vector<string>>` 是很常用的"分组索引"结构。`groups[c]` 会在不存在时自动创建空 `vector`，这正是 `operator[]` 的合理用法。

## 12.9 常见错误清单

| 现象 | 原因 | 修法 |
|---|---|---|
| 遍历时删除崩溃 | 迭代器失效 | 用 `erase` 返回值或 `erase_if` |
| `map["key"]` 后 size 变大 | `operator[]` 会插入 | 用 `find` / `contains` |
| `std::sort(list)` 编译失败 | `list` 迭代器非随机访问 | 用 `l.sort()` |
| 哈希表遍历顺序每次不同 | `unordered_*` 无序 | 需要顺序就用 `map` |
| 大量 `push_back` 很慢 | 反复扩容 | `reserve` |
| 自定义类型做 map key 报错 | 缺 `operator<` | 提供 `operator<` 或传比较器 |
| 自定义类型做 unordered key 报错 | 缺哈希函数 | 提供 `std::hash` 特化或自定义 |
| `stack.pop()` 拿不到值 | `pop` 返回 `void` | 先 `top()` 再 `pop()` |
| `vector<bool>` 行为怪异 | 位压缩特化 | 用 `vector<char>` 或 `bitset` |

**关于 `std::vector<bool>`**：它是标准库唯一做了位压缩的特化，`operator[]` 返回的是代理对象而不是 `bool&`，导致 `auto&` 拿不到引用、不能取地址。**需要布尔数组时用 `std::vector<char>` 或 `std::bitset`。**

## 12.10 练习题

★ 12-1　用 `vector` 存 10 个整数，用三种方式遍历（下标、迭代器、范围 for），输出结果。

★ 12-2　用 `map` 统计一段文本中每个字符出现的次数，按字符顺序输出。

★ 12-3　用 `set` 对一组随机数去重并排序输出。

★★ 12-4　用 `unordered_map` 实现"两数之和"：给定数组和目标值，找出和为目标的**下标对**，要求 O(n)。

★★ 12-5　实现 12.8 节的 `LRUCache`，写测试验证：容量 2 时，`put(1,1), put(2,2), get(1), put(3,3)` 后 `get(2)` 返回空。

★★ 12-6　用 `priority_queue` 求一个数组中第 k 大的元素，要求 O(n log k)。

★★ 12-7　用 `map<string, vector<int>>` 建立"单词 → 行号列表"的倒排索引，输入若干行文本，输出每个单词出现在哪些行。

★★ 12-8　下面代码有什么问题？改正它。

```cpp
std::vector<int> v{1, 2, 3, 4, 5};
for (auto it = v.begin(); it != v.end(); ++it) {
    if (*it % 2 == 0) v.erase(it);
}
```

★★ 12-9　用 `deque` 实现一个"滑动窗口最大值"：给定数组和窗口大小 k，输出每个窗口的最大值。要求用单调队列做到 O(n)（提示：`deque` 存下标，保持递减）。

★★★ 12-10　用 `vector` + `unordered_map` 实现一个简单的**图**（邻接表），支持添加边、BFS、DFS、求最短路径（无权图）。节点用 `std::string` 标识。

★★★ 12-11　实现一个"排行榜"：支持插入分数、查询前 N 名、查询某分数的排名。要求插入 O(log n)，查询前 N 名 O(N)。用 `map<int, set<string>>` 或 `multiset` 实现，并讨论两种方案的取舍。

## 12.11 阶段小结

- STL 通过**迭代器**把容器和算法解耦：算法只依赖迭代器能力，不依赖具体容器。
- **默认用 `vector`**：连续内存、缓存友好、随机访问 O(1)。`list` 在多数场景反而更慢。
- 有序用 `map`/`set`（红黑树，O(log n)，可范围查询），只查找用 `unordered_*`（哈希，平均 O(1)）。
- **`map::operator[]` 会插入**，只查不改用 `find` / `contains`。
- 适配器 `stack`/`queue`/`priority_queue` 表达数据结构语义，`pop()` 不返回值。
- 迭代器分五类，`std::sort` 要求随机访问。
- **修改容器后旧迭代器可能失效**：`vector` 扩容全部失效，`map`/`list` 只失效被删元素。
- 遍历时删除用 `erase` 的返回值，或 C++20 的 `std::erase_if`。
- 需要按 value 排序时，把 map 转成 vector 再排。

### 本章在整体中的位置

```
第 11 章  模板与泛型编程
   ▼
第 12 章  STL 容器与迭代器 ── 数据结构的"现货供应"
   ▼
第 13 章  STL 算法与 lambda ── 用现成算法代替手写循环
```

有了容器，你还得手写 `for` 循环来查找、排序、统计。下一章讲 STL 算法和 lambda：`std::sort`、`std::find_if`、`std::transform`、`std::accumulate`，配合匿名函数，能把十几行循环压成一行表达式。这是现代 C++ 最提升生产力的部分，也是"写得像 C++ 而不是像 C"的分水岭。
