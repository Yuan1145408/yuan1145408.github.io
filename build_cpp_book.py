#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 cpp-tutorial/*.md 编译成单页 HTML 书 cpp-book.html"""
import html
import re
import pathlib

ROOT = pathlib.Path(__file__).parent
SRC = ROOT / "cpp-tutorial"
OUT = ROOT / "cpp-book.html"


def esc(t: str) -> str:
    return html.escape(t, quote=False)


def inline(text: str) -> str:
    """处理行内标记：代码、粗体、斜体、链接。"""
    stash = []

    def keep(s: str) -> str:
        stash.append(s)
        return f"\x00{len(stash) - 1}\x00"

    # 行内代码优先，内容原样保留
    text = re.sub(r"`([^`]+)`", lambda m: keep(f"<code>{esc(m.group(1))}</code>"), text)
    text = esc(text)
    # 链接
    text = re.sub(
        r"\[([^\]]+)\]\(([^)]+)\)",
        lambda m: f'<a href="{m.group(2)}">{m.group(1)}</a>',
        text,
    )
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", text)
    # 还原行内代码
    for i, s in enumerate(stash):
        text = text.replace(f"\x00{i}\x00", s)
    return text


def split_row(line: str):
    """按未转义的 | 切分表格行。"""
    cells, cur, i = [], "", 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line) and line[i + 1] == "|":
            cur += "|"
            i += 2
            continue
        if ch == "|":
            cells.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    cells.append(cur)
    if cells and cells[0].strip() == "":
        cells.pop(0)
    if cells and cells[-1].strip() == "":
        cells.pop()
    return [c.strip() for c in cells]


def md_to_html(md: str, prefix: str = ""):
    lines = md.split("\n")
    out, i = [], 0
    headings = []  # (level, id, text)
    first_h1 = None

    def slug(text, level, idx):
        return f"h{idx}"

    hidx = 0
    while i < len(lines):
        line = lines[i]

        # 代码块
        if line.startswith("```"):
            lang = line[3:].strip()
            i += 1
            buf = []
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            cls = f' class="language-{lang}"' if lang else ""
            out.append(f"<pre><code{cls}>{esc(chr(10).join(buf))}</code></pre>")
            continue

        # 空行
        if not line.strip():
            i += 1
            continue

        # 分隔线
        if re.fullmatch(r"-{3,}", line.strip()):
            out.append("<hr>")
            i += 1
            continue

        # 标题
        m = re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            level = len(m.group(1))
            text = m.group(2).strip()
            hidx += 1
            sid = f"{prefix}s{hidx}"
            plain = re.sub(r"[`*]", "", text)
            if level == 1 and first_h1 is None:
                first_h1 = plain
            headings.append((level, sid, plain))
            out.append(f'<h{level} id="{sid}">{inline(text)}</h{level}>')
            i += 1
            continue

        # 表格
        if line.strip().startswith("|") and i + 1 < len(lines) and re.match(
            r"^\s*\|[\s:\-|]+\|\s*$", lines[i + 1]
        ):
            header = split_row(line.strip())
            i += 2
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(split_row(lines[i].strip()))
                i += 1
            th = "".join(f"<th>{inline(c)}</th>" for c in header)
            body = ""
            for r in rows:
                body += "<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>"
            out.append(f"<table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>")
            continue

        # 引用
        if line.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].startswith(">"):
                buf.append(lines[i][1:].strip())
                i += 1
            out.append(f"<blockquote>{inline(' '.join(buf))}</blockquote>")
            continue

        # 列表
        if re.match(r"^\s*([-*]|\d+\.)\s+", line):
            ordered = bool(re.match(r"^\s*\d+\.\s+", line))
            tag = "ol" if ordered else "ul"
            items = []
            while i < len(lines) and re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                content = re.sub(r"^\s*([-*]|\d+\.)\s+", "", lines[i])
                # 续行
                i += 1
                while (
                    i < len(lines)
                    and lines[i].strip()
                    and not re.match(r"^\s*([-*]|\d+\.)\s+", lines[i])
                    and not lines[i].startswith(("#", "```", "|", ">"))
                ):
                    content += " " + lines[i].strip()
                    i += 1
                items.append(f"<li>{inline(content)}</li>")
            out.append(f"<{tag}>" + "".join(items) + f"</{tag}>")
            continue

        # 段落
        buf = [line.strip()]
        i += 1
        while (
            i < len(lines)
            and lines[i].strip()
            and not lines[i].startswith(("#", "```", "|", ">"))
            and not re.match(r"^\s*([-*]|\d+\.)\s+", lines[i])
            and not re.fullmatch(r"-{3,}", lines[i].strip())
        ):
            buf.append(lines[i].strip())
            i += 1
        out.append(f"<p>{inline(' '.join(buf))}</p>")

    return "\n".join(out), headings, first_h1


CSS = """
:root{
  --bg:#fbfbfa; --fg:#1f2328; --muted:#646b73; --line:#e3e5e8;
  --card:#ffffff; --accent:#0b6bcb; --accent-soft:#e8f1fb;
  --code-bg:#f5f6f8; --code-fg:#24292f; --table-head:#f3f4f6;
  --warn:#b45309;
}
@media (prefers-color-scheme: dark){
  :root{
    --bg:#14161a; --fg:#e6e8eb; --muted:#9aa3ad; --line:#2a2f36;
    --card:#1a1d22; --accent:#5aa9f5; --accent-soft:#1e2a38;
    --code-bg:#1e2228; --code-fg:#e6e8eb; --table-head:#22262c;
    --warn:#e3b341;
  }
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0; background:var(--bg); color:var(--fg); overflow-wrap:break-word;
  font:16px/1.85 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;
  -webkit-font-smoothing:antialiased;
}
#progress{position:fixed;top:0;left:0;height:3px;background:var(--accent);width:0;z-index:100;transition:width .1s linear}
#side{
  position:fixed;top:0;left:0;bottom:0;width:300px;overflow-y:auto;
  border-right:1px solid var(--line);background:var(--card);padding:18px 14px 60px;z-index:50;
}
#side h1{font-size:15px;margin:4px 6px 12px;letter-spacing:.02em}
#side h1 span{display:block;font-size:12px;font-weight:400;color:var(--muted);margin-top:4px}
#filter{
  width:100%;padding:7px 10px;margin-bottom:10px;border:1px solid var(--line);
  border-radius:8px;background:var(--bg);color:var(--fg);font-size:13px;outline:none;
}
#filter:focus{border-color:var(--accent)}
#toc{list-style:none;margin:0;padding:0;font-size:13.5px}
#toc li{margin:0}
#toc a{
  display:block;padding:5px 8px;border-radius:6px;color:var(--fg);
  text-decoration:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
}
#toc a.lv1{font-weight:600;margin-top:6px}
#toc a.lv2{padding:3px 8px 3px 18px;color:var(--muted);font-size:12.5px}
#toc a:hover{background:var(--accent-soft);color:var(--accent)}
#toc a.active{background:var(--accent-soft);color:var(--accent);font-weight:600}
#toc .sub{display:none;margin:2px 0 6px;border-left:1px solid var(--line);margin-left:10px}
#toc .grp.open .sub{display:block}
main{margin-left:300px;padding:0 0 120px}
.wrap{max-width:820px;margin:0 auto;padding:56px 32px 0}
.cover{border-bottom:1px solid var(--line);padding-bottom:40px;margin-bottom:10px}
.cover .kicker{color:var(--accent);font-size:13px;letter-spacing:.12em;text-transform:uppercase;font-weight:600}
.cover h1{font-size:40px;line-height:1.25;margin:14px 0 10px;letter-spacing:-.02em}
.cover p{color:var(--muted);font-size:15.5px;margin:0}
.cover .meta{margin-top:22px;display:flex;flex-wrap:wrap;gap:18px;font-size:13px;color:var(--muted)}
.cover .meta b{color:var(--fg);font-weight:600}
section.ch{border-bottom:1px solid var(--line);padding-bottom:40px}
h1{font-size:30px;line-height:1.3;margin:56px 0 8px;letter-spacing:-.01em}
h2{font-size:22px;margin:42px 0 10px;padding-top:6px}
h3{font-size:18px;margin:30px 0 8px}
h4{font-size:16px;margin:22px 0 6px;color:var(--muted)}
h1,h2,h3,h4{scroll-margin-top:24px}
p{margin:12px 0}
a{color:var(--accent)}
ul,ol{margin:12px 0;padding-left:24px}
li{margin:6px 0}
code{
  overflow-wrap:anywhere;
  font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;
  font-size:13.5px;background:var(--code-bg);padding:2px 5px;border-radius:4px;
  border:1px solid var(--line);
}
pre{
  background:var(--code-bg);border:1px solid var(--line);border-radius:10px;
  padding:16px 18px;overflow-x:auto;margin:18px 0;line-height:1.6;
}
pre code{background:none;border:none;padding:0;font-size:13px;color:var(--code-fg);white-space:pre;overflow-wrap:normal}
table{border-collapse:collapse;width:100%;margin:18px 0;font-size:14px;display:block;overflow-x:auto}
th,td{border:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}
th{background:var(--table-head);font-weight:600;white-space:nowrap}
tbody tr:nth-child(even){background:color-mix(in srgb,var(--code-bg) 55%,transparent)}
blockquote{
  margin:18px 0;padding:12px 18px;border-left:3px solid var(--accent);
  background:var(--accent-soft);border-radius:0 8px 8px 0;
}
blockquote p{margin:0}
hr{border:none;border-top:1px solid var(--line);margin:36px 0}
.chapnav{display:flex;justify-content:space-between;gap:14px;margin:44px 0 0;font-size:14px}
.chapnav a{
  flex:1;padding:12px 16px;border:1px solid var(--line);border-radius:10px;
  text-decoration:none;color:var(--fg);background:var(--card);
}
.chapnav a:hover{border-color:var(--accent);color:var(--accent)}
.chapnav .lbl{display:block;font-size:11.5px;color:var(--muted);margin-bottom:2px}
#menuBtn{
  display:none;position:fixed;left:14px;bottom:14px;z-index:60;
  width:44px;height:44px;border-radius:50%;border:1px solid var(--line);
  background:var(--card);color:var(--fg);font-size:18px;cursor:pointer;
  box-shadow:0 4px 16px rgba(0,0,0,.12);
}
@media (max-width:900px){
  #side{transform:translateX(-100%);transition:transform .25s ease;width:86%;max-width:320px}
  #side.open{transform:none}
  main{margin-left:0}
  .wrap{padding:28px 18px 0}
  .cover h1{font-size:28px}
  h1{font-size:24px}
  h2{font-size:19px}
  #menuBtn{display:block}
}
@media print{
  #side,#menuBtn,#progress{display:none}
  main{margin:0}
  pre{white-space:pre-wrap}
}
"""

JS = """
const bar=document.getElementById('progress');
addEventListener('scroll',()=>{
  const h=document.documentElement;
  const p=h.scrollTop/(h.scrollHeight-h.clientHeight||1);
  bar.style.width=(p*100).toFixed(1)+'%';
},{passive:true});

const groups=[...document.querySelectorAll('#toc .grp')];
const sections=[...document.querySelectorAll('section.ch')];
const links=[...document.querySelectorAll('#toc a')];

function sync(){
  let cur=null;
  for(const s of sections){
    if(s.getBoundingClientRect().top<120) cur=s; else break;
  }
  groups.forEach(g=>{
    const on=cur&&g.dataset.sec===cur.id;
    g.classList.toggle('open',!!on);
    g.querySelector('.lv1').classList.toggle('active',!!on);
  });
  if(!cur&&groups[0]) groups[0].classList.add('open');
}
let raf=0;
addEventListener('scroll',()=>{
  if(raf)return; raf=requestAnimationFrame(()=>{raf=0;sync();});
},{passive:true});
sync();

document.getElementById('filter').addEventListener('input',e=>{
  const q=e.target.value.trim().toLowerCase();
  groups.forEach(g=>{
    const hit=g.querySelector('.lv1').textContent.toLowerCase().includes(q);
    g.style.display=(hit||!q)?'':'none';
    g.querySelectorAll('.lv2').forEach(a=>{
      a.parentElement.style.display=(hit||a.textContent.toLowerCase().includes(q))?'':'none';
    });
    if(q) g.classList.add('open');
  });
});

const btn=document.getElementById('menuBtn'),side=document.getElementById('side');
btn.addEventListener('click',()=>side.classList.toggle('open'));
document.querySelectorAll('#toc a').forEach(a=>a.addEventListener('click',()=>side.classList.remove('open')));

addEventListener('keydown',e=>{
  if(e.target.tagName==='INPUT')return;
  if(e.key==='ArrowRight'||e.key==='j'){
    const n=document.querySelector('.chapnav a.next'); if(n) location.href=n.href;
  }
  if(e.key==='ArrowLeft'||e.key==='k'){
    const p=document.querySelector('.chapnav a.prev'); if(p) location.href=p.href;
  }
});
"""


def build():
    files = sorted(SRC.glob("*.md"))
    chapters = []
    toc = []
    for f in files:
        md = f.read_text(encoding="utf-8")
        body, heads, title = md_to_html(md, f.stem + "-")
        chapters.append((f.stem, title or f.stem, body, heads))
        # 章级目录：h1 + h2
        items = [h for h in heads if h[0] <= 2]
        toc.append((f.stem, title or f.stem, items))

    total_chars = sum(len(f.read_text(encoding="utf-8")) for f in files)

    parts = []
    for idx, (stem, title, body, heads) in enumerate(chapters):
        prev_a = next_a = ""
        if idx > 0:
            prev_a = (
                f'<a class="prev" href="#sec-{chapters[idx-1][0]}">'
                f'<span class="lbl">上一章</span>{esc(chapters[idx-1][1])}</a>'
            )
        if idx + 1 < len(chapters):
            next_a = (
                f'<a class="next" href="#sec-{chapters[idx+1][0]}">'
                f'<span class="lbl">下一章</span>{esc(chapters[idx+1][1])}</a>'
            )
        nav = f'<div class="chapnav">{prev_a}{next_a}</div>' if (prev_a or next_a) else ""
        parts.append(
            f'<section class="ch" id="sec-{stem}">{body}{nav}</section>'
        )

    toc_html = []
    for stem, title, items in toc:
        subs = "".join(
            f'<li><a class="lv2" href="#{sid}" data-id="{sid}">{esc(txt)}</a></li>'
            for lv, sid, txt in items
            if lv == 2
        )
        toc_html.append(
            f'<li class="grp" data-sec="sec-{stem}">'
            f'<a class="lv1" href="#sec-{stem}" data-id="sec-{stem}">{esc(title)}</a>'
            f'<ul class="sub">{subs}</ul></li>'
        )

    page = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>C++ 从入门到项目实战（完整教程）</title>
<meta name="description" content="面向零基础的 C++ 系统教程：环境、语法、内存、面向对象、模板、STL、异常、IO、构建调试、测试与六个综合项目。">
<style>{CSS}</style>
</head>
<body>
<div id="progress"></div>
<nav id="side">
  <h1>C++ 从入门到项目实战<span>零基础 · 20 章 + 5 附录</span></h1>
  <input id="filter" type="search" placeholder="筛选章节 / 小节…" aria-label="筛选目录">
  <ul id="toc">{''.join(toc_html)}</ul>
</nav>
<button id="menuBtn" aria-label="目录">☰</button>
<main>
  <div class="wrap">
    <div class="cover">
      <div class="kicker">Complete C++ Course</div>
      <h1>C++ 从入门到项目实战</h1>
      <p>一套写给零基础读者的完整教程：从第一行 <code>#include &lt;iostream&gt;</code> 到能独立交付中小型项目。</p>
      <div class="meta">
        <span>共 <b>20</b> 章 + <b>5</b> 个附录</span>
        <span>正文约 <b>{total_chars / 10000:.1f} 万</b>字（含代码）</span>
        <span>标准基线 <b>C++17</b>，含 C++20 要点</span>
        <span>约 <b>200</b> 道练习</span>
      </div>
    </div>
    {''.join(parts)}
  </div>
</main>
<script>{JS}</script>
</body>
</html>
"""
    OUT.write_text(page, encoding="utf-8")
    print("生成", OUT.name, len(page), "字节，", len(chapters), "章")


if __name__ == "__main__":
    build()
