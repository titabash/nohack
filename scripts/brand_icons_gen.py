"""Simple Icons の中から、domains.txt に載せたサービスのロゴを Rust のデータにする。"""
import json, re, sys

pkg, out_dir, version = sys.argv[1], sys.argv[2], sys.argv[3]
icons = {e["slug"]: e for e in json.load(open(f"{pkg}/data/simple-icons.json"))}
# 自由に同梱できるライセンスだけを使う（ライセンスの記載がないものは Simple Icons 全体の CC0）。
ALLOWED = {"CC0-1.0", "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "CC-BY-3.0", "CC-BY-4.0", "CC-BY-SA-3.0", "CC-BY-SA-4.0"}

rows, notices, skipped = [], [], []
for line in open(f"{out_dir}/domains.txt"):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    slug, *domains = line.split()
    icon = icons.get(slug)
    if icon is None:
        skipped.append(f"{slug}（Simple Icons にない）")
        continue
    lic = (icon.get("license") or {}).get("type")
    if lic and lic not in ALLOWED:
        skipped.append(f"{slug}（ライセンス {lic}）")
        continue
    svg = open(f"{pkg}/icons/{slug}.svg").read()
    m = re.search(r'<path d="([^"]+)"', svg)
    if not m or svg.count("<path") != 1:
        skipped.append(f"{slug}（形が 1 つの path でない）")
        continue
    rows.append((slug, icon["title"], icon["hex"], m.group(1), domains))
    if lic:
        notices.append(f"- {icon['title']}（{slug}）: {lic}" + (f" {icon['license'].get('url', '')}" if icon["license"].get("url") else ""))

def lit(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

with open(f"{out_dir}/src/data.rs", "w") as f:
    f.write(f"// scripts/update-brand-icons.sh が Simple Icons {version} から作る。手で直さない。\n")
    f.write("use crate::Brand;\n\npub(crate) static BRANDS: &[Brand] = &[\n")
    for slug, title, hexv, path, domains in rows:
        f.write(f"    Brand {{ slug: {lit(slug)}, title: {lit(title)}, hex: {lit(hexv)}, path: {lit(path)}, domains: &[{', '.join(lit(d) for d in domains)}] }},\n")
    f.write("];\n")

with open(f"{out_dir}/NOTICE.md", "w") as f:
    f.write(f"# サービスのロゴについて\n\nロゴの形と色は [Simple Icons](https://simpleicons.org/) {version}（CC0 1.0）から取っています。\n")
    f.write("ロゴは各社の商標です。NoHack は、項目がどのサービスのものかを示すためだけに使います。\n")
    if notices:
        f.write("\n次のロゴは、個別のライセンスで提供されています。\n\n" + "\n".join(notices) + "\n")

print(f"{len(rows)} 件を書き出しました。")
for s in skipped:
    print("  使わない:", s)
