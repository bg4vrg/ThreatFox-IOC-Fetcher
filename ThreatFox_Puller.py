import requests
import csv
import zipfile
import io
from datetime import datetime

def fetch_threatfox_open_feed():
    url = "https://threatfox.abuse.ch/export/csv/full/"
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] 正在从 ThreatFox 拉取全量情报...")
    print("提示：全量数据可能为 ZIP 压缩包，脚本将自动处理，请稍候...")
    
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }
    
    try:
        # 考虑到全量包较大，把 timeout 调高一点，并一次性下载到内存
        response = requests.get(url, headers=headers, timeout=120)
        response.raise_for_status()
        
        # 核心逻辑：判断下载回来的文件头是否为 ZIP (PK 标志)
        if response.content.startswith(b'PK'):
            print("检测到 ZIP 压缩格式，正在内存中解压并提取 CSV...")
            # 利用 io.BytesIO 在内存中虚拟一个文件供 zipfile 读取
            with zipfile.ZipFile(io.BytesIO(response.content)) as z:
                # 获取压缩包内的第一个文件名（全量 CSV 文件）
                filename = z.namelist()[0]
                # 读取并解码为字符串，顺手清理 NUL 幽灵字符
                raw_text = z.read(filename).decode('utf-8', errors='ignore').replace('\x00', '')
        else:
            # 如果对方没有开启压缩，按普通文本处理 (兼容性兜底)
            raw_text = response.text.replace('\x00', '')

        print("解压完成，正在解析数万条海量数据，这可能需要十几秒钟...")
        
        lines = []
        for line in raw_text.splitlines():
            # 提取表头或过滤纯注释
            if not line.startswith('#') or 'first_seen_utc' in line:
                lines.append(line)
        
        if not lines:
            print("未获取到有效数据。")
            return

        reader = csv.reader(lines, skipinitialspace=True)
        
        headers_row = next(reader)
        # 深度清洗表头：去掉 #、去掉双引号、去空格
        clean_headers = [h.replace('#', '').replace('"', '').strip() for h in headers_row]
        
        try:
            val_idx = clean_headers.index("ioc_value")
            type_idx = clean_headers.index("ioc_type")
        except ValueError:
            val_idx = 2
            type_idx = 3

        ips = set()
        domains = set()
        
        for row in reader:
            if len(row) > max(val_idx, type_idx):
                # 深度清洗数据：去掉可能残留的双引号和两端空格
                ioc_value = row[val_idx].replace('"', '').strip()
                ioc_type = row[type_idx].replace('"', '').strip()
                
                if ioc_type in ["ip:port", "ipv4:port"]:
                    ip = ioc_value.split(":")[0]
                    ips.add(ip)
                elif ioc_type == "domain":
                    domains.add(ioc_value)
                    
        with open("malicious_ips.txt", "w", encoding="utf-8") as f:
            for ip in sorted(ips):
                f.write(f"{ip}\n")

        with open("malicious_domains.txt", "w", encoding="utf-8") as f:
            for domain in sorted(domains):
                f.write(f"{domain}\n")

        print(f"全量提取完成！共获取到 {len(ips)} 个独立高危 IP，{len(domains)} 个高危域名。")

    except Exception as e:
        print(f"拉取情报时发生网络或解析错误: {e}")

if __name__ == "__main__":
    fetch_threatfox_open_feed()