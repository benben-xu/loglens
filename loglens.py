#!/usr/bin/env python3
"""LogLens: standalone demonstration, Python 3.10+, standard library only."""
import argparse
import csv
import gzip
import ipaddress
import json
import re
import sqlite3
from collections import Counter
from datetime import datetime, date, timedelta, timezone
from pathlib import Path

NGINX = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<request>(?:\\.|[^"\\])*)" (?P<status>\d{3}) \S+(?: .*)?$')
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
MAX_LINE = 1_048_576

def ngx_timestamp(s):
    # Numeric conversion avoids host locale affecting English log timestamps.
    m = re.fullmatch(r'(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{4})', s)
    if not m or m.group(2) not in MONTHS:
        raise ValueError("unsupported timestamp")
    return datetime.strptime(f"{m.group(1)}/{MONTHS[m.group(2)]}/{m.group(3)}:{m.group(4)} {m.group(5)}", "%d/%m/%Y:%H:%M:%S %z")

def parse(line, fields):
    if line.lstrip().startswith("{"):
        x = json.loads(line)
        ts = datetime.fromisoformat(str(x[fields["time"]]).replace("Z", "+00:00"))
        if ts.tzinfo is None:
            raise ValueError("timestamp must include offset")
        msg = str(x.get(fields["message"], ""))
        raw_status = x.get(fields["status"], 0)
        if isinstance(raw_status, bool) or not str(raw_status).isdigit():
            raise ValueError("bad status")
        status = int(raw_status)
        ip, path = str(x.get(fields["ip"], "-")), str(x.get(fields["path"], "-"))
    else:
        m = NGINX.fullmatch(line)
        if not m:
            raise ValueError("unknown format")
        ts = ngx_timestamp(m["ts"])
        request = m["request"].split()
        if len(request) < 2:
            raise ValueError("unknown request target")
        ip, path, status, msg = m["ip"], request[1], int(m["status"]), ""
    if not (status == 0 or 100 <= status <= 599):
        raise ValueError("bad HTTP status")
    # Query details and fragments are not needed for route aggregation.
    path = path.split("?", 1)[0].split("#", 1)[0]
    if len(path) > 4096 or any(ord(c) < 32 for c in path):
        raise ValueError("path too long or contains control characters")
    return ts, ip, path or "-", status, msg

def labels(status, msg, rule):
    out = []
    if 500 <= status < 600:
        out.append("http_5xx")
    folded = msg.casefold()
    if status == 504 or any(term.casefold() in folded for term in rule["timeout_phrases"]):
        out.append("timeout")
    if any(term.casefold() in folded for term in rule["refused_phrases"]):
        out.append("connection_refused")
    return out

def safe_csv(s):
    # Prevent opening client logs as spreadsheet formulas.
    v = str(s).replace("\x00", "")
    return "'" + v if v.lstrip().startswith(("=", "+", "-", "@")) or v.startswith(("\t", "\r", "\n")) else v

def mask_ip(v):
    try:
        ip = ipaddress.ip_address(v)
        if ip.version == 4:
            return str(ipaddress.ip_network(f"{ip}/24", strict=False))
        return str(ipaddress.ip_network(f"{ip}/48", strict=False))
    except ValueError:
        return "[redacted]"

def lines(file):
    while True:
        b = file.readline(MAX_LINE + 1)
        if not b:
            break
        if len(b) > MAX_LINE:
            # Discard the rest of a too-long original record; don't parse pieces.
            while b and not b.endswith(b"\n"):
                b = file.readline(MAX_LINE + 1)
            yield None
        else:
            try:
                yield b.decode("utf-8").rstrip("\r\n")
            except UnicodeDecodeError:
                yield None

def scan(config, report_date, out, include_sensitive):
    source = Path(config["input_dir"]).expanduser().resolve(strict=True)
    out = out.expanduser().resolve()
    if not source.is_dir() or out == source or source in out.parents:
        raise ValueError("input must be a directory; output must be separate")
    out.mkdir(parents=True, exist_ok=False)  # no accidental overwrite
    fields = config["json_fields"]
    offset = config.get("timezone_offset_minutes", 480)
    tz = timezone(timedelta(minutes=offset))
    rule = config["rules"]
    for name in ("timeout_phrases", "refused_phrases"):
        if not isinstance(rule[name], list) or any(not isinstance(s,str) or not s.strip() for s in rule[name]):
            raise ValueError("phrase lists must contain nonempty strings")
    snapshot = []
    seen = set()
    for pattern in config["file_patterns"]:
        for file in sorted(source.glob(pattern)):
            if file.is_symlink() or not file.is_file() or source not in file.resolve().parents:
                continue
            st = file.stat()
            key = (st.st_dev, st.st_ino)
            if key not in seen:
                snapshot.append((file, st))
                seen.add(key)
    if not snapshot:
        raise ValueError("no input matched configured patterns")
    sizes, counters, warnings = Counter(), Counter(), []
    db = sqlite3.connect(out / "aggregate.sqlite")
    db.execute("CREATE TABLE a (day TEXT, error TEXT, path TEXT, n INTEGER NOT NULL, PRIMARY KEY(day,error,path)) WITHOUT ROWID")
    pending = []
    try:
        with (out / "anomalies.csv").open("w", encoding="utf-8-sig", newline="") as stream:
            csvw = csv.writer(stream)
            csvw.writerow(["timestamp","source_ip","request_path","error_type","raw_log_line"])
            for file, before in snapshot:
                # Inputs must be read-only archived files in a nonoverlapping set.
                try:
                    opener = gzip.open if file.name.endswith(".gz") else open
                    with opener(file, "rb") as f:
                        counters["files"] += 1
                        for line in lines(f):
                            counters["read_records"] += 1
                            if line is None:
                                counters["malformed"] += 1
                                continue
                            try:
                                ts, ip, path, status, msg = parse(line, fields)
                            except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                                counters["malformed"] += 1
                                continue
                            normalized = ts.astimezone(tz)
                            if normalized.date() != report_date:
                                counters["other_day"] += 1
                                continue
                            counters["records_for_day"] += 1
                            found = labels(status, msg, rule)
                            if found:
                                counters["unique_anomalous_records"] += 1
                            for error in found:
                                sizes[error] += 1
                                row = [normalized.isoformat(), ip if include_sensitive else mask_ip(ip), path, error,
                                       line if include_sensitive else "[omitted: private by default]"]
                                csvw.writerow(map(safe_csv,row))
                                pending.append((report_date.isoformat(),error,path))
                            if len(pending) >= 2000:
                                db.executemany("INSERT INTO a VALUES(?,?,?,1) ON CONFLICT(day,error,path) DO UPDATE SET n=n+1",pending)
                                db.commit()
                                pending.clear()
                    after = file.stat()
                    if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns) != (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns):
                        warnings.append(f"{file.name}: input changed, snapshot inconsistent; rerun using archived logs")
                except (OSError, EOFError) as exc:
                    counters["unreadable_files"] += 1
                    warnings.append(f"{file.name}: read error {type(exc).__name__}; possible partial result")
            if pending:
                db.executemany("INSERT INTO a VALUES(?,?,?,1) ON CONFLICT(day,error,path) DO UPDATE SET n=n+1",pending)
                db.commit()
        with (out / "daily_summary.csv").open("w", encoding="utf-8-sig", newline="") as summary:
            w = csv.writer(summary)
            w.writerow(["date","error_type","request_path","count"])
            for day, err, path, n in db.execute("SELECT day,error,path,n FROM a ORDER BY error,n DESC,path"):
                w.writerow([day,err,safe_csv(path),n])
        lines_md=["# 日志故障观察日报", f"日期: {report_date}；时区 offset={offset} 分钟", 
                  "状态: " + ("需复核（快照变动或读取失败）" if warnings else "该次处理完成"),
                  f"读入文件 {counters['files']}，记录 {counters['read_records']}，当日 {counters['records_for_day']}，其他日期 {counters['other_day']}，无法解析 {counters['malformed']}。",
                  f"异常原始记录 {counters['unique_anomalous_records']} 条；异常类型计数（可重叠）{sum(sizes.values())}："]
        lines_md += [f"- {kind}: {sizes[kind]}" for kind in ("http_5xx","timeout","connection_refused")]
        lines_md += ["", "说明：规则识别并不是根因判定；一条记录可同时属于多种错误。", 
                     "默认输出省略原始行、掩码 IP 并去除 URL 查询参数；路径仍可能含业务标识，请只在授权环境处理。",
                     "请查阅 daily_summary.csv 的请求路径统计及 anomalies.csv 的异常明细。",
                     f"无法解析 {counters['malformed']} 条，应复核实际日志格式，勿根据样例推断线上准确率。",
                     *[f"- {w}" for w in warnings]]
        (out / "report.md").write_text("\n\n".join(lines_md)+"\n",encoding="utf-8")
    finally:
        db.close()
    return dict(counters), dict(sizes), warnings

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",type=Path,required=True)
    p.add_argument("--date",type=date.fromisoformat,required=True)
    p.add_argument("--out",type=Path,required=True,help="new output directory")
    p.add_argument("--include-sensitive",action="store_true",help="include source IP and unredacted raw lines in private local output")
    a = p.parse_args()
    c = json.loads(a.config.read_text(encoding="utf-8"))
    # Paths relative to the source configuration file, not current shell.
    c["input_dir"] = str(a.config.parent / c["input_dir"])
    cnt, kinds, warns = scan(c,a.date,a.out,a.include_sensitive)
    print(json.dumps({"counts":cnt,"categories":kinds,"warnings":warns}, ensure_ascii=False))
    raise SystemExit(2 if warns else 0)

if __name__ == "__main__":
    main()

