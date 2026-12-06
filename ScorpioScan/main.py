#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
天蝎座扫描器 1周年纪念版  (ScorpioScan.exe)  ->  Python CLI 重写版

来源目录: D:\\Program Files\\天蝎座扫描器1周年纪念版
主程序  : ScorpioScan.exe (约 2.7 MB, 32-bit .NET WinForms 程序, 原生壳
          "Engine Shield v2.3.3.0" 包裹, 入口 RVA 0x40bbb0)

脱壳过程 (x64dbg):
  1. 载入 ScorpioScan.exe, 入口停在 .sedata 壳桩 (0x80BBB0), 壳内嵌大量
     int3(0xCC) 混淆指令与反调试; 硬件断点会触发壳的 DR 检测导致进程退出.
  2. 改为「正常启动让程序自脱壳 -> 附加 x64dbg -> 转储内存」:
     进程运行后 CLR 已加载 (mscorlib.ni.dll / clrjit.dll /  system.windows.forms.ni.dll),
     托管程序集在内存中展开, .text 由磁盘 0x19e200 膨胀到 0x318000 (RWX).
  3. 在 0x6440E0 命中 .NET 元数据根 "BSJB" (v4.0.30319, 流 #~ #Strings #US #GUID #Blob),
     即脱壳后的托管镜像. DumpMemory 0x400000 起 0x41A000 字节落盘
     (_dumps/ScorpioScan.unpacked.bin), 解析 #Strings/#US 得到全部类型/方法名.

逆向依据 (脱壳镜像元数据 #Strings, 1460 个标识符):
  搜索引擎目标发现 : SearcBaiduUrl / SearcGoogleUrl / SearcGoogle2Url /
                     AnalysisBaiduHtml / AnalysisGoogleHtml / AnalysisBingHtml /
                     BaiduSearch / GetPDomainToBing / DomainInfoSearch
  目录扫描         : DirectoryScan / ScanDir / ScanDirQ / DIRWork / DirData /
                     GetCombination / GetPermutation (排列组合生成字典)
  指纹识别         : PWebSiteDiscover / TypeDiscover / GetAccSiteTypeKey /
                     GetComSiteTypeKey / Discover  (ASP/ASPX/JSP/PHP + CMS)
  SQL 注入         : SQLInjection / SQLInjectionData / SQLInjectionJudgment
  端口/IP 扫描     : IPScan / IPSInfoScan / ScanIPThreadInit / ScanPort /
                     ScanTCPPort / GetSockets / GetSocketArg / Connect
  WebShell 检测    : GetAllShell / AddWebShell / GetWebShellToKey (webShell.resources)
  0day / 搜索规则  : ODay / ODayData / ODayInit / AddSearchRules / DeleSearchRules
  其它             : ScreenShotWork(截屏) / GetFileMD5(哈希) / CompressDirectory(zip) /
                     DownloadWork(下载) / BUEncrypt/BUDecrypt(配置加密) /
                     IrisSkin2(皮肤) / BackgroundWorker(多线程)
  数据字典 (Data/*.FTS, UTF-8/CRLF):
     ASP/ASPX/JSP/PHP.FTS 已知后门/敏感文件路径; DIR.FTS 目录字典;
     MDB/MDB1.FTS Access 数据库路径; Mail.FTS WebMail 路径;
     webShell.resources(base64 已知 WebShell 源码) / searchRules.resources(搜索规则)
  HTTP 指纹: UA = 'Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/535.19
            (KHTML, like Gecko) Chrome/18.0.1025.142 Safari/535.19'
            SQLi 探测: 'and 1=1' / 'and 1=' / 搜索引擎结果 <table id=...> 解析正则

本程序为纯 Python CLI, main.py 为唯一入口, 可直接用 `python main.py <命令>` 运行.
把原 GUI 扫描器的核心能力静态等效移植为命令行:

  1. fingerprint  技术指纹 / CMS 识别 (ASP/PHP/JSP/ASPX + Discuz/phpwind/...)
  2. dir          目录 / 后台 字典爆破 (多线程)
  3. paths        敏感文件探测 (ASP/ASPX/JSP/PHP 后门路径, MDB 数据库, WebMail)
  4. shell        WebShell 检测 (特征码 + 危险函数启发式)
  5. dork         搜索引擎目标发现 (百度/谷歌/必应 语法搜索, HTTP 抓取)
  6. port         端口扫描 (TCP connect, 多线程)
  7. scan         综合扫描 (指纹 + 目录 + 敏感文件 + MDB + WebMail)
  8. selftest     离线自检 (不联网, 校验内置字典/指纹/webshell 逻辑)

依赖: 纯 Python 标准库 (无第三方依赖).

示例:
  python main.py info
  python main.py fingerprint http://demo.test.cn/
  python main.py dir http://demo.test.cn/ --threads 30
  python main.py paths http://demo.test.cn/ --lang php,mdb
  python main.py shell --file ./x.asp
  python main.py dork "inurl:admin/login.asp" --engine baidu --pages 2
  python main.py port 127.0.0.1 --ports 21,22,80,3389 --timeout 1
  python main.py scan http://demo.test.cn/ --deep
  python main.py selftest
"""

import base64
import hashlib
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib import parse as urlparse
from urllib import request as urlrequest
from urllib.error import HTTPError, URLError

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

VERSION = "3.130226"
EDITION = "天蝎座扫描器 1周年纪念版"
UA = ("Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/535.19 "
      "(KHTML, like Gecko) Chrome/18.0.1025.142 Safari/535.19")

USAGE = """\
%s  v%s  (Python CLI 重写版)

用法:
  python main.py <命令> [参数]

命令:
  info                              关于 / 版本 / 能力
  fingerprint <url>                 技术指纹 + CMS 识别
  dir <url> [--threads N] [--ext a,b] [--code 200,301,302]
                                    目录 / 后台 字典爆破
  paths <url> [--lang php,mdb,mail] [--threads N]
                                    敏感文件探测 (后门/数据库/WebMail)
  shell --file <path> | <url>       WebShell 检测 (特征码 + 启发式)
  dork <query> [--engine baidu|bing|google] [--pages N]
                                    搜索引擎目标发现 (语法搜索)
  port <host> [--ports 21,22,80] [--timeout 1] [--threads 50] [--top N]
                                    端口扫描 (TCP connect)
  scan <url> [--deep] [--threads N] 综合扫描 (指纹+目录+敏感文件+MDB+WebMail)
  selftest                          离线自检 (不联网)
  help                              显示本帮助

说明:
  - 字典内置于本文件; 若同目录存在 Data\\*.FTS 则优先加载 (与原程序一致).
  - 仅用于授权测试; 请勿用于未授权目标.
""" % (EDITION, VERSION)


# ============================================================
# 内置字典 (对应 Data/*.FTS 的代表性子集; 存在 Data 目录时覆盖)
# ============================================================
DIR_WORDLIST = [
    "/admin", "/admin/", "/admin/login", "/admin/index", "/administrator",
    "/manage", "/manager", "/admincp", "/adminpanel", "/backend", "/console",
    "/login", "/login.asp", "/login.aspx", "/login.php", "/login.jsp",
    "/dede", "/dedecms", "/wp-admin", "/wp-login.php", "/user/login",
    "/bbs", "/forum", "/bbs/login", "/uc_server", "/ucenter",
    "/ewebeditor", "/eWebEditor", "/fckeditor", "/FCKeditor", "/editor",
    "/kindeditor", "/ueditor", "/edit", "/upload", "/uploads", "/upfile",
    "/images", "/img", "/files", "/file", "/data", "/database", "/db",
    "/backup", "/bak", "/temp", "/tmp", "/test", "/test.php", "/info.php",
    "/phpinfo.php", "/1.php", "/shell.php", "/cmd.php", "/api", "/api/v1",
    "/config", "/config.php", "/config.inc", "/conf", "/settings",
    "/install", "/install.php", "/setup", "/readme", "/readme.txt",
    "/robots.txt", "/sitemap.xml", "/.git/", "/.svn/", "/.env", "/web.config",
    "/WEB-INF/", "/META-INF/", "/actuator", "/actuator/env", "/console/login",
    "/static", "/assets", "/public", "/content", "/include", "/inc",
    "/lib", "/class", "/classes", "/src", "/app", "/sys", "/system",
    "/member", "/members", "/user", "/users", "/account", "/profile",
    "/search", "/tags", "/news", "/article", "/about", "/contact",
    "/webmail", "/mail", "/exchange", "/owa", "/mail/login",
    "/phpmyadmin", "/pma", "/myadmin", "/mysql", "/adminer",
    "/sql", "/dbadmin", "/webadmin", "/manage/login", "/shopadmin",
]

# 各语言已知后门 / 敏感文件路径 (ASP/ASPX/JSP/PHP.FTS 子集)
PATH_DICT = {
    "asp": [
        "/data/data.asp", "/upfile.asp", "/reg_upload.asp", "/bbs/upfile.asp",
        "/app/login.asp", "/admin_login.asp", "/admin_index.asp", "/bin/login.asp",
        "/asp/login.asp", "/bdrtool/login.asp", "/admin/manage/login.asp",
        "/cmd.asp", "/shell.asp", "/1.asp", "/caidao.asp", "/webshell.asp",
        "/admin/webshell.asp", "/upload.asp", "/up.asp", "/conn.asp",
    ],
    "aspx": [
        "/admin/login.aspx", "/admin/admin.aspx", "/AspxCheck.aspx",
        "/manage/admin/administrator.aspx", "/ewebeditornet/upload.aspx",
        "/database/Default.aspx", "/OaLogin.aspx", "/admin_login.aspx",
        "/upload.aspx", "/shell.aspx", "/1.aspx", "/cmd.aspx",
        "/admin/FCKeditor/editor/filemanager/browser/default/browser.html"
        "?Type=Image&Connector=connectors/aspx/connector.aspx",
    ],
    "jsp": [
        "/login.jsp", "/admin/index.jsp", "/admin.jsp", "/cms/admin.jsp",
        "/admin/admin.jsp", "/manage/admin.jsp", "/luntanLogin.jsp",
        "/domain_manage.jsp", "/login/index.jsp", "/message/admin_login.jsp",
        "/fccmsres/admin/default.jsp", "/cmd.jsp", "/shell.jsp", "/1.jsp",
        "/upload.jsp", "/file.jsp",
        "/FCKeditor/editor/filemanager/browser/default/browser.html"
        "?Type=Image&Connector=connectors/jsp/connector.jsp",
    ],
    "php": [
        "/test.php", "/phpinfo.php", "/info.php", "/1.php", "/shell.php",
        "/cmd.php", "/webshell.php", "/upload.php", "/up.php", "/config.php",
        "/admin888/admin.php", "/syssite/install/ini_setup.php",
        "/intraAdmin/imagemanager.php", "/intraAdmin/phpmyadmin/db_create.php",
        "/phpmyadmin/db_create.php", "/wp-config.php", "/install.php",
        "/FCKeditor/editor/filemanager/upload/php/upload.php",
    ],
}

# MDB.FTS 子集: Access 数据库文件路径
MDB_PATHS = [
    "/Data/data.mdb", "/Data/Test.mdb", "/Data/%23Test%23.mdb", "/db/data.mdb",
    "/database/data.mdb", "/eWebEditor/db/ewebeditor.mdb",
    "/db/ewebeditor.mdb", "/webadmin/htmledit/db/ewebeditor.mdb",
    "/admin/EDITOR/DB/safdafasds35d.mdb", "/Databases/asp99cms.mdb",
    "/mgyg/order.mdb", "/htmledit/db/ewebeditor.mdb", "/inc/conn.mdb",
    "/asp/config.mdb", "/bbs/data.mdb", "/shop/data.mdb",
]

# Mail.FTS: WebMail 路径 (path|prefix)
MAIL_PATHS = [
    "/webmail/", "/webmail.~Prefix|http://", "/webmail.~Prefix|https://",
    "/webm.~Prefix|http://", "/webm.~Prefix|https://", "/mail.~Prefix|http://",
    "/mail.~Prefix|https://", "/exchange/", "/owa/", "/exchweb.~Prefix|http://",
    "/webad.~Prefix|http://", "/webex.~Prefix|https://",
]

# CMS 指纹 (PWebSiteDiscover.dll: "Powered by X" + HTML 特征)
CMS_FINGERPRINTS = [
    ("Discuz", [r"powered by discuz", r"discuz! ?[\d.]+", r"content=\"discuz"]),
    ("phpwind", [r"powered by phpwind", r"phpwind v?[\d.]+"]),
    ("Dvbbs", [r"powered by dvbbs", r"dvbbs"]),
    ("LeadBBS", [r"powered by leadbbs", r"leadbbs"]),
    ("PBDigg", [r"powered by pbdigg", r"pbdigg"]),
    ("WordPress", [r"wp-content", r"wp-includes", r"generator\"? content=\"wordpress"]),
    ("Joomla", [r"/media/system/js/", r"joomla! ?open source", r"generator\"? content=\"joomla"]),
    ("Drupal", [r"drupal.settings", r"/sites/(all|default)/", r"generator\"? content=\"drupal"]),
    ("phpCMS", [r"phpcms", r"/statics/js/"]),
    ("DedeCMS", [r"dedeajax", r"powered by dedecms", r"/templets/default/"]),
    ("EmpireCMS", [r"empirecms", r"ecms"]),
    ("ECShop", [r"ecshop", r"shophelp"]),
    ("phpBB", [r"powered by phpbb", r"phpbb"]),
    ("MyBB", [r"powered by mybb", r"mybb"]),
    ("SiteServer", [r"sitateserver", r"siteserver"]),
    ("ShopEx", [r"shopex", r"shopadmin"]),
]

# 技术指纹标记: (名称, 正则, 说明)
TECH_FINGERPRINTS = [
    ("ASP.NET", [r"x-aspnet-version", r"x-powered-by:\s*asp\.net", r"\.aspx\b"], "微软 ASP.NET"),
    ("PHP", [r"x-powered-by:\s*php", r"\.php3?(?![a-z])", r"php/[\d.]+\b"], "PHP 脚本"),
    ("JSP", [r"jsessionid", r"\.jsp\b", r"servlet/[\d.]"], "Java JSP"),
    ("ASP", [r"\.asp\b", r"x-asp(?:et)?-", r"iis"], "经典 ASP"),
    ("IIS", [r"microsoft-iis/[\d.]+", r"server:\s*microsoft-iis"], "微软 IIS"),
    ("Apache", [r"server:\s*apache", r"apache/[\d.]+"], "Apache"),
    ("Nginx", [r"server:\s*nginx", r"nginx/[\d.]+"], "Nginx"),
    ("Tomcat", [r"server:\s*.*tomcat", r"apache-coyote"], "Tomcat"),
]

# WebShell 危险函数 / 特征 (启发式 + 特征码)
WEBSHELL_CONTENT_RULES = [
    ("ASP Execute 一句话", re.compile(r"(?i)execute\s*\(?\s*request", re.S)),
    ("ASP Eval 一句话", re.compile(r"(?i)eval\s*\(?\s*request", re.S)),
    ("PHP eval 一句话", re.compile(r"(?i)eval\s*\(\s*(\$_(post|get|request|cookie))", re.S)),
    ("PHP assert 一句话", re.compile(r"(?i)assert\s*\(\s*\$_(post|get|request)", re.S)),
    ("PHP system/exec 命令执行", re.compile(r"(?i)\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(", re.S)),
    ("JSP 反射执行", re.compile(r"(?i)Runtime\.getRuntime\(\)\.exec", re.S)),
    ("cmd.exe / powershell 调用", re.compile(r"(?i)(cmd\.exe|/bin/sh|powershell\s+-)", re.S)),
    ("Base64 混淆载荷", re.compile(r"(?i)eval\s*\(\s*base64_decode", re.S)),
    ("文件上传落盘", re.compile(r"(?i)move_uploaded_file\s*\(", re.S)),
]
# 已知 WebShell 文件名特征
WEBSHELL_NAME_RULES = [
    r"(?i)(cmd|shell|webshell|caidao|spy|1|黑客|admin)\.(asp|aspx|php|jsp)$",
    r"(?i)(cmd|shell|c99|r57|wso|b374k)\.(php|jsp)$",
]

# 搜索引擎语法模板 (对应 SearcBaiduUrl / SearcGoogleUrl / AnalysisXxxHtml)
DORK_TEMPLATES = {
    "baidu": "https://www.baidu.com/s?wd={q}&pn={pn}",
    "bing": "https://www.bing.com/search?q={q}&first={pn}",
    "google": "https://www.google.com/search?q={q}&start={pn}",
}

# SQL 注入布尔探测 (SQLInjectionJudgment)
SQLI_TRUE = ["and 1=1", "' and '1'='1", "and 1=2", "' and '1'='2"]
SQLI_ERRORS = [
    r"sql syntax", r"mysql_fetch", r"ORA-\d{5}", r"SQLServer JDBC",
    r"PostgreSQL.*ERROR", r"Warning.*\bmssql", r"unclosed quotation mark",
    r"quoted string not properly terminated", r"supplied argument is not a valid MySQL",
]

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587, 873,
    993, 995, 1080, 1433, 1521, 1723, 2049, 2181, 2375, 3306, 3389, 5432,
    5900, 6379, 7001, 8000, 8080, 8081, 8443, 8888, 9000, 9200, 11211,
    27017, 50000,
]


# ============================================================
# HTTP 引擎
# ============================================================
class Http:
    """轻量 HTTP 客户端, 复刻原程序 HttpWebRequest 行为 (自定义 UA/超时/受限读)."""

    def __init__(self, timeout=8.0, max_bytes=512 * 1024, allow_redirect=True):
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.allow_redirect = allow_redirect
        self._ctx = ssl.create_default_context()
        self._ctx.check_hostname = False
        self._ctx.verify_mode = ssl.CERT_NONE

    def fetch(self, url, method="GET", headers=None, data=None):
        """返回 dict: {ok,status,headers,body(text),raw(bytes),error,final_url}."""
        url = encode_url(url)
        req = urlrequest.Request(url, data=data, method=method)
        req.add_header("User-Agent", UA)
        req.add_header("Accept", "*/*")
        req.add_header("Connection", "close")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        opener = urlrequest.build_opener(
            _NoRedirect() if not self.allow_redirect else _DefaultRedirect(),
            urlrequest.HTTPSHandler(context=self._ctx),
        )
        try:
            resp = opener.open(req, timeout=self.timeout)
            raw = resp.read(self.max_bytes + 1)
            truncated = len(raw) > self.max_bytes
            raw = raw[: self.max_bytes]
            hdrs = dict(resp.headers.items())
            charset = _charset(hdrs.get("Content-Type", ""), raw)
            text = raw.decode(charset, "replace")
            return {"ok": True, "status": resp.status, "headers": hdrs,
                    "body": text, "raw": raw, "error": None,
                    "final_url": resp.geturl(), "truncated": truncated}
        except HTTPError as e:
            raw = b""
            try:
                raw = e.read(self.max_bytes)
            except Exception:
                pass
            hdrs = dict(e.headers.items()) if e.headers else {}
            charset = _charset(hdrs.get("Content-Type", ""), raw)
            return {"ok": False, "status": e.code, "headers": hdrs,
                    "body": raw.decode(charset, "replace"), "raw": raw,
                    "error": "HTTP %s" % e.code, "final_url": url}
        except (URLError, socket.timeout, ssl.SSLError, OSError) as e:
            return {"ok": False, "status": 0, "headers": {}, "body": "", "raw": b"",
                    "error": str(e), "final_url": url}


class _NoRedirect(urlrequest.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _DefaultRedirect(urlrequest.HTTPRedirectHandler):
    pass


def _charset(content_type, raw):
    m = re.search(r"charset=([\w-]+)", content_type or "", re.I)
    if m:
        return m.group(1)
    if raw[:3] == b"\xef\xbb\xbf":
        return "utf-8"
    return "utf-8"


def normalize_url(base, path):
    if path.startswith("http://") or path.startswith("https://"):
        return path
    return urlparse.urljoin(base if base.endswith("/") else base + "/", path.lstrip("/"))


# 保留 URL 中的保留字符与已有 %XX, 仅对非 ASCII 做百分号编码 (urllib 要求 ASCII 请求行)
_URL_SAFE = "/%:@&=+$,;?~!*'()#[]"


def encode_url(url):
    parts = urlparse.urlsplit(url)
    path = urlparse.quote(parts.path, safe=_URL_SAFE)
    query = urlparse.quote(parts.query, safe=_URL_SAFE)
    return urlparse.urlunsplit((parts.scheme, parts.netloc, path, query, parts.fragment))


def host_of(url):
    p = urlparse.urlsplit(url)
    return p.hostname or ""


# ============================================================
# 1. 指纹识别
# ============================================================
def fingerprint(url, http):
    r = http.fetch(url)
    hay = (r["body"] + "\n" + "\n".join("%s: %s" % (k, v)
           for k, v in r["headers"].items()))
    low = hay.lower()
    print("== 技术指纹 / CMS 识别 ==")
    print("目标   : %s" % url)
    print("状态   : %s  (最终 URL: %s)" %
          (r["status"] if r["ok"] or r["status"] else "连接失败", r["final_url"]))
    if r["error"] and not r["status"]:
        print("错误   : %s" % r["error"])
    server = r["headers"].get("Server") or r["headers"].get("server")
    if server:
        print("Server : %s" % server)
    print("长度   : %d 字节%s" % (len(r["raw"]), " (截断)" if r.get("truncated") else ""))
    print("MD5    : %s" % hashlib.md5(r["raw"]).hexdigest())

    techs = []
    for name, pats, desc in TECH_FINGERPRINTS:
        for p in pats:
            if re.search(p, hay, re.I):
                techs.append((name, desc, p))
                break
    print("\n-- 技术 --")
    if techs:
        for name, desc, p in techs:
            print("  [命中] %-10s %s   (~/%s/)" % (name, desc, p))
    else:
        print("  未识别到明确技术指纹")

    cms = []
    for name, pats in CMS_FINGERPRINTS:
        for p in pats:
            if re.search(p, low):
                cms.append((name, p))
                break
    print("\n-- CMS --")
    if cms:
        for name, p in cms:
            print("  [命中] %-12s (~/%s/)" % (name, p))
    else:
        print("  未识别到已知 CMS")
    return r


# ============================================================
# 2. 目录 / 后台 爆破
# ============================================================
def _load_dict(path):
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]


def dir_scan(url, http, threads, ext, codes, wordlist=None):
    words = wordlist or DIR_WORDLIST
    codes = set(codes)
    print("== 目录 / 后台 扫描 ==")
    print("目标   : %s   字典: %d 条   线程: %d" % (url, len(words), threads))
    hits = []

    def probe(w):
        u = normalize_url(url, w)
        r = http.fetch(u, method="GET")
        if r["status"] in codes:
            return (w, r["status"], len(r["raw"]), u)
        return None

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = [ex.submit(probe, w) for w in words]
        for fu in as_completed(futs):
            res = fu.result()
            if res:
                hits.append(res)
                print("  [%s] %-28s -> %d  (%d 字节)" %
                      ("命中", res[0], res[1], res[2]))
    print("\n命中 %d / %d" % (len(hits), len(words)))
    return hits


# ============================================================
# 3. 敏感文件探测 (后门 / MDB / WebMail)
# ============================================================
def paths_scan(url, http, langs, threads):
    print("== 敏感文件探测 ==")
    print("目标   : %s   类型: %s" % (url, ",".join(langs)))
    targets = []  # (tag, path)
    for lang in langs:
        if lang in PATH_DICT:
            ext = load_external_dict(lang.upper())
            for p in (ext or PATH_DICT[lang]):
                targets.append((lang, p))
        elif lang == "mdb":
            ext = load_external_dict("MDB")
            for p in (ext or MDB_PATHS):
                targets.append(("mdb", p))
        elif lang == "mail":
            for p in MAIL_PATHS:
                targets.append(("mail", p.split("|")[0]))
    hits = []

    def probe(item):
        tag, p = item
        u = normalize_url(url, p)
        r = http.fetch(u, method="GET")
        if r["status"] == 200 and len(r["raw"]) > 0:
            return (tag, p, r["status"], len(r["raw"]), u)
        return None

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = [ex.submit(probe, t) for t in targets]
        for fu in as_completed(futs):
            res = fu.result()
            if res:
                hits.append(res)
                print("  [%s] %-50s -> %d (%d 字节)" %
                      (res[0], res[1], res[2], res[3]))
    print("\n命中 %d / %d" % (len(hits), len(targets)))
    return hits


# ============================================================
# 4. WebShell 检测
# ============================================================
def detect_webshell_text(name, text):
    reasons = []
    for rule_name, rx in WEBSHELL_CONTENT_RULES:
        if rx.search(text):
            reasons.append(rule_name)
    for rx in WEBSHELL_NAME_RULES:
        if re.search(rx, name):
            reasons.append("文件名特征: %s" % rx)
    return reasons


def shell_scan(http, url=None, file_path=None):
    print("== WebShell 检测 ==")
    if file_path:
        with open(file_path, "rb") as f:
            raw = f.read()
        text = raw.decode("utf-8", "replace")
        name = file_path.replace("\\", "/").split("/")[-1]
        reasons = detect_webshell_text(name, text)
        print("文件   : %s  (%d 字节)" % (file_path, len(raw)))
        print("MD5    : %s" % hashlib.md5(raw).hexdigest())
        if reasons:
            print("结论   : [疑似 WebShell]")
            for rs in reasons:
                print("    - %s" % rs)
            return True
        print("结论   : 未命中已知 WebShell 特征")
        return False
    elif url:
        r = http.fetch(url)
        name = url.rstrip("/").split("/")[-1] or "index"
        reasons = detect_webshell_text(name, r["body"])
        print("目标   : %s   状态: %s  (%d 字节)" %
              (url, r["status"], len(r["raw"])))
        if reasons:
            print("结论   : [疑似 WebShell]")
            for rs in reasons:
                print("    - %s" % rs)
            return True
        print("结论   : 未命中已知 WebShell 特征")
        return False
    else:
        print("用法: shell --file <path>  或  shell <url>", file=sys.stderr)
        return None


# ============================================================
# 5. 搜索引擎目标发现 (dork)
# ============================================================
_RESULT_RX = re.compile(r'(?is)<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>')


def _clean(s):
    s = re.sub(r"(?is)<[^>]+>", "", s)
    return re.sub(r"\s+", " ", s).strip()


def dork(query, engine, pages, http):
    print("== 搜索引擎目标发现 ==")
    print("引擎   : %s   语法: %s   页数: %d" % (engine, query, pages))
    tmpl = DORK_TEMPLATES.get(engine, DORK_TEMPLATES["baidu"])
    seen = set()
    count = 0
    for i in range(pages):
        pn = i * 10
        url = tmpl.format(q=urlparse.quote(query), pn=pn)
        r = http.fetch(url)
        if not r["raw"]:
            print("  第 %d 页: 抓取失败 (%s)" % (i + 1, r["error"]))
            continue
        found = 0
        for href, txt in _RESULT_RX.findall(r["body"]):
            txt = _clean(txt)
            if not txt or href.startswith("#"):
                continue
            cand = normalize_url(url, href)
            key = cand.split("#")[0]
            if key in seen:
                continue
            # 过滤搜索引擎自身跳转/补全链接
            if any(x in cand for x in ("baidu.com/link", "bing.com/ck/a",
                                       "google.com/url", "javascript:")):
                continue
            seen.add(key)
            count += 1
            found += 1
            print("  [%d] %s" % (count, key))
            if txt and txt != key:
                print("       %s" % txt[:100])
        print("  -- 第 %d 页: %d 条 --" % (i + 1, found))
        time.sleep(0.5)
    print("\n共发现 %d 个候选目标" % count)
    return list(seen)


# ============================================================
# 6. 端口扫描 (TCP connect)
# ============================================================
def port_scan(host, ports, timeout, threads):
    print("== 端口扫描 ==")
    print("主机   : %s   端口: %d 个   超时: %.1fs   线程: %d" %
          (host, len(ports), timeout, threads))
    ip = host
    try:
        ip = socket.gethostbyname(host)
        print("解析   : %s -> %s" % (host, ip))
    except socket.gaierror:
        print("错误   : 无法解析主机 %s" % host, file=sys.stderr)
        return []
    openp = []

    def probe(p):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            rc = s.connect_ex((ip, p))
            if rc == 0:
                banner = b""
                try:
                    s.settimeout(1.0)
                    banner = s.recv(64)
                except Exception:
                    pass
                return (p, banner.decode("latin1", "replace").strip())
        except Exception:
            pass
        finally:
            s.close()
        return None

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = [ex.submit(probe, p) for p in ports]
        for fu in as_completed(futs):
            res = fu.result()
            if res:
                openp.append(res)
                print("  [开放] %-6d %s" % (res[0], res[1]))
    openp.sort()
    print("\n开放端口 %d 个: %s" %
          (len(openp), ", ".join(str(p) for p, _ in openp) or "无"))
    return openp


# ============================================================
# 7. 综合扫描
# ============================================================
def full_scan(url, http, deep, threads):
    print("############ 综合扫描: %s ############\n" % url)
    fingerprint(url, http)
    print()
    codes = [200, 301, 302, 403]
    dir_scan(url, http, threads, None, codes)
    print()
    langs = ["asp", "aspx", "jsp", "php", "mdb", "mail"]
    paths_scan(url, http, langs, threads)
    print()
    if deep:
        host = host_of(url)
        if host:
            port_scan(host, TOP_PORTS, 1.0, threads)
            print()
    print("############ 扫描完成 ############")


# ============================================================
# 8. 离线自检
# ============================================================
def selftest():
    ok = True

    def check(cond, msg):
        nonlocal ok
        print("  [%s] %s" % ("PASS" if cond else "FAIL", msg))
        if not cond:
            ok = False

    print("== 离线自检 (不联网) ==")
    check(len(DIR_WORDLIST) >= 50, "目录字典 >= 50 条 (实际 %d)" % len(DIR_WORDLIST))
    check(all(k in PATH_DICT for k in ("asp", "aspx", "jsp", "php")),
          "四语言后门路径字典齐全")
    check(len(MDB_PATHS) >= 8 and len(MAIL_PATHS) >= 6, "MDB/WebMail 字典非空")
    check(len(CMS_FINGERPRINTS) >= 10, "CMS 指纹 >= 10 种 (实际 %d)" % len(CMS_FINGERPRINTS))
    check(len(TECH_FINGERPRINTS) >= 5, "技术指纹 >= 5 种")

    # 指纹匹配
    hay = "Server: Microsoft-IIS/7.5\r\nX-Powered-By: PHP/5.3.0\r\n" \
          "<meta name=generator content=\"Discuz! X3.4\">"
    hit_php = any(re.search(p, hay, re.I) for p in
                  dict((n, p) for n, p, _ in TECH_FINGERPRINTS)["PHP"])
    hit_discuz = any(re.search(p, hay.lower()) for p in
                     dict(CMS_FINGERPRINTS)["Discuz"])
    check(hit_php, "PHP 指纹命中")
    check(hit_discuz, "Discuz CMS 指纹命中")

    # WebShell 检测
    check(bool(detect_webshell_text("x.asp",
              "<%eval request(\"cmd\")%>")), "ASP eval 一句话检出")
    check(bool(detect_webshell_text("x.php",
              "<?php @eval($_POST['a']);?>")), "PHP eval 一句话检出")
    check(not detect_webshell_text("index.html", "<html>hello</html>"),
          "正常 HTML 不误报")

    # URL 归一化
    check(normalize_url("http://a.cn/x/", "../admin") == "http://a.cn/admin",
          "相对路径归一化")
    check(normalize_url("http://a.cn", "/admin") == "http://a.cn/admin",
          "根路径归一化")

    # SQL 注入错误特征
    check(any(re.search(p, "You have an error in your SQL syntax", re.I)
              for p in SQLI_ERRORS), "SQL 错误特征匹配")

    print("\n结果: %s" % ("全部通过" if ok else "存在失败项"))
    return ok


# ============================================================
# 参数解析 / 入口
# ============================================================
def parse_opts(args, value_opts):
    """把 ['--k','v','--flag','x'] 解析为 (opts, positionals)."""
    opts, pos = {}, []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("--"):
            key = a[2:]
            if key in value_opts:
                if i + 1 >= len(args):
                    raise ValueError("选项 --%s 缺少取值" % key)
                opts[key] = args[i + 1]
                i += 2
            else:
                opts[key] = True
                i += 1
        else:
            pos.append(a)
            i += 1
    return opts, pos


def data_dir():
    return "Data"


def load_external_dict(name):
    """若存在 Data/<name>.FTS 则加载, 否则 None (与原程序一致)."""
    p = "%s/%s.FTS" % (data_dir(), name)
    try:
        with open(p, "r", encoding="utf-8-sig", errors="replace") as f:
            return [ln.strip() for ln in f if ln.strip()]
    except OSError:
        return None


def main():
    try:
        sys.stdout.reconfigure(errors="replace")
        sys.stderr.reconfigure(errors="replace")
    except Exception:
        pass

    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return EXIT_USAGE

    cmd = argv[0].lower()
    args = argv[1:]

    if cmd == "info":
        print("%s  v%s" % (EDITION, VERSION))
        print("Python CLI 重写版 —— 网站安全综合扫描器")
        print("能力: 指纹识别 / 目录爆破 / 敏感文件 / WebShell / 搜索引擎发现 / 端口扫描")
        print("脱壳: x64dbg 运行时转储 .NET 托管镜像 (Engine Shield v2.3.3.0 壳)")
        print("字典: 内置 + 可选 Data\\*.FTS 覆盖")
        return EXIT_SUCCESS

    if cmd == "selftest":
        return EXIT_SUCCESS if selftest() else EXIT_FAILURE

    http = Http()

    if cmd == "fingerprint":
        if not args:
            print("用法: fingerprint <url>", file=sys.stderr)
            return EXIT_USAGE
        fingerprint(args[0], http)
        return EXIT_SUCCESS

    if cmd == "dir":
        opts, pos = parse_opts(args, {"threads", "ext", "code"})
        if not pos:
            print("用法: dir <url> [--threads N] [--ext a,b] [--code 200,301]", file=sys.stderr)
            return EXIT_USAGE
        threads = int(opts.get("threads", 20))
        codes = [int(x) for x in str(opts.get("code", "200,301,302,403")).split(",") if x]
        wl = load_external_dict("DIR") or DIR_WORDLIST
        dir_scan(pos[0], http, threads, opts.get("ext"), codes, wl)
        return EXIT_SUCCESS

    if cmd == "paths":
        opts, pos = parse_opts(args, {"lang", "threads"})
        if not pos:
            print("用法: paths <url> [--lang php,mdb,mail] [--threads N]", file=sys.stderr)
            return EXIT_USAGE
        langs = str(opts.get("lang", "asp,aspx,jsp,php,mdb,mail")).split(",")
        threads = int(opts.get("threads", 20))
        paths_scan(pos[0], http, langs, threads)
        return EXIT_SUCCESS

    if cmd == "shell":
        opts, pos = parse_opts(args, {"file"})
        if "file" in opts:
            return EXIT_SUCCESS if shell_scan(http, file_path=opts["file"]) else EXIT_FAILURE
        if pos:
            return EXIT_SUCCESS if shell_scan(http, url=pos[0]) else EXIT_FAILURE
        print("用法: shell --file <path>  或  shell <url>", file=sys.stderr)
        return EXIT_USAGE

    if cmd == "dork":
        opts, pos = parse_opts(args, {"engine", "pages"})
        if not pos:
            print("用法: dork <query> [--engine baidu|bing|google] [--pages N]", file=sys.stderr)
            return EXIT_USAGE
        dork(pos[0], opts.get("engine", "baidu"), int(opts.get("pages", 1)), http)
        return EXIT_SUCCESS

    if cmd == "port":
        opts, pos = parse_opts(args, {"ports", "timeout", "threads", "top"})
        if not pos:
            print("用法: port <host> [--ports 21,22,80] [--top N] [--timeout 1]", file=sys.stderr)
            return EXIT_USAGE
        if "ports" in opts:
            ports = [int(x) for x in str(opts["ports"]).split(",") if x.strip()]
        else:
            n = int(opts.get("top", 0))
            ports = TOP_PORTS[:n] if n else TOP_PORTS
        port_scan(pos[0], ports, float(opts.get("timeout", 1.0)),
                  int(opts.get("threads", 50)))
        return EXIT_SUCCESS

    if cmd == "scan":
        opts, pos = parse_opts(args, {"threads"})
        if not pos:
            print("用法: scan <url> [--deep] [--threads N]", file=sys.stderr)
            return EXIT_USAGE
        full_scan(pos[0], http, "deep" in opts, int(opts.get("threads", 20)))
        return EXIT_SUCCESS

    print("未知命令: %s" % cmd, file=sys.stderr)
    print(USAGE, file=sys.stderr)
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())