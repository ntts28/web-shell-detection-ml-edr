import json
import csv
import os
import glob
import re
import math
from collections import defaultdict
from typing import List, Dict

# ==================== CẤU HÌNH ====================
WEB_SERVER_PROCESSES = {
    "w3wp.exe", "nginx.exe", "httpd.exe", "apache.exe", "php-cgi.exe", 
    "tomcat.exe", "tomcat6.exe", "tomcat9.exe",
    "MSExchangeHMWorker.exe", "umservice.exe", "umworkerprocess.exe",
    "WsusService.exe", "mmc.exe",
}

WEBSERVER_PROCESSES_FOR_CHILD = {
    "w3wp.exe", "httpd.exe", "nginx.exe", "php.exe", "php-cgi.exe",
    "tomcat.exe", "tomcat6.exe", "tomcat9.exe", "javaw.exe",
}

SUSPICIOUS_CHILD_PROCESSES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe", "zsh.exe",
    "net.exe", "net1.exe", "whoami.exe", "ipconfig.exe", "systeminfo.exe",
    "tasklist.exe", "netstat.exe", "nslookup.exe", "ping.exe", "tracert.exe",
    "certutil.exe", "bitsadmin.exe", "cscript.exe", "wscript.exe", "rundll32.exe",
    "reg.exe", "sc.exe", "schtasks.exe", "vssadmin.exe", "wevtutil.exe",
    "wmic.exe", "wusa.exe", "dsquery.exe", "nltest.exe", "ntdsutil.exe",
}

WSUS_PROCESS = {"wsusservice.exe", "mmc.exe"}
WSUS_SUSPICIOUS_CHILD = {"cmd.exe", "powershell.exe", "pwsh.exe"}

CONFLUENCE_JAVA_PATHS = [
    "\\atlassian\\confluence\\jre\\bin\\java.exe",
    "\\confluence\\jre\\bin\\java.exe",
]

METASPLOIT_PAYLOAD_PATTERNS = [
    "\\appdata\\local\\temp\\~spawn",
    ".payload",
    "payload",
    "meterpreter",
]

VMWARE_WORKSPACE_PATHS = [
    "\\vmware\\horizon\\workspace\\webapps\\",
    "/vmware/horizon/workspace/webapps/",
]

TEAMCITY_PAYLOAD_PATTERNS = [
    "-classpath",
    "\\windows\\temp\\~spawn",
    ".tmp.dir",
    ".payload",
    "teamcity",
]

TEAMCITY_PLUGIN_PATH = "\\programdata\\jetbrains\\teamcity\\plugins\\"
TEAMCITY_PLUGIN_EXT = ".zip"

SUSPICIOUS_FILE_EXT = {".aspx", ".ashx", ".asmx", ".asp", ".php", ".jsp", ".jspx", ".war", ".cgi"}

MOVEIT_PATTERNS = ["human.aspx", "human2.aspx"]
SHAREPOINT_WEBSHELL_NAMES = ["spinstall0.aspx", "spinstall.aspx", "toolshell.aspx"]
EXCHANGE_WEBSHELL_NAMES = ["webshell.aspx", "shell.aspx", "msExchUCVoiceMailSettings.aspx"]

SUSPICIOUS_WEB_DIRS = [
    "\\inetpub\\", "\\wwwroot\\", "\\owa\\auth\\", "\\ecp\\",
    "\\aspnet_client\\", "\\frontend\\", "\\backend\\", "\\exchange\\",
    "\\htdocs\\", "\\public_html\\",
]

EXCHANGE_WEBSHELL_PATHS = [
    "\\HttpProxy\\owa\\auth\\",
    "\\inetpub\\wwwroot\\aspnet_client\\",
    "\\HttpProxy\\OAB\\",
]

SHAREPOINT_WEBSHELL_PATHS = [
    "\\Common Files\\Microsoft Shared\\Web Server Extensions\\16\\TEMPLATE\\LAYOUTS\\",
    "\\Common Files\\Microsoft Shared\\Web Server Extensions\\15\\TEMPLATE\\LAYOUTS\\",
    "\\microsoft shared\\Web Server Extensions\\16\\TEMPLATE\\LAYOUTS\\",
    "\\microsoft shared\\Web Server Extensions\\15\\TEMPLATE\\LAYOUTS\\",
    "\\TEMPLATE\\LAYOUTS\\",
    "\\_layouts\\",
]

SHELL_PROCESSES = {"cmd.exe", "powershell.exe", "bash", "sh", "zsh"}

# Mở rộng danh sách lệnh đáng ngờ (đã bao phủ 10 nhóm)
SUSPICIOUS_CMDS = [
    # Group 1: System commands
    "whoami", "hostname", "ipconfig", "systeminfo", "tasklist",
    # Group 2: Network recon
    "ping", "Test-NetConnection", "netstat", 
    # Group 3: DNS
    "nslookup", "Resolve-DnsName",
    # Group 4: File operations (create, delete, rename, edit)
    "del", "erase", "copy", "move", "rename", "upload",
    # Group 5: Registry
    "reg add", "reg delete", "reg query",
    # Group 6: Account management
    "net user", "net localgroup", "net group", "net accounts",
    # Group 7: Persistence
    "schtasks", "sc config", "sc create",
    # Group 8: Process management
    "taskkill",
    # Group 9 & 10: Payload & Download
    "certutil", "powershell -enc", "iex", "downloadstring", "wget", "curl",
    "nc", "ncat", "telnet", "bash -i", "sh -i",
    # Others
    "wmic", "vssadmin", "wevtutil", "ntdsutil"
]

# ==================== HÀM TIỆN ÍCH ====================
def calculate_entropy(text: str) -> float:
    """Tính entropy của chuỗi (dùng cho phát hiện DNS DGA)"""
    text = str(text)
    if len(text) < 3:
        return 0
    prob = [float(text.count(c)) / len(text) for c in set(text)]
    entropy = -sum(p * math.log2(p) for p in prob if p > 0)
    return entropy

# ==================== HÀM KIỂM TRA (MỚI & CŨ) ====================
def is_web_server_process(image: str) -> bool:
    if not image:
        return False
    base = os.path.basename(image).lower()
    return base in WEB_SERVER_PROCESSES

def is_webserver_for_child(image: str) -> bool:
    if not image:
        return False
    base = os.path.basename(image).lower()
    return base in WEBSERVER_PROCESSES_FOR_CHILD

def is_suspicious_child_process(image: str) -> bool:
    if not image:
        return False
    base = os.path.basename(image).lower()
    return base in SUSPICIOUS_CHILD_PROCESSES

def is_wsus_process(image: str) -> bool:
    if not image:
        return False
    base = os.path.basename(image).lower()
    return base in WSUS_PROCESS

def is_wsus_shell_child(image: str) -> bool:
    if not image:
        return False
    base = os.path.basename(image).lower()
    return base in WSUS_SUSPICIOUS_CHILD

def is_confluence_java_process(image: str) -> bool:
    if not image:
        return False
    image_lower = image.lower()
    return any(path in image_lower for path in CONFLUENCE_JAVA_PATHS)

def is_metasploit_payload(cmdline: str) -> bool:
    if not cmdline:
        return False
    cmdline_lower = cmdline.lower()
    has_classpath = "-classpath" in cmdline_lower or "-cp" in cmdline_lower
    has_payload = any(pattern in cmdline_lower for pattern in METASPLOIT_PAYLOAD_PATTERNS)
    return has_classpath and has_payload

def is_vmware_workspace_webshell_path(target: str) -> bool:
    if not target:
        return False
    target_lower = target.lower()
    return any(path in target_lower for path in VMWARE_WORKSPACE_PATHS)

def is_vmware_workspace_webshell(target: str) -> bool:
    if not target:
        return False
    target_lower = target.lower()
    if is_vmware_workspace_webshell_path(target) and target_lower.endswith(".jsp"):
        return True
    return False

def is_teamcity_payload_execution(cmdline: str) -> bool:
    if not cmdline:
        return False
    cmdline_lower = cmdline.lower()
    has_classpath = "-classpath" in cmdline_lower or "-cp" in cmdline_lower
    has_temp_spawn = "\\windows\\temp\\~spawn" in cmdline_lower or "\\temp\\~spawn" in cmdline_lower
    has_tmp_dir = ".tmp.dir" in cmdline_lower
    has_payload = ".payload" in cmdline_lower
    has_teamcity = "teamcity" in cmdline_lower
    
    if has_classpath and (has_temp_spawn or has_tmp_dir or has_payload or has_teamcity):
        return True
    if has_teamcity and (has_temp_spawn or has_tmp_dir):
        return True
    return False

def is_teamcity_plugin_file(target: str) -> bool:
    if not target:
        return False
    target_lower = target.lower()
    if TEAMCITY_PLUGIN_PATH in target_lower and target_lower.endswith(TEAMCITY_PLUGIN_EXT):
        return True
    return False

def is_exchange_webshell_path(target: str) -> bool:
    if not target:
        return False
    target_lower = target.lower()
    return any(path.lower() in target_lower for path in EXCHANGE_WEBSHELL_PATHS)

def is_sharepoint_webshell_path(target: str) -> bool:
    if not target:
        return False
    target_lower = target.lower()
    sharepoint_patterns = [
        "common files\\microsoft shared\\web server extensions",
        "microsoft shared\\web server extensions",
        "web server extensions",
        "template\\layouts",
        "_layouts\\",
    ]
    for pattern in sharepoint_patterns:
        if pattern in target_lower:
            if target_lower.endswith((".aspx", ".ashx")):
                return True
    return False

def is_suspicious_file(target: str) -> bool:
    if not target:
        return False
    target_lower = target.lower()
    
    if is_vmware_workspace_webshell(target):
        return True
    if is_teamcity_plugin_file(target):
        return True
    
    if any(target_lower.endswith(ext) for ext in SUSPICIOUS_FILE_EXT):
        return True
    if any(path in target_lower for path in SUSPICIOUS_WEB_DIRS):
        return True
    if any(pattern in target_lower for pattern in MOVEIT_PATTERNS):
        return True
    if any(name in target_lower for name in SHAREPOINT_WEBSHELL_NAMES):
        return True
    if any(name in target_lower for name in EXCHANGE_WEBSHELL_NAMES):
        return True
    if is_exchange_webshell_path(target):
        return True
    if is_sharepoint_webshell_path(target):
        return True
    
    is_webshell_ext = any(target_lower.endswith(ext) for ext in SUSPICIOUS_FILE_EXT)
    is_in_suspicious_dir = any(path in target_lower for path in SUSPICIOUS_WEB_DIRS)
    sharepoint_general = any([
        "web server extensions" in target_lower,
        "template\\layouts" in target_lower,
        "_layouts\\" in target_lower,
        "sharepoint" in target_lower,
    ])
    exchange_general = any([
        "httpproxy" in target_lower,
        "owa\\auth" in target_lower,
        "ecp\\" in target_lower,
        "exchange" in target_lower and "frontend" in target_lower,
    ])
    moveit_general = "moveittransfer" in target_lower or "moveit" in target_lower
    webshell_keywords = ["shell", "cmd", "exec", "upload", "webshell", "backdoor", "spinstall", "human"]
    has_suspicious_name = any(keyword in target_lower for keyword in webshell_keywords) and is_webshell_ext
    
    if is_webshell_ext and (is_in_suspicious_dir or sharepoint_general or exchange_general or moveit_general or has_suspicious_name):
        return True
    
    return False

def is_shell_process(image: str) -> bool:
    if not image:
        return False
    return os.path.basename(image).lower() in SHELL_PROCESSES

def has_suspicious_command(command: str) -> bool:
    if not command:
        return False
    cmd_lower = command.lower()
    return any(c in cmd_lower for c in SUSPICIOUS_CMDS)

# ========== CÁC HÀM KIỂM TRA MỚI CHO EVENT 3, 22, 23, 10, 7 ==========

def is_suspicious_network(dest_ip: str, dest_port: str) -> bool:
    """Phát hiện kết nối mạng đáng ngờ (Event 3)"""
    if not dest_ip:
        return False
    # Cổng đáng ngờ (C2, backdoor, ...)
    suspicious_ports = {4444, 5555, 6666, 7777, 8888, 1337, 31337, 8080, 8443, 53, 135, 445}
    try:
        port = int(dest_port) if dest_port else 0
    except:
        port = 0
    if port in suspicious_ports:
        return True
    # Kết nối đến IP public (không phải nội bộ) có thể là C2
    if not dest_ip.startswith(('10.', '172.16.', '192.168.', '127.', '169.254.')):
        return True
    return False

def is_suspicious_dns(query_name: str) -> bool:
    """Phát hiện truy vấn DNS đáng ngờ (Event 22)"""
    if not query_name:
        return False
    # Entropy cao → có thể là DGA
    if calculate_entropy(query_name) > 4.5:
        return True
    # TLD đáng ngờ
    suspicious_tlds = {'.tk', '.ml', '.ga', '.cf', '.top', '.xyz', '.zip', '.biz', '.info'}
    if any(query_name.lower().endswith(tld) for tld in suspicious_tlds):
        return True
    return False

def is_suspicious_file_delete(target: str) -> bool:
    """Phát hiện xóa file đáng ngờ (Event 23)"""
    if not target:
        return False
    target_lower = target.lower()
    # Xóa trong thư mục web
    web_dirs = ["\\wwwroot\\", "\\inetpub\\", "\\htdocs\\", "\\owa\\auth\\", "\\ecp\\"]
    if any(d in target_lower for d in web_dirs):
        return True
    # Xóa file web shell
    if target_lower.endswith((".aspx", ".ashx", ".php", ".jsp", ".war", ".cgi")):
        return True
    return False

def is_suspicious_process_access(target_image: str, granted_access: str) -> bool:
    """Phát hiện truy cập tiến trình nguy hiểm (Event 10)"""
    if not target_image:
        return False
    critical = ["lsass.exe", "winlogon.exe", "csrss.exe", "services.exe", "wininit.exe", "svchost.exe"]
    if os.path.basename(target_image).lower() in critical:
        return True
    # Quyền truy cập nguy hiểm (Terminate, CreateThread, VmOperation, ...)
    dangerous = ["0x1F", "0x1000", "0x10", "0x8", "0x2"]
    return any(acc in granted_access for acc in dangerous)

def is_suspicious_dll_load(image_loaded: str) -> bool:
    """Phát hiện nạp DLL đáng ngờ (Event 7)"""
    if not image_loaded:
        return False
    # DLL từ thư mục tạm
    temp_paths = ["\\temp\\", "\\appdata\\local\\temp\\", "\\programdata\\"]
    if any(p in image_loaded.lower() for p in temp_paths):
        return True
    # Tên DLL đáng ngờ
    suspicious_names = ["payload", "meterpreter", "shell", "beacon", "cobalt"]
    return any(name in image_loaded.lower() for name in suspicious_names)

# ==================== HÀM TRÍCH XUẤT TỪ MESSAGE ====================
def extract_field_from_message(message: str, field: str) -> str:
    pattern = rf"{field}:\s*(.+?)(?:\r\n|\n|$)"
    match = re.search(pattern, message)
    if match:
        return match.group(1).strip()
    return ""

def extract_fields_from_message(message: str) -> dict:
    if not message:
        return {}
    return {
        "Image": extract_field_from_message(message, "Image"),
        "ParentImage": extract_field_from_message(message, "ParentImage"),
        "User": extract_field_from_message(message, "User"),
        "CommandLine": extract_field_from_message(message, "CommandLine"),
        "TargetObject": extract_field_from_message(message, "TargetObject"),
        "QueryName": extract_field_from_message(message, "QueryName"),
        "DestinationIp": extract_field_from_message(message, "DestinationIp"),
        "DestinationPort": extract_field_from_message(message, "DestinationPort"),
        "TargetFilename": extract_field_from_message(message, "TargetFilename"),
        "ProcessGuid": extract_field_from_message(message, "ProcessGuid"),
        "ParentProcessGuid": extract_field_from_message(message, "ParentProcessGuid"),
    }

# ==================== CHUẨN HÓA EVENT ====================
def normalize_event(ev: dict) -> dict:
    result = {}
    
    if 'EventID' in ev and 'ProcessGuid' in ev:
        return ev
    
    if 'Event' in ev:
        event_obj = ev['Event']
        if 'System' in event_obj:
            sys = event_obj['System']
            result['EventID'] = sys.get('EventID')
            result['ProcessGuid'] = sys.get('ProcessGuid', '')
            result['ParentProcessGuid'] = sys.get('ParentProcessGuid', '')
            result['Computer'] = sys.get('Computer', '')
            result['TimeCreated'] = sys.get('TimeCreated', {}).get('@SystemTime', '') if isinstance(sys.get('TimeCreated'), dict) else ''
        if 'EventData' in event_obj:
            ed = event_obj['EventData']
            if 'Data' in ed and isinstance(ed['Data'], list):
                for item in ed['Data']:
                    if isinstance(item, dict):
                        name = item.get('@Name', '')
                        value = item.get('#text', '')
                        result[name] = value
        return result
    
    if 'event' in ev and isinstance(ev['event'], dict):
        inner_event = ev['event']
        return normalize_event(inner_event)
    
    if 'Id' in ev:
        result['EventID'] = str(ev['Id'])
        msg = ev.get('Message', '')
        if msg:
            fields = extract_fields_from_message(msg)
            result.update(fields)
        for f in ['Image', 'ParentImage', 'User', 'CommandLine', 'TargetObject',
                  'QueryName', 'DestinationIp', 'DestinationPort', 'TargetFilename',
                  'ProcessGuid', 'ParentProcessGuid', 'ProcessId', 'ThreadId',
                  'MachineName', 'LogName', 'ProviderName', 'TaskDisplayName',
                  'Level', 'Task', 'Keywords']:
            if f in ev:
                result[f] = ev[f]
        return result
    
    if any(k in ev for k in ['Image', 'ProcessGuid', 'ParentImage', 'CommandLine']):
        return ev
    
    return result

# ==================== ĐỌC FILE ====================
def load_dataset(json_path: str) -> List[Dict]:
    events = []
    encodings = ['utf-8-sig', 'utf-8', 'utf-16', 'utf-16-le', 'utf-16-be', 'cp1252', 'latin-1']
    content = None
    for enc in encodings:
        try:
            with open(json_path, 'r', encoding=enc) as f:
                content = f.read()
            break
        except UnicodeDecodeError:
            continue
    if content is None:
        with open(json_path, 'rb') as f:
            raw = f.read()
            if raw.startswith(b'\xfe\xff') or raw.startswith(b'\xff\xfe'):
                content = raw.decode('utf-16')
            else:
                content = raw.decode('utf-8', errors='ignore')
    if not content:
        return []
    content = content.strip()
    if content.startswith('\ufeff'):
        content = content[1:]

    def extract_time_created(item):
        if 'TimeCreated' in item:
            return item['TimeCreated']
        if 'Event' in item and isinstance(item['Event'], dict):
            sys = item['Event'].get('System', {})
            if 'TimeCreated' in sys:
                tc = sys['TimeCreated']
                if isinstance(tc, dict):
                    return tc.get('@SystemTime', '')
                return tc
        if 'event' in item and isinstance(item['event'], dict):
            inner = item['event']
            if 'Event' in inner:
                sys = inner['Event'].get('System', {})
                if 'TimeCreated' in sys:
                    tc = sys['TimeCreated']
                    if isinstance(tc, dict):
                        return tc.get('@SystemTime', '')
                    return tc
        for key in ['@timestamp', 'timestamp', 'UtcTime', 'Time']:
            if key in item:
                return item[key]
        return None

    try:
        data = json.loads(content)
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    time_created = extract_time_created(item)
                    normalized = normalize_event(item)
                    if normalized:
                        if time_created is not None:
                            normalized['TimeCreated'] = time_created
                        events.append(normalized)
            return events
        elif isinstance(data, dict):
            time_created = extract_time_created(data)
            normalized = normalize_event(data)
            if normalized:
                if time_created is not None:
                    normalized['TimeCreated'] = time_created
                events.append(normalized)
            return events
    except json.JSONDecodeError:
        pass

    lines = content.split('\n')
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            time_created = extract_time_created(obj)
            normalized = normalize_event(obj)
            if normalized:
                if time_created is not None:
                    normalized['TimeCreated'] = time_created
                events.append(normalized)
        except json.JSONDecodeError:
            pass

    if not events:
        for match in re.finditer(r'\{[^{}]*\}', content):
            try:
                obj = json.loads(match.group())
                time_created = extract_time_created(obj)
                normalized = normalize_event(obj)
                if normalized:
                    if time_created is not None:
                        normalized['TimeCreated'] = time_created
                    events.append(normalized)
            except:
                pass

    return events

# ==================== GÁN NHÃN ====================
def label_attacks(events: List[Dict]) -> List[str]:
    process_info = {}
    file_creations = []
    process_creations = []
    logon_events = []

    # Theo dõi số cổng kết nối cho phát hiện port scan
    port_scan_tracker = defaultdict(set)

    for ev in events:
        pid = ev.get("ProcessGuid")
        event_id = ev.get("EventID")
        channel = ev.get("Channel", "")
        
        if str(event_id) == "1":
            parent_pid = ev.get("ParentProcessGuid", "")
            image = ev.get("Image", "")
            cmd = ev.get("CommandLine", "")
            parent_image = ev.get("ParentImage", "")
            
            process_creations.append((pid, parent_pid, image, cmd, ev))
            if pid not in process_info:
                process_info[pid] = {}
            process_info[pid]['image'] = image
            process_info[pid]['parent_guid'] = parent_pid
            process_info[pid]['is_web_server'] = is_web_server_process(image)
            
            if is_suspicious_child_process(image) and is_webserver_for_child(parent_image):
                process_info[pid]['is_shell_from_webserver'] = True
                process_info[pid]['parent_webserver'] = parent_image
            if is_wsus_shell_child(image) and is_wsus_process(parent_image):
                process_info[pid]['is_wsus_shell'] = True
            if is_confluence_java_process(image) and is_metasploit_payload(cmd):
                process_info[pid]['is_confluence_metasploit'] = True
            if is_teamcity_payload_execution(cmd):
                process_info[pid]['is_teamcity_payload'] = True
            if has_suspicious_command(cmd):
                process_info[pid]['has_suspicious_cmd'] = True
        
        elif str(event_id) == "11":
            target = ev.get("TargetFilename", "")
            image = ev.get("Image", "")
            file_creations.append((pid, target, ev))
            if pid not in process_info:
                process_info[pid] = {}
            process_info[pid]['image'] = image
            process_info[pid]['is_web_server'] = is_web_server_process(image)
            
            if is_suspicious_file(target):
                process_info[pid]['is_webshell_file_created'] = True
            if is_vmware_workspace_webshell(target):
                process_info[pid]['is_vmware_webshell'] = True
            if is_teamcity_plugin_file(target):
                process_info[pid]['is_teamcity_plugin'] = True
        
        elif str(event_id) in ("12", "13", "14"):
            target_obj = ev.get("TargetObject", "")
            image = ev.get("Image", "")
            if target_obj and "\\Run" in target_obj and ("powershell" in image.lower() or "cmd" in image.lower()):
                if pid not in process_info:
                    process_info[pid] = {}
                process_info[pid]['is_registry_persistence'] = True
        
        elif str(event_id) in ("4624", "4648"):
            logon_type = ev.get("LogonType")
            user_sid = ev.get("TargetUserSid", "")
            logon_events.append((pid, logon_type, user_sid, ev))

        # ========== CÁC EVENT MỚI ==========
        elif str(event_id) == "3":  # Network connection
            dest_ip = ev.get("DestinationIp", "")
            dest_port = ev.get("DestinationPort", "")
            if pid and is_suspicious_network(dest_ip, dest_port):
                if pid not in process_info:
                    process_info[pid] = {}
                process_info[pid]['is_suspicious_network'] = True
                # Port scan tracking
                if dest_port and dest_port.isdigit():
                    port_scan_tracker[pid].add(dest_port)
                    if len(port_scan_tracker[pid]) > 10:  # ngưỡng scan
                        process_info[pid]['is_port_scan'] = True

        elif str(event_id) == "22":  # DNS Query
            query_name = ev.get("QueryName", "")
            if pid and is_suspicious_dns(query_name):
                if pid not in process_info:
                    process_info[pid] = {}
                process_info[pid]['is_suspicious_dns'] = True

        elif str(event_id) == "23":  # File Delete
            target = ev.get("TargetFilename", "")
            if pid and is_suspicious_file_delete(target):
                if pid not in process_info:
                    process_info[pid] = {}
                process_info[pid]['is_suspicious_delete'] = True

        elif str(event_id) == "10":  # Process Access
            target_image = ev.get("TargetImage", "")
            granted_access = ev.get("GrantedAccess", "")
            if pid and is_suspicious_process_access(target_image, granted_access):
                if pid not in process_info:
                    process_info[pid] = {}
                process_info[pid]['is_suspicious_process_access'] = True

        elif str(event_id) == "7":  # Image Load (DLL)
            image_loaded = ev.get("ImageLoaded", "")
            if pid and is_suspicious_dll_load(image_loaded):
                if pid not in process_info:
                    process_info[pid] = {}
                process_info[pid]['is_suspicious_dll_load'] = True

    # ========== XÁC ĐỊNH TẬP ATTACK_PROCESSES ==========
    attack_processes = set()

    # Web server spawn shell (Event 1)
    for pid, parent_pid, image, cmd, ev in process_creations:
        if is_shell_process(image) and parent_pid in process_info and process_info[parent_pid].get('is_web_server', False):
            attack_processes.add(pid)
            attack_processes.add(parent_pid)
    
    # File creation webshell (Event 11)
    for pid, target, ev in file_creations:
        if is_suspicious_file(target):
            attack_processes.add(pid)
            if pid in process_info and process_info[pid].get('is_web_server', False):
                attack_processes.add(pid)
    
    # Các rule khác (bao gồm các cờ mới)
    for pid, info in process_info.items():
        if (info.get('is_shell_from_webserver', False) or
            info.get('is_wsus_shell', False) or
            info.get('is_confluence_metasploit', False) or
            info.get('is_teamcity_payload', False) or
            info.get('has_suspicious_cmd', False) or
            info.get('is_registry_persistence', False) or
            info.get('is_vmware_webshell', False) or
            info.get('is_teamcity_plugin', False) or
            info.get('is_suspicious_network', False) or
            info.get('is_suspicious_dns', False) or
            info.get('is_suspicious_delete', False) or
            info.get('is_suspicious_process_access', False) or
            info.get('is_suspicious_dll_load', False) or
            info.get('is_port_scan', False)):
            attack_processes.add(pid)
            if info.get('parent_guid'):
                attack_processes.add(info['parent_guid'])
    
    # Logon bất thường
    for pid, logon_type, user_sid, ev in logon_events:
        if user_sid and user_sid.endswith("-500") and logon_type in (3, 10):
            if pid in attack_processes or (pid in process_info and process_info[pid].get('parent_guid') in attack_processes):
                attack_processes.add(pid)
    
    # Lan tỏa nhãn
    children_map = defaultdict(list)
    for pid, parent_pid, _, _, _ in process_creations:
        if parent_pid:
            children_map[parent_pid].append(pid)
    
    queue = list(attack_processes)
    visited = set(attack_processes)
    while queue:
        current = queue.pop()
        for child in children_map.get(current, []):
            if child not in visited:
                visited.add(child)
                queue.append(child)
    attack_processes = visited

    labels = []
    for ev in events:
        pid = ev.get("ProcessGuid")
        if pid and pid in attack_processes:
            labels.append("attack")
        else:
            labels.append("normal")
    return labels

# ==================== GHI FILE ====================
def save_labeled_events(events: List[Dict], labels: List[str], output_json: str):
    output_data = []
    for ev, lbl in zip(events, labels):
        new_ev = ev.copy()
        new_ev['label'] = lbl
        output_data.append(new_ev)
    with open(output_json, 'w', encoding='utf-8') as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    print(f"    Đã ghi JSON: {os.path.basename(output_json)} ({len(output_data)} events)")

def save_labeled_events_csv(events: List[Dict], labels: List[str], output_csv: str):
    if not events:
        return
    all_keys = set()
    for ev in events:
        all_keys.update(ev.keys())
    all_keys = sorted(all_keys)
    fieldnames = all_keys + ['label']
    with open(output_csv, 'w', newline='', encoding='utf-8-sig') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames, restval='')
        writer.writeheader()
        for ev, lbl in zip(events, labels):
            row = {}
            for k in all_keys:
                v = ev.get(k, '')
                if isinstance(v, (dict, list)):
                    row[k] = json.dumps(v, ensure_ascii=False)
                else:
                    row[k] = v
            row['label'] = lbl
            writer.writerow(row)
    print(f"    Đã ghi CSV: {os.path.basename(output_csv)}")

# ==================== XỬ LÝ FILE ====================
def process_single_file(input_path: str, output_dir: str):
    print(f"\n📄 Đang xử lý: {os.path.basename(input_path)}")
    try:
        events = load_dataset(input_path)
        print(f"    Số sự kiện: {len(events)}")
        if not events:
            print("    ⚠️ Không có sự kiện hợp lệ.")
            return
        labels = label_attacks(events)
        attack_count = sum(1 for lbl in labels if lbl == 'attack')
        normal_count = len(events) - attack_count
        print(f"    📊 Kết quả: {attack_count} attack, {normal_count} normal")
        base_name = os.path.splitext(os.path.basename(input_path))[0]
        output_json = os.path.join(output_dir, f"{base_name}_labeled.json")
        output_csv = os.path.join(output_dir, f"{base_name}_labeled.csv")
        save_labeled_events(events, labels, output_json)
        save_labeled_events_csv(events, labels, output_csv)
    except Exception as e:
        print(f"    ❌ Lỗi: {e}")

def process_directory(input_dir: str, output_dir: str, pattern: str = "*.json"):
    os.makedirs(output_dir, exist_ok=True)
    json_files = glob.glob(os.path.join(input_dir, pattern))
    if not json_files:
        print(f"❌ Không tìm thấy file nào với pattern: {pattern}")
        return
    print(f"🔍 Tìm thấy {len(json_files)} file JSON")
    print(f"📁 Thư mục đầu ra: {output_dir}")
    for json_file in json_files:
        process_single_file(json_file, output_dir)
    print("\n✅ Hoàn thành!")

# ==================== MAIN ====================
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Gán nhãn cho log Sysmon (attack/normal)")
    parser.add_argument("input", help="Đường dẫn đến file JSON hoặc thư mục chứa các file JSON")
    parser.add_argument("-o", "--output", help="Thư mục đầu ra (mặc định: tạo thư mục con 'labeled_output')")
    parser.add_argument("--pattern", default="*.json", help="Pattern file (mặc định: *.json)")
    args = parser.parse_args()

    input_path = args.input
    if args.output:
        output_dir = args.output
    else:
        if os.path.isdir(input_path):
            output_dir = os.path.join(input_path, "labeled_output")
        else:
            output_dir = os.path.join(os.path.dirname(input_path), "labeled_output")
    os.makedirs(output_dir, exist_ok=True)

    if os.path.isdir(input_path):
        process_directory(input_path, output_dir, args.pattern)
    else:
        process_single_file(input_path, output_dir)