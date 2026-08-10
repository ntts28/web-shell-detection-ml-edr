import json
import csv
from typing import List, Dict, Tuple
from collections import defaultdict
import os
import glob

# ==================== CẤU HÌNH ====================
# Các tiến trình web server
WEB_SERVER_PROCESSES = {
    "w3wp.exe", "nginx.exe", "httpd.exe", "apache.exe", "php-cgi.exe", 
    "tomcat.exe", "tomcat6.exe", "tomcat9.exe",
    "MSExchangeHMWorker.exe", "umservice.exe", "umworkerprocess.exe",
    "WsusService.exe", "mmc.exe",
}

# Web server processes cho child process detection (Splunk rule)
WEBSERVER_PROCESSES_FOR_CHILD = {
    "w3wp.exe", "httpd.exe", "nginx.exe", "php.exe", "php-cgi.exe",
    "tomcat.exe", "tomcat6.exe", "tomcat9.exe", "javaw.exe",
}

# Suspicious child processes (Splunk rule)
SUSPICIOUS_CHILD_PROCESSES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe", "zsh.exe",
    "net.exe", "net1.exe", "whoami.exe", "ipconfig.exe", "systeminfo.exe",
    "tasklist.exe", "netstat.exe", "nslookup.exe", "ping.exe", "tracert.exe",
    "certutil.exe", "bitsadmin.exe", "cscript.exe", "wscript.exe", "rundll32.exe",
    "reg.exe", "sc.exe", "schtasks.exe", "vssadmin.exe", "wevtutil.exe",
    "wmic.exe", "wusa.exe", "dsquery.exe", "nltest.exe", "ntdsutil.exe",
}

# ===== WSUS Spawning Shell (CVE-2025-59287) =====
WSUS_PROCESS = {"wsusservice.exe", "mmc.exe"}
WSUS_SUSPICIOUS_CHILD = {"cmd.exe", "powershell.exe", "pwsh.exe"}

# ===== Metasploit Confluence Plugin Execution =====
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

# ===== VMware Workspace ONE Web Shell (CVE-2022-22954) =====
VMWARE_WORKSPACE_PATHS = [
    "\\vmware\\horizon\\workspace\\webapps\\",
    "/vmware/horizon/workspace/webapps/",
]

# ===== TeamCity Payload Execution from Temp Directory =====
TEAMCITY_PAYLOAD_PATTERNS = [
    "-classpath",
    "\\windows\\temp\\~spawn",
    ".tmp.dir",
    ".payload",
    "teamcity",
]

# ===== TeamCity Plugin Installed =====
TEAMCITY_PLUGIN_PATH = "\\programdata\\jetbrains\\teamcity\\plugins\\"
TEAMCITY_PLUGIN_EXT = ".zip"

# Đuôi file web shell nguy hiểm
SUSPICIOUS_FILE_EXT = {".aspx", ".ashx", ".asmx", ".asp", ".php", ".jsp", ".jspx", ".war", ".cgi"}

# MOVEit patterns
MOVEIT_PATTERNS = ["human.aspx", "human2.aspx"]

# SharePoint patterns (CVE-2025-53770 - ToolShell)
SHAREPOINT_WEBSHELL_NAMES = ["spinstall0.aspx", "spinstall.aspx", "toolshell.aspx"]

# Exchange patterns (ProxyShell/ProxyNotShell)
EXCHANGE_WEBSHELL_NAMES = ["webshell.aspx", "shell.aspx", "msExchUCVoiceMailSettings.aspx"]

# Thư mục web nhạy cảm
SUSPICIOUS_WEB_DIRS = [
    "\\inetpub\\", "\\wwwroot\\", "\\owa\\auth\\", "\\ecp\\",
    "\\aspnet_client\\", "\\frontend\\", "\\backend\\", "\\exchange\\",
    "\\htdocs\\", "\\public_html\\",
]

# Exchange-specific paths
EXCHANGE_WEBSHELL_PATHS = [
    "\\HttpProxy\\owa\\auth\\",
    "\\inetpub\\wwwroot\\aspnet_client\\",
    "\\HttpProxy\\OAB\\",
]

# SharePoint-specific paths
SHAREPOINT_WEBSHELL_PATHS = [
    "\\Common Files\\Microsoft Shared\\Web Server Extensions\\16\\TEMPLATE\\LAYOUTS\\",
    "\\Common Files\\Microsoft Shared\\Web Server Extensions\\15\\TEMPLATE\\LAYOUTS\\",
    "\\microsoft shared\\Web Server Extensions\\16\\TEMPLATE\\LAYOUTS\\",
    "\\microsoft shared\\Web Server Extensions\\15\\TEMPLATE\\LAYOUTS\\",
    "\\TEMPLATE\\LAYOUTS\\",
    "\\_layouts\\",
]

# Các shell process
SHELL_PROCESSES = {"cmd.exe", "powershell.exe", "bash", "sh", "zsh"}

# Các lệnh đáng ngờ
SUSPICIOUS_CMDS = [
    "whoami", "net user", "systeminfo", "certutil", "powershell -enc", "iex",
    "downloadstring", "wget", "curl", "nc", "ncat", "telnet", "bash -i", "sh -i",
]

# ==================== HÀM PHỤ TRỢ ====================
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
    """Kiểm tra có phải Confluence Java process không"""
    if not image:
        return False
    image_lower = image.lower()
    return any(path in image_lower for path in CONFLUENCE_JAVA_PATHS)

def is_metasploit_payload(cmdline: str) -> bool:
    """Kiểm tra command line có chứa Metasploit payload không"""
    if not cmdline:
        return False
    cmdline_lower = cmdline.lower()
    has_classpath = "-classpath" in cmdline_lower or "-cp" in cmdline_lower
    has_payload = any(pattern in cmdline_lower for pattern in METASPLOIT_PAYLOAD_PATTERNS)
    return has_classpath and has_payload

def is_vmware_workspace_webshell_path(target: str) -> bool:
    """Kiểm tra file có nằm trong đường dẫn VMware Workspace ONE không"""
    if not target:
        return False
    target_lower = target.lower()
    return any(path in target_lower for path in VMWARE_WORKSPACE_PATHS)

def is_vmware_workspace_webshell(target: str) -> bool:
    """Kiểm tra file có phải web shell VMware Workspace ONE không"""
    if not target:
        return False
    target_lower = target.lower()
    if is_vmware_workspace_webshell_path(target) and target_lower.endswith(".jsp"):
        return True
    return False

def is_teamcity_payload_execution(cmdline: str) -> bool:
    """Kiểm tra command line có chứa TeamCity payload pattern không"""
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
    """Kiểm tra file có phải TeamCity plugin zip không"""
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
    
    # VMware Workspace ONE Web Shell
    if is_vmware_workspace_webshell(target):
        return True
    
    # TeamCity Plugin Installed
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
    
    # Phần bao quát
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

# ==================== GÁN NHÃN ====================
def label_attacks(events: List[Dict]) -> List[str]:
    # Chỉ debug khi file có ít hơn 100 events
    
    
    process_info = {}
    file_creations = []
    process_creations = []
    logon_events = []

    for ev in events:
        pid = ev.get("ProcessGuid")
        event_id = ev.get("EventID")
        channel = ev.get("Channel", "")
        
        # Process Creation (EventID 1)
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
            
            # Phát hiện web server spawn shell (Splunk rule)
            if is_suspicious_child_process(image) and is_webserver_for_child(parent_image):
                process_info[pid]['is_shell_from_webserver'] = True
                process_info[pid]['parent_webserver'] = parent_image
                
            # Phát hiện WSUS spawning shell (CVE-2025-59287)
            if is_wsus_shell_child(image) and is_wsus_process(parent_image):
                process_info[pid]['is_wsus_shell'] = True
                process_info[pid]['wsus_parent'] = parent_image
                
            # Phát hiện Metasploit Confluence Plugin Execution
            if is_confluence_java_process(image) and is_metasploit_payload(cmd):
                process_info[pid]['is_confluence_metasploit'] = True
                
            # Phát hiện TeamCity Payload Execution
            if is_teamcity_payload_execution(cmd):
                process_info[pid]['is_teamcity_payload'] = True
                
        
        # File Creation (EventID 11)
        elif str(event_id) == "11":
            target = ev.get("TargetFilename", "")
            image = ev.get("Image", "")
            file_creations.append((pid, target, ev))
            if pid not in process_info:
                process_info[pid] = {}
            process_info[pid]['image'] = image
            process_info[pid]['is_web_server'] = is_web_server_process(image)
            
            # Phát hiện VMware Workspace ONE web shell
            if is_vmware_workspace_webshell(target):
                process_info[pid]['is_vmware_webshell'] = True
                
            
            # Phát hiện TeamCity Plugin Installed
            if is_teamcity_plugin_file(target):
                process_info[pid]['is_teamcity_plugin'] = True
                
            
            
        
        # Logon Events (4624, 4648)
        elif str(event_id) in ("4624", "4648"):
            logon_type = ev.get("LogonType")
            user_sid = ev.get("TargetUserSid", "")
            logon_events.append((pid, logon_type, user_sid, ev))
    
    # Bước 2: Xác định các ProcessGuid có hành vi tấn công
    attack_processes = set()

    # 2.1 Web server sinh ra shell
    for pid, parent_pid, image, cmd, ev in process_creations:
        if is_shell_process(image) and parent_pid in process_info and process_info[parent_pid].get('is_web_server', False):
            attack_processes.add(pid)
            attack_processes.add(parent_pid)
    
    # 2.2 Tạo file web shell
    for pid, target, ev in file_creations:
        if is_suspicious_file(target):
            attack_processes.add(pid)
            if pid in process_info and process_info[pid].get('is_web_server', False):
                attack_processes.add(pid)
    
    # 2.2.1 Web server spawn shell (từ Splunk rule)
    for pid, info in process_info.items():
        if info.get('is_shell_from_webserver', False):
            attack_processes.add(pid)
            if info.get('parent_guid'):
                attack_processes.add(info['parent_guid'])
            
    
    # 2.2.2 WSUS spawning shell (CVE-2025-59287)
    for pid, info in process_info.items():
        if info.get('is_wsus_shell', False):
            attack_processes.add(pid)
            if info.get('parent_guid'):
                attack_processes.add(info['parent_guid'])
            
    
    # 2.2.3 Metasploit Confluence Plugin Execution
    for pid, info in process_info.items():
        if info.get('is_confluence_metasploit', False):
            attack_processes.add(pid)
            if info.get('parent_guid'):
                attack_processes.add(info['parent_guid'])
            
    
    # 2.2.4 VMware Workspace ONE Web Shell
    for pid, info in process_info.items():
        if info.get('is_vmware_webshell', False):
            attack_processes.add(pid)
            if info.get('parent_guid'):
                attack_processes.add(info['parent_guid'])
            
    
    # 2.2.5 TeamCity Payload Execution
    for pid, info in process_info.items():
        if info.get('is_teamcity_payload', False):
            attack_processes.add(pid)
            if info.get('parent_guid'):
                attack_processes.add(info['parent_guid'])
    
    
    # 2.2.6 TeamCity Plugin Installed
    for pid, info in process_info.items():
        if info.get('is_teamcity_plugin', False):
            attack_processes.add(pid)
            if info.get('parent_guid'):
                attack_processes.add(info['parent_guid'])
            
    
    # 2.3 Logon bất thường kết hợp
    for pid, logon_type, user_sid, ev in logon_events:
        if user_sid and user_sid.endswith("-500") and logon_type in (3, 10):
            if pid in attack_processes or (pid in process_info and process_info[pid].get('parent_guid') in attack_processes):
                attack_processes.add(pid)
    
    # 2.4 Xây dựng cây tiến trình để lan tỏa nhãn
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

    # Bước 3: Gán nhãn cho từng event
    labels = []
    for ev in events:
        pid = ev.get("ProcessGuid")
        if pid and pid in attack_processes:
            labels.append("attack")
        else:
            labels.append("normal")
    
    
    
    return labels

# ==================== CHUẨN HÓA DỮ LIỆU ====================
def normalize_event(ev: dict) -> dict:
    result = {}
    
    # Trường hợp 1: JSON đã phẳng (có EventID ở root)
    if 'EventID' in ev:
        return ev
    
    # Trường hợp 2: Cấu trúc { "Event": { "System": {...}, "EventData": {...} } }
    if 'Event' in ev:
        event_obj = ev['Event']
        
        # Trường hợp 2a: Có System (cấu trúc đầy đủ)
        if 'System' in event_obj:
            sys = event_obj['System']
            result['EventID'] = sys.get('EventID')
            result['ProcessGuid'] = sys.get('ProcessGuid', '')
            result['ParentProcessGuid'] = sys.get('ParentProcessGuid', '')
            result['Computer'] = sys.get('Computer', '')
            result['TimeCreated'] = sys.get('TimeCreated', {}).get('@SystemTime', '') if isinstance(sys.get('TimeCreated'), dict) else ''
        
        # Trường hợp 2b: KHÔNG có System (cấu trúc đơn giản như line 5, 9)
        else:
            result['EventID'] = event_obj.get('EventID')
            result['ProcessGuid'] = event_obj.get('ProcessGuid', '')
            result['ParentProcessGuid'] = event_obj.get('ParentProcessGuid', '')
            result['Computer'] = event_obj.get('Computer', '')
            result['TimeCreated'] = event_obj.get('TimeCreated', '')
            result['Image'] = event_obj.get('Image', '')
            result['CommandLine'] = event_obj.get('CommandLine', '')
            result['User'] = event_obj.get('User', '')
        
        # Lấy từ EventData (nếu có)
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
    
    return ev

# ==================== ĐỌC/GHI DỮ LIỆU ====================
def load_dataset(json_path: str) -> List[Dict]:
    events = []
    with open(json_path, 'r', encoding='utf-8') as f:
        content = f.read().strip()
        
        if content.startswith('['):
            data = json.loads(content)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        normalized = normalize_event(item)
                        if normalized:
                            events.append(normalized)
                return events
        
        lines = content.split('\n')
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                normalized = normalize_event(obj)
                if normalized:
                    events.append(normalized)
            except:
                pass
    
    return events

def save_labeled_events(events: List[Dict], labels: List[str], output_json: str):
    output_data = []
    for ev, lbl in zip(events, labels):
        new_ev = ev.copy()
        new_ev['label'] = lbl
        output_data.append(new_ev)
    
    with open(output_json, 'w', encoding='utf-8') as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    
    print(f"    Đã ghi JSON: {os.path.basename(output_json)} ({len(output_data)} events)")

 

def process_single_file(input_path: str, output_dir: str):
    print(f"\n Đang xử lý: {os.path.basename(input_path)}")
    
    try:
        events = load_dataset(input_path)
        print(f"    Số sự kiện: {len(events)}")
        
        if len(events) == 0:
            print(f"    Bỏ qua: không có sự kiện hợp lệ")
            return
        
        labels = label_attacks(events)
        attack_count = sum(1 for lbl in labels if lbl == 'attack')
        normal_count = len(events) - attack_count
        print(f"     Kết quả: {attack_count} attack, {normal_count} normal")
        
        base_name = os.path.splitext(os.path.basename(input_path))[0]
        output_json = os.path.join(output_dir, f"{base_name}_labeled.json")
        
        
        save_labeled_events(events, labels, output_json)
        
    except Exception as e:
        print(f"    Lỗi xử lý file {input_path}: {e}")

def process_directory(input_dir: str, output_dir: str, pattern: str = "*.json"):
    os.makedirs(output_dir, exist_ok=True)
    
    search_pattern = os.path.join(input_dir, pattern)
    json_files = glob.glob(search_pattern)
    
    if not json_files:
        print(f" Không tìm thấy file nào với pattern: {search_pattern}")
        return
    
    print(f" Tìm thấy {len(json_files)} file JSON trong '{input_dir}'")
    print(f" Thư mục đầu ra: '{output_dir}'")
    print("=" * 60)
    
    for json_file in json_files:
        process_single_file(json_file, output_dir)
    
    print("\n" + "=" * 60)
    print(f" Hoàn thành! Đã xử lý {len(json_files)} file")
    print(f" Kết quả được lưu trong: {os.path.abspath(output_dir)}")

# ==================== MAIN ====================
if __name__ == "__main__":
    INPUT_DIRECTORY = "json_output"
    OUTPUT_DIRECTORY = "labeled_output"
    FILE_PATTERN = "*.json"
    
    print(" BẮT ĐẦU XỬ LÝ HÀNG LOẠT FILE JSON")
    print(f" Thư mục đầu vào: {os.path.abspath(INPUT_DIRECTORY)}")
    print(f" Pattern: {FILE_PATTERN}")
    
    process_directory(INPUT_DIRECTORY, OUTPUT_DIRECTORY, FILE_PATTERN)