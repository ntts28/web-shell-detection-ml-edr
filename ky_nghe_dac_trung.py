import json
import pandas as pd
import numpy as np
import warnings
from collections import defaultdict, deque
import re
import glob     
import os
import math
import hashlib
from datetime import datetime
warnings.filterwarnings('ignore')

# ============================================================================
# ============================================================================
# NHÓM 1: ĐẶC TRƯNG TIẾN TRÌNH (PROCESS FEATURES)
# ============================================================================
# ============================================================================

# ----------------------------------------------------------------------------
# HÀM XỬ LÝ AN TOÀN (DÙNG CHUNG CHO CẢ 3 NHÓM)
# ----------------------------------------------------------------------------

def safe_str(value, max_len=None):
    """Chuyển đổi an toàn thành string, xử lý NaN"""
    if pd.isna(value) or value is None:
        return ""
    result = str(value)
    if max_len and len(result) > max_len:
        result = result[:max_len]
    return result


# ----------------------------------------------------------------------------
# HÀM ĐỌC FILE JSON (DÙNG CHUNG)
# ----------------------------------------------------------------------------
def extract_nested_data(obj: dict) -> dict:
    """Giải nén hoàn toàn dữ liệu từ cấu trúc JSON lồng nhau của Sysmon"""
    if "Properties" in obj and "Message" in obj:

        result = {}

        result["EventID"] = obj.get("Id", 0)
        result["TimeCreated"] = obj.get("TimeCreated", "")

        msg = obj.get("Message", "")

        import re

        # def get_field(name):
        #     m = re.search(rf"{name}:\s*(.+)", msg)
        #     return m.group(1).strip() if m else ""
        def get_field(name):
            m = re.search(
                rf"{re.escape(name)}:\s*([^\r\n]*)",
                msg
            )
            return m.group(1).strip() if m else ""

        
        result["ProcessGuid"] = get_field("ProcessGuid")
        result["ParentProcessGuid"] = get_field("ParentProcessGuid")
        result["Image"] = get_field("Image")
        result["CommandLine"] = get_field("CommandLine")

        # File event
        result["TargetFilename"] = get_field("TargetFilename")

        # Registry event
        if not result["TargetFilename"]:
            result["TargetFilename"] = get_field("TargetObject")

        # Network event
        result["DestinationIp"] = get_field("DestinationIp")
        result["DestinationPort"] = get_field("DestinationPort")
        result["Protocol"] = get_field("Protocol")
        result["Initiated"] = get_field("Initiated")

        return result
        
    # KIỂM TRA: Nếu đã là dạng flat (có EventID ở cấp cao nhất)
    if 'EventID' in obj:
        # Giữ nguyên tất cả các trường
        result = obj.copy()
        # Đảm bảo có các trường cần thiết
        if 'Image' not in result:
            result['Image'] = ''
        if 'CommandLine' not in result:
            result['CommandLine'] = ''
        if 'TargetFilename' not in result:
            result['TargetFilename'] = ''
        if 'ProcessGuid' not in result:
            result['ProcessGuid'] = ''
        if 'ParentProcessGuid' not in result:
            result['ParentProcessGuid'] = ''
        return result
    
    # Trường hợp 1: Có cấu trúc event -> Event
    if 'event' in obj and isinstance(obj['event'], dict):
        event_obj = obj['event']
        if 'Event' in event_obj:
            event_data = event_obj['Event']
        else:
            event_data = event_obj
    else:
        event_data = obj

    result = {}
    # Lấy System info (EventID, TimeCreated, Computer...)
    if 'System' in event_data:
        system = event_data['System']
        # Lấy EventID
        if 'EventID' in system:
            result['EventID'] = system['EventID']
        # Lấy TimeCreated
        if 'TimeCreated' in system and isinstance(system['TimeCreated'], dict):
            result['TimeCreated'] = system['TimeCreated'].get('@SystemTime', '')
        # Lấy Computer
        if 'Computer' in system:
            result['Computer'] = system['Computer']
        # Lấy Channel
        if 'Channel' in system:
            result['Channel'] = system['Channel']
        # Lấy Level
        if 'Level' in system:
            result['Level'] = system['Level']
        # Lấy Task
        if 'Task' in system:
            result['Task'] = system['Task']
        # Lấy ProcessID từ Execution
        if 'Execution' in system and isinstance(system['Execution'], dict):
            result['ExecutionProcessID'] = system['Execution'].get('@ProcessID', '')
            result['ExecutionThreadID'] = system['Execution'].get('@ThreadID', '')
    
    # Lấy EventData.Data (quan trọng nhất!)
    if 'EventData' in event_data:
        event_data_obj = event_data['EventData']
        if 'Data' in event_data_obj and isinstance(event_data_obj['Data'], list):
            for item in event_data_obj['Data']:
                if isinstance(item, dict) and '@Name' in item:
                    name = item['@Name']
                    value = item.get('#text', '')
                    result[name] = value
    
    # Đảm bảo có các cột cơ bản
    if 'Image' not in result:
        result['Image'] = ''
    if 'CommandLine' not in result:
        result['CommandLine'] = ''
    if 'TargetFilename' not in result:
        result['TargetFilename'] = ''
    if 'ProcessGuid' not in result:
        result['ProcessGuid'] = ''
    if 'ParentProcessGuid' not in result:
        result['ParentProcessGuid'] = ''
    if 'DestinationIp' not in result:
        result['DestinationIp'] = ''
    if 'DestinationPort' not in result:
        result['DestinationPort'] = ''
    if 'Initiated' not in result:
        result['Initiated'] = 'false'
    if 'Protocol' not in result:
        result['Protocol'] = ''
    
    return result

def load_json_file(filepath):
    events = []

    encodings = [
        "utf-8",
        "utf-8-sig",
        "utf-16",
        "utf-16-le",
        "utf-16-be"
    ]

    content = None

    for enc in encodings:
        try:
            with open(filepath, "r", encoding=enc) as f:
                content = f.read()

            # thử parse để chắc chắn encoding đúng
            test = content.lstrip()

            if test.startswith("["):
                json.loads(test)
            else:
                json.loads(test.splitlines()[0])

            print(f"✅ Đọc thành công bằng {enc}")
            break

        except Exception:
            content = None
            continue

    if content is None:
        raise ValueError(f"Không thể đọc hoặc parse file: {filepath}")

    content = content.strip()
    
    # Trường hợp 1: JSON array
    if content.startswith('['):
        try:
            data = json.loads(content)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        # LUÔN giải nén dữ liệu
                        extracted = extract_nested_data(item)
                        if extracted:
                            events.append(extracted)
                        else:
                            events.append(item)
                return events
        except:
            pass
    
    # Trường hợp 2: JSON Lines
    lines = content.split('\n')
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            # LUÔN giải nén dữ liệu
            extracted = extract_nested_data(obj)
            if extracted:
                events.append(extracted)
            else:
                events.append(obj)
        except json.JSONDecodeError:
            pass
    
    return events


# ============================================================================
# ============================================================================
# NHÓM 1: ĐẶC TRƯNG TIẾN TRÌNH (PROCESS FEATURES)
# ============================================================================
# ============================================================================

# ----------------------------------------------------------------------------
# 1.1 TEMPORAL SEQUENCES (Yoon 2025) - Trình tự 10 sự kiện gần nhất
# ----------------------------------------------------------------------------

def build_temporal_timeline(df: pd.DataFrame, output_file="temporal_timeline.csv"):
    """
    ============================================================================
    NHÓM 1: PROCESS FEATURES
    TÁC GIẢ: Yoon và cộng sự (2025)
    KỸ THUẬT: Temporal sequences (Trình tự thời gian)
    MỤC ĐÍCH: Ghi lại trình tự 10 sự kiện gần nhất cho mỗi tiến trình
              Giúp nhận diện các cuộc tấn công đa tiến trình
    ============================================================================
    """
    print("\n" + "="*70)
    print("[NHÓM 1 - PROCESS FEATURES] Temporal Timeline - Yoon 2025")
    print("="*70)
    
    # === THÊM PHẦN DEBUG ===
    print(f"   📊 Debug: DataFrame có {len(df)} dòng")
    print(f"   📋 Các cột có sẵn: {list(df.columns)}")
    
    # Kiểm tra cột ProcessGuid
    if 'ProcessGuid' in df.columns:
        non_empty_pids = df['ProcessGuid'].dropna()
        non_empty_pids = non_empty_pids[non_empty_pids != '']
        print(f"   🔑 Cột 'ProcessGuid' có {len(non_empty_pids)} giá trị không rỗng")
        if len(non_empty_pids) > 0:
            print(f"   📝 Ví dụ ProcessGuid: {non_empty_pids.iloc[0]}")
    else:
        print(f"   ❌ Không tìm thấy cột 'ProcessGuid'!")
    
    # Kiểm tra cột EventID
    if 'EventID' in df.columns:
        print(f"   🔢 Cột 'EventID' có {df['EventID'].nunique()} giá trị khác nhau")
    else:
        print(f"   ❌ Không tìm thấy cột 'EventID'!")
    # === KẾT THÚC DEBUG ===
    
    # Bước 1: Sao chép và sắp xếp dữ liệu theo thời gian
    timeline_df = df.copy()
    
    # Xử lý TimeCreated
    if 'TimeCreated' in timeline_df.columns:
        timeline_df['TimeCreated'] = pd.to_datetime(timeline_df['TimeCreated'], errors='coerce')
    else:
        timeline_df['TimeCreated'] = pd.NaT
    
    # Sắp xếp theo thời gian
    timeline_df = timeline_df.sort_values('TimeCreated').reset_index(drop=True)
    timeline_df['global_index'] = range(1, len(timeline_df) + 1)
    
    # Bước 2: Lấy tên tiến trình ngắn gọn
    if 'Image' in timeline_df.columns:
        img = timeline_df['Image'].astype(str).fillna('')
        timeline_df['process_name'] = img.str.split('\\').str[-1].str.split('/').str[-1]
        timeline_df['process_name'] = timeline_df['process_name'].replace('', 'nan')
    else:
        timeline_df['process_name'] = 'unknown'
    
    # Khởi tạo cột mặc định
    timeline_df['temporal_sequence'] = ''
    timeline_df['temporal_length'] = 0
    
    # Bước 3: Xây dựng temporal sequence cho mỗi process
    temporal_sequences = defaultdict(list)
    valid_pids_count = 0
    
    for idx, row in timeline_df.iterrows():
        pid = row.get('ProcessGuid', '')
        if pd.isna(pid) or not pid or pid == '':
            continue
        
        valid_pids_count += 1
        event_id = row.get('EventID', 0)
        # Chuyển event_id sang số nếu có thể
        try:
            event_id = int(event_id)
        except:
            pass
            
        temporal_sequences[pid].append(event_id)
        
        # Chỉ giữ 10 sự kiện gần nhất
        if len(temporal_sequences[pid]) > 10:
            temporal_sequences[pid] = temporal_sequences[pid][-10:]
        
        seq_list = temporal_sequences[pid]
        timeline_df.loc[idx, 'temporal_sequence'] = ' → '.join(map(str, seq_list))
        timeline_df.loc[idx, 'temporal_length'] = len(seq_list)
    
    print(f"   🔄 Số dòng có ProcessGuid hợp lệ: {valid_pids_count}")
    print(f"   📊 Số process có sequence: {len(temporal_sequences)}")
    
    # Bước 4: Chỉ giữ những dòng CÓ SEQUENCE (temporal_length > 0)
    timeline_df = timeline_df[timeline_df['temporal_length'] > 0].copy()
    # Sau khi xây dựng sequence, thêm:
    print(f"   🔍 Số dòng có temporal_length > 0: {(timeline_df['temporal_length'] > 0).sum()}")
    print(f"   🔍 Các giá trị temporal_length: {timeline_df['temporal_length'].unique()}")
    if len(timeline_df) == 0:
        print("   ⚠️ Không có temporal sequence nào được tạo!")
        print("   💡 Nguyên nhân có thể:")
        print("      1. File JSON không có cột 'ProcessGuid'")
        print("      2. Cột 'ProcessGuid' toàn giá trị rỗng/null")
        print("      3. Dữ liệu không có event nào")
        # Tạo file rỗng
        empty_df = pd.DataFrame(columns=['global_index', 'TimeCreated', 'EventID', 'event_type',
                                          'event_description', 'process_name', 'ProcessGuid',
                                          'temporal_length', 'temporal_sequence', 'sequence_meaning', 'warning'])
        empty_df.to_csv(output_file, index=False, encoding='utf-8-sig')
        print(f"✅ Đã lưu temporal timeline (rỗng): {output_file}")
        return empty_df
    
    timeline_df = timeline_df.reset_index(drop=True)
    timeline_df['global_index'] = range(1, len(timeline_df) + 1)
    
    # Bước 5: Thêm cột giải thích sequence
    def explain_sequence(seq_str):
        if pd.isna(seq_str) or not isinstance(seq_str, str):
            return ""
        if not seq_str:
            return ""
        
        events = seq_str.split(' → ')
        
        event_meanings = {
            '1': 'Tạo_Process', '3': 'Kết_nối', '7': 'Nạp_image',
            '11': 'Tạo_file', '12': 'Registry', '17': 'Pipe', '18': 'Pipe_Kết_nối',
            '23': 'Xóa_file',  # THÊM DÒNG NÀY
            '4624': 'Đăng_nhập', '4648': 'ĐN_khác'
        }
        
        explained = []
        for ev in events:
            if ev in event_meanings:
                explained.append(event_meanings[ev])
            else:
                explained.append(f'Event_{ev}')
        
        return ' → '.join(explained)
        
    timeline_df['sequence_meaning'] = timeline_df['temporal_sequence'].apply(explain_sequence)
        
    # Bước 6: Thêm cột mô tả sự kiện
    def describe_event(event_id):
        try:
            eid = int(event_id) if not pd.isna(event_id) else 0
        except:
            eid = 0
        event_map = {
            1: "🔵 Tạo tiến trình", 
            3: "🟢 Kết nối mạng", 
            7: "📚 Nạp image (DLL)",
            11: "🟡 Tạo file", 
            12: "📝 Registry", 
            17: "🔌 Pipe", 
            18: "🔗 Pipe kết nối",
            23: "🗑️ Xóa file",  # THÊM DÒNG NÀY
            4624: "🔐 Đăng nhập"
        }
        return event_map.get(eid, f"⚪ Sự kiện {event_id}")
    
    timeline_df['event_description'] = timeline_df['EventID'].apply(describe_event)
    
    # Bước 7: Xác định loại sự kiện
    def get_event_type(event_id):
        try:
            eid = int(event_id) if not pd.isna(event_id) else 0
        except:
            eid = 0
        if eid in [1]: return "PROCESS_CREATE"
        elif eid in [3]: return "NETWORK"
        elif eid in [11]: return "FILE"
        elif eid in [23]: return "FILE_DELETE"  # THÊM DÒNG NÀY
        elif eid in [7]: return "IMAGE_LOAD"
        elif eid in [12]: return "REGISTRY"
        elif eid in [17, 18]: return "PIPE"
        else: return "OTHER"
    
    timeline_df['event_type'] = timeline_df['EventID'].apply(get_event_type)
    
    # Bước 8: Thêm cột CẢNH BÁO
    def get_warning(seq_str, meaning_str):
        if pd.isna(seq_str) or not isinstance(seq_str, str):
            return ""
        if '1 → 3 → 11' in seq_str:
            return "🔴 NGUY HIỂM: Web server tạo shell → kết nối mạng → tạo web shell"
        if '3 → 12' in seq_str:
            return "🟠 CẢNH BÁO: Kết nối C2 → Tạo Registry (Persistence)"
        return ""
    
    timeline_df['warning'] = timeline_df.apply(
        lambda row: get_warning(row.get('temporal_sequence', ''), row.get('sequence_meaning', '')), axis=1
    )
    
    # Bước 9: Chọn cột xuất
    output_cols = [
        'global_index', 'TimeCreated', 'EventID', 'event_type',
        'event_description', 'process_name', 'ProcessGuid',
        'temporal_length', 'temporal_sequence', 'sequence_meaning', 'warning'
    ]
    
    available_cols = [col for col in output_cols if col in timeline_df.columns]
    timeline_output = timeline_df[available_cols]
    print(f"   🔍 Đang ghi file: {output_file}")
    print(f"   🔍 Số dòng sẽ ghi: {len(timeline_output)}")
    try:
        timeline_output.to_csv(output_file, index=False, encoding='utf-8-sig')
        print(f"   🔍 Ghi thành công!")
    except Exception as e:
        print(f"   ❌ Lỗi ghi file: {e}")
    
    print(f"✅ Đã lưu temporal timeline: {output_file}")
    print(f"   📊 Tổng số sự kiện (có sequence): {len(timeline_output)}")
    
    # Thống kê cảnh báo
    if len(timeline_output) > 0 and 'warning' in timeline_output.columns:
        print("\n" + "="*120)
        print("📊 THỐNG KÊ CẢNH BÁO (NHÓM 1 - PROCESS FEATURES):")
        print("-" * 60)
        
        warnings_count = timeline_output['warning'].value_counts()
        for warning, count in warnings_count.items():
            if warning:
                print(f"   {warning}: {count} lần")
    
    return timeline_output


# ----------------------------------------------------------------------------
# 1.2 TEMPORAL SEQUENCES CHO FEATURE MATRIX (Yoon 2025)
# ----------------------------------------------------------------------------

def build_temporal_sequences(df: pd.DataFrame, window_size: int = 10):
    """
    NHÓM 1: PROCESS FEATURES
    TÁC GIẢ: Yoon và cộng sự (2025)
    KỸ THUẬT: Temporal sequences - 10 sự kiện gần nhất
    """
    print("\n" + "="*70)
    print("[NHÓM 1 - PROCESS FEATURES] Temporal Sequences - Yoon 2025")
    print("="*70)
    
    if 'TimeCreated' in df.columns:
        df = df.sort_values('TimeCreated')
    
    temporal_sequences = defaultdict(lambda: deque(maxlen=window_size))
    temporal_features = pd.DataFrame(index=df.index)
    
    for idx, row in df.iterrows():
        pid = row.get('ProcessGuid', '')
        if pd.isna(pid) or not pid:
            continue
        
        event_id = row.get('EventID', 0)
        temporal_sequences[pid].append(event_id)
        
        seq_list = list(temporal_sequences[pid])
        temporal_features.loc[idx, 'temporal_sequence'] = ' → '.join(map(str, seq_list))
        temporal_features.loc[idx, 'temporal_length'] = len(seq_list)
        
        for i, ev in enumerate(seq_list, 1):
            temporal_features.loc[idx, f'temporal_pos_{i}'] = ev
        for i in range(len(seq_list) + 1, window_size + 1):
            temporal_features.loc[idx, f'temporal_pos_{i}'] = 0
        
        event_counts = defaultdict(int)
        for ev in seq_list:
            event_counts[ev] += 1
        
        for ev_type in [1, 3, 7, 11, 12, 17, 18,23]:
            temporal_features.loc[idx, f'temporal_count_{ev_type}'] = event_counts.get(ev_type, 0)
            if len(seq_list) > 0:
                temporal_features.loc[idx, f'temporal_ratio_{ev_type}'] = event_counts.get(ev_type, 0) / len(seq_list)
            else:
                temporal_features.loc[idx, f'temporal_ratio_{ev_type}'] = 0
        
        temporal_features.loc[idx, 'temporal_diversity'] = len(set(seq_list))
    
    print(f"   ✅ Đã tạo temporal sequences cho {len(temporal_sequences)} process")
    return temporal_features


# ----------------------------------------------------------------------------
# 1.3 CÂY TIẾN TRÌNH & SIBLINGS ANALYSIS (Yoon 2025 + IsoEx)
# ----------------------------------------------------------------------------

def build_process_tree(df: pd.DataFrame, max_depth: int = 10):
    """
    NHÓM 1: PROCESS FEATURES
    TÁC GIẢ: Yoon 2025 (Spatial) + IsoEx (Parent-Child, Siblings)
    KỸ THUẬT: 
        - Phân cấp tiến trình cha-con (Yoon 2025)
        - Parent-Child analysis (IsoEx)
        - Siblings-child analysis (IsoEx)
        - Integrity Levels (IsoEx)
    """
    print("\n" + "="*70)
    print("[NHÓM 1 - PROCESS FEATURES] Process Tree + Siblings - Yoon 2025 + IsoEx")
    print("="*70)
    
    parent_child = {}
    process_info = {}
    process_events = defaultdict(int)
    self_reference_count = 0
    
    for _, row in df.iterrows():
        pid = row.get('ProcessGuid', '')
        if pd.isna(pid) or not pid:
            continue
        
        process_events[pid] += 1
        
        if pid not in process_info:
            full_image = safe_str(row.get('Image', ''), 100)
            short_name = full_image.split('\\')[-1] if '\\' in full_image else full_image
            short_name = short_name.split('/')[-1]
            if not short_name:
                short_name = "Unknown"
            
            process_info[pid] = {
                'image': short_name,
                'full_image': full_image,
                'event_count': 0
            }
        process_info[pid]['event_count'] += 1
        
        if row.get('EventID') == 1:
            child = row.get('ProcessGuid', '')
            parent = row.get('ParentProcessGuid', '')
            
            if (child and parent and not pd.isna(child) and not pd.isna(parent) 
                and child != parent and child in process_info and parent in process_info):
                parent_child[child] = parent
            elif child == parent:
                self_reference_count += 1
    
    if self_reference_count > 0:
        print(f"   ⚠️ Đã bỏ qua {self_reference_count} quan hệ tự tham chiếu")
    
    all_processes = set(process_info.keys())
    children_set = set(parent_child.keys())
    root_processes = all_processes - children_set
    
    tree = {}
    for pid in all_processes:
        tree[pid] = {
            'children': [],
            'parent': None,
            'depth': 0,
            'info': process_info.get(pid, {})
        }
    
    for child, parent in parent_child.items():
        if child in tree and parent in tree:
            tree[child]['parent'] = parent
            if child not in tree[parent]['children']:
                tree[parent]['children'].append(child)
    
    from collections import deque
    for root in root_processes:
        if root in tree:
            tree[root]['depth'] = 0
            queue = deque([root])
            while queue:
                current = queue.popleft()
                current_depth = tree[current]['depth']
                for child in tree[current]['children']:
                    if child in tree and child != current:
                        tree[child]['depth'] = current_depth + 1
                        if current_depth + 1 <= max_depth:
                            queue.append(child)
    
    return tree, process_info, parent_child, root_processes


# ----------------------------------------------------------------------------
# 1.4 GHI CÂY TIẾN TRÌNH RA FILE
# ----------------------------------------------------------------------------

def write_process_tree_to_file(tree, process_info, parent_child, root_processes, output_file="process_tree.txt"):
    """Ghi cây tiến trình ra file"""
    print(f"\n📝 Đang ghi cây tiến trình ra file: {output_file}")
    
    parent_children = defaultdict(list)
    for child, parent in parent_child.items():
        parent_children[parent].append(child)
    
    siblings_count = {}
    for parent, children in parent_children.items():
        for child in children:
            siblings_count[child] = len(children) - 1
    
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write("="*70 + "\n")
        f.write("[NHÓM 1 - PROCESS FEATURES] CÂY TIẾN TRÌNH (Yoon 2025 + IsoEx)\n")
        f.write("="*70 + "\n\n")
        
        f.write("CHÚ THÍCH:\n")
        f.write("  🌐 = Web Server | 💻 = Shell | ⚙️ = System | 📄 = Other\n")
        f.write("  [X] = Số events | [siblings:X] = Số tiến trình anh em (IsoEx)\n")
        f.write("-"*70 + "\n\n")
        
        def get_icon(image: str) -> str:
            if 'w3wp' in image.lower() or 'exchange' in image.lower():
                return "🌐"
            if 'cmd' in image.lower() or 'powershell' in image.lower():
                return "💻"
            if 'svchost' in image.lower() or 'services' in image.lower():
                return "⚙️"
            return "📄"
        
        def write_subtree(pid, prefix="", is_last=True, depth=0, visited=None):
            if visited is None:
                visited = set()
            if pid in visited or pid not in tree or depth > 10:
                return
            visited.add(pid)
            
            info = tree[pid]['info']
            image = info.get('image', 'Unknown')
            event_count = info.get('event_count', 0)
            children = tree[pid]['children']
            
            if not children and depth > 3 and event_count < 3:
                return
            
            icon = get_icon(image)
            connector = "└── " if is_last else "├── "
            indent = "    " * depth
            
            display_name = image[:35] + "..." if len(image) > 35 else image
            event_info = f" [{event_count}]" if event_count > 0 else ""
            sibling_info = f" [siblings:{siblings_count.get(pid, 0)}]" if siblings_count.get(pid, 0) > 0 else ""
            
            f.write(f"{prefix}{connector}{icon} {display_name}{event_info}{sibling_info}\n")
            
            for i, child in enumerate(children):
                if child == pid:
                    continue
                new_prefix = prefix + ("    " if is_last else "│   ")
                is_last_child = (i == len(children) - 1)
                write_subtree(child, new_prefix, is_last_child, depth + 1, visited.copy())
        
        trees_with_structure = []
        for root in root_processes:
            if root not in tree:
                continue
            def has_children(pid):
                if len(tree[pid]['children']) > 0:
                    return True
                for child in tree[pid]['children']:
                    if has_children(child):
                        return True
                return False
            if has_children(root):
                trees_with_structure.append(root)
        
        trees_with_structure.sort(key=lambda r: -len(tree[r]['children']))
        
        f.write(f"📌 TỔNG SỐ CÂY CÓ CẤU TRÚC: {len(trees_with_structure)}\n")
        f.write("="*70 + "\n\n")
        
        for i, root in enumerate(trees_with_structure[:50]):
            if root not in tree:
                continue
            
            info = tree[root]['info']
            image = info.get('image', 'Unknown')
            event_count = info.get('event_count', 0)
            children_count = len(tree[root]['children'])
            icon = get_icon(image)
            
            f.write(f"{'='*60}\n")
            f.write(f"🌳 CÂY {i+1}: {icon} {image}\n")
            f.write(f"   📊 Số events: {event_count} | Số con: {children_count}\n")
            f.write(f"{'─'*50}\n")
            
            if children_count > 0:
                write_subtree(root, "", True, 0)
            else:
                f.write("   (Không có tiến trình con)\n")
            f.write("\n")
        
        web_count = sum(1 for p in process_info if 'w3wp' in process_info[p]['image'].lower() or 'exchange' in process_info[p]['image'].lower())
        shell_count = sum(1 for p in process_info if 'cmd' in process_info[p]['image'].lower() or 'powershell' in process_info[p]['image'].lower())
        real_trees = len([r for r in root_processes if r in tree and tree[r]['children']])
        
        f.write("="*70 + "\n")
        f.write("📊 THỐNG KÊ (NHÓM 1 - PROCESS FEATURES)\n")
        f.write("="*70 + "\n")
        f.write(f"   📈 TỔNG SỐ TIẾN TRÌNH: {len(process_info)}\n")
        f.write(f"   🌐 WEB SERVER: {web_count}\n")
        f.write(f"   💻 SHELL: {shell_count}\n")
        f.write(f"   📁 ROOT PROCESSES: {len(root_processes)}\n")
        f.write(f"   🌳 CÂY CÓ CẤU TRÚC: {real_trees}\n")
        f.write(f"   🔗 QUAN HỆ CHA-CON: {len(parent_child)}\n")
    
    print(f"✅ Đã ghi cây tiến trình vào {output_file}")


# ----------------------------------------------------------------------------
# 1.5 COMMAND LINE FEATURES (IsoEx - Webremote download)
# ----------------------------------------------------------------------------

def add_command_features(features, df):
    """Thêm đặc trưng dòng lệnh (IsoEx + Yoon 2025)"""
    cmd = df['CommandLine'].astype(str).fillna('')
    has_cmd = (cmd != '') & (cmd != 'nan')
    
    features['cmd_entropy'] = cmd.apply(calculate_entropy)
    features['cmd_complexity'] = cmd.apply(calculate_complexity)
    features['cmd_length'] = 0
    features['cmd_length'].where(~has_cmd, np.clip(cmd.str.len(), 0, 500), inplace=True)
    
    features['cmd_has_encoded'] = cmd.str.contains('-enc|-e|base64', case=False, na=False).astype(int)
    features['cmd_has_download'] = cmd.str.contains('wget|curl|downloadstring', case=False, na=False).astype(int)
    features['cmd_has_whoami'] = cmd.str.contains('whoami', case=False, na=False).astype(int)
    features['cmd_has_pipe'] = cmd.str.contains('\\|', case=False, na=False).astype(int)
    features['cmd_num_args'] = 0
    features['cmd_num_args'].where(~has_cmd, np.clip(cmd.str.split().str.len().fillna(0), 0, 20), inplace=True)
    
    return features


# ----------------------------------------------------------------------------
# 1.6 BEHAVIOR PATTERNS (Chistyakov)
# ----------------------------------------------------------------------------

def add_behavior_patterns(features, df):
    """Thêm đặc trưng hành vi (Chistyakov)"""
    process_events = defaultdict(list)
    for idx, row in df.iterrows():
        pid = row.get('ProcessGuid', '')
        if pid and not pd.isna(pid):
            process_events[pid].append(row.get('EventID', 0))
    
    def get_diversity(pid):
        events = process_events.get(pid, [])
        return len(set(events)) if events else 0
    
    features['behavior_diversity'] = df['ProcessGuid'].apply(get_diversity).fillna(0).astype(int)
    return features


# ============================================================================
# ============================================================================
# NHÓM 2: ĐẶC TRƯNG TỆP TIN & REGISTRY (FILE/REGISTRY FEATURES)
# ============================================================================
# ============================================================================

# ----------------------------------------------------------------------------
# 2.1 COMPLEXITY (Yoon 2025) - Độ phức tạp của tên file
# ----------------------------------------------------------------------------

def calculate_entropy(text: str) -> float:
    """
    NHÓM 2: FILE/REGISTRY FEATURES
    TÁC GIẢ: Yoon và cộng sự (2025)
    CÔNG THỨC: H = -Σ p(x) * log2(p(x))
    """
    text = safe_str(text)
    if len(text) < 3:
        return 0
    prob = [float(text.count(c)) / len(text) for c in set(text)]
    entropy = -sum(p * math.log2(p) for p in prob if p > 0)
    return entropy

def calculate_complexity(text: str) -> float:
    """
    NHÓM 2: FILE/REGISTRY FEATURES
    TÁC GIẢ: Yoon và cộng sự (2025)
    CÔNG THỨC: Complexity = Entropy * e^(changes/len)
    """
    text = safe_str(text)
    if len(text) < 3:
        return 0
    
    def char_type(c):
        if c.isupper():
            return 0
        elif c.islower():
            return 1
        elif c.isdigit():
            return 2
        else:
            return 3
    
    changes = 0
    prev_type = char_type(text[0])
    for c in text[1:]:
        curr_type = char_type(c)
        if curr_type != prev_type:
            changes += 1
        prev_type = curr_type
    
    entropy = calculate_entropy(text)
    complexity = entropy * math.exp(changes / max(len(text), 1))
    return min(complexity, 100)


# ----------------------------------------------------------------------------
# 2.2 DOUBLE EXTENSION (IsoEx) - Phát hiện đuôi kép
# ----------------------------------------------------------------------------

def has_double_extension(filename: str) -> int:
    """
    NHÓM 2: FILE/REGISTRY FEATURES
    TÁC GIẢ: Lavieille & Hassani (IsoEx)
    MỤC ĐÍCH: Phát hiện đuôi kép (file.pdf.exe)
    """
    filename = safe_str(filename)
    if not filename:
        return 0
    parts = filename.lower().split('.')
    return 1 if len(parts) >= 3 else 0


# ----------------------------------------------------------------------------
# 2.3 HEX/BASE64 DETECTION (IsoEx) - Phát hiện mã hóa
# ----------------------------------------------------------------------------

def contains_hex_or_base64(text: str) -> int:
    """
    NHÓM 2: FILE/REGISTRY FEATURES
    TÁC GIẢ: Lavieille & Hassani (IsoEx)
    MỤC ĐÍCH: Phát hiện hex/base64 trong đường dẫn
    """
    text = safe_str(text)
    if not text:
        return 0
    hex_pattern = r'[0-9a-f]{32,}'
    base64_pattern = r'[A-Za-z0-9+/]{40,}={0,2}'
    if re.search(hex_pattern, text) or re.search(base64_pattern, text):
        return 1
    return 0


# ----------------------------------------------------------------------------
# 2.4 TOKENIZATION (Chistyakov) - Chia đường dẫn thành token
# ----------------------------------------------------------------------------

def tokenize_path(path: str) -> dict:
    """
    NHÓM 2: FILE/REGISTRY FEATURES
    TÁC GIẢ: Chistyakov và cộng sự
    MỤC ĐÍCH: Chia đường dẫn thành ổ đĩa, thư mục, tên file, đuôi mở rộng
    """
    path = safe_str(path)
    if not path:
        return {'drive': '', 'dirs': [], 'filename': '', 'ext': ''}
    parts = re.split(r'[:\\/]', path)
    drive = parts[0] if len(parts) > 0 else ''
    filename = parts[-1] if parts else ''
    ext = filename.split('.')[-1] if '.' in filename else ''
    dirs = parts[1:-1] if len(parts) > 2 else []
    return {'drive': drive, 'dirs': dirs, 'filename': filename, 'ext': ext}

def tokenize_and_hash(text: str, num_features: int = 20) -> list:
    """
    NHÓM 2: FILE/REGISTRY FEATURES
    TÁC GIẢ: Chistyakov và cộng sự
    MỤC ĐÍCH: Biến URL/đường dẫn thành vector số cố định
    """
    text = safe_str(text)
    if not text:
        return [0] * num_features
    tokens = re.split(r'[\\/:\.]', text)
    tokens = [t for t in tokens if t and len(t) > 1]
    result = [0] * num_features
    for token in tokens[:20]:
        hash_val = int(hashlib.md5(token.encode()).hexdigest(), 16) % num_features
        result[hash_val] = 1
    return result


# ============================================================================
# ============================================================================
# NHÓM 3: ĐẶC TRƯNG MẠNG (NETWORK FEATURES)
# ============================================================================
# ============================================================================

# ----------------------------------------------------------------------------
# 3.1 IP OCTET SPLITTING (Yoon 2025) - Chia IP thành 4 octet
# 3.2 NO URL INDICATOR (Lee & Lee 2021) - Kết nối qua IP
# 3.3 PORT ANALYSIS (Yoon 2025) - Phân tích cổng
# ----------------------------------------------------------------------------

def add_network_features(features, df):
    """Thêm đặc trưng mạng (Yoon 2025 + Lee & Lee 2021)"""
    
    # Outbound & TCP
    features['is_outbound'] = (df['Initiated'].astype(str).str.lower() == 'true').astype(int)
    features['is_tcp'] = (df['Protocol'].astype(str).str.lower() == 'tcp').astype(int)
    
    # Port analysis (Yoon 2025)
    dst_port = pd.to_numeric(df['DestinationPort'], errors='coerce').fillna(0)
    features['dst_port_high'] = (dst_port > 10000).astype(int)
    features['dst_port_suspicious'] = dst_port.isin([4444, 5555, 6666, 7777, 8888, 1337, 31337]).astype(int)
    
    # IP octet splitting (Yoon 2025)
    dst_ip = df['DestinationIp'].astype(str).fillna('')
    ip_parts = dst_ip.str.split('.', expand=True)
    for i in range(4):
        if i < len(ip_parts.columns):
            features[f'dst_ip_octet_{i+1}'] = pd.to_numeric(ip_parts[i], errors='coerce').fillna(0).astype(int)
    
    # No URL indicator (Lee & Lee 2021)
    features['no_url_indicator'] = (
        (~dst_ip.str.contains('[a-zA-Z]', na=False)) & 
        (dst_ip.str.match(r'^\d+\.\d+\.\d+\.\d+$', na=False))
    ).astype(int)
    
    return features


# ============================================================================
# ============================================================================
# TRÍCH XUẤT ĐẶC TRƯNG TỔNG HỢP (GOM 3 NHÓM)
# ============================================================================
# ============================================================================

def extract_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    TRÍCH XUẤT ĐẶC TRƯNG TỔNG HỢP THEO 3 NHÓM
    """
    print("\n" + "="*70)
    print("FEATURE ENGINEERING - TỔNG HỢP 3 NHÓM THEO TÀI LIỆU")
    print("="*70)
    
    features = pd.DataFrame(index=df.index)
    
    # THÔNG TIN GỐC - KIỂM TRA CỘT TỒN TẠI
    if 'EventID' in df.columns:
        features['EventID'] = df['EventID'].astype(str)
    else:
        print("   ⚠️ Không tìm thấy cột 'EventID', gán giá trị mặc định")
        features['EventID'] = '0'
    
    if 'Image' in df.columns:
        img = df['Image'].astype(str).fillna('')
        features['Image'] = img.str.split('\\').str[-1].str.split('/').str[-1]
        features['Image'] = features['Image'].replace('', 'nan')
    else:
        print("   ⚠️ Không tìm thấy cột 'Image', gán giá trị mặc định")
        features['Image'] = 'unknown'
    
    # ===== NHÓM 1: PROCESS FEATURES =====
    print("\n[NHÓM 1] ĐANG TRÍCH XUẤT ĐẶC TRƯNG TIẾN TRÌNH...")
    
    # Temporal features (Yoon 2025)
    temporal_features = build_temporal_sequences(df, window_size=10)
    features = pd.concat([features, temporal_features], axis=1)
    
    # Process classification - KIỂM TRA CỘT Image
    if 'Image' in df.columns:
        features['is_web_server'] = df['Image'].astype(str).str.contains(
            'w3wp|exchange|nginx|apache|httpd|iis', case=False, na=False
        ).astype(int)
        features['is_shell'] = df['Image'].astype(str).str.contains(
            'cmd|powershell|bash|sh|pwsh', case=False, na=False
        ).astype(int)
        features['is_system_process'] = df['Image'].astype(str).str.contains(
            'system|lsass|services|svchost|wininit|csrss', case=False, na=False
        ).astype(int)
    else:
        features['is_web_server'] = 0
        features['is_shell'] = 0
        features['is_system_process'] = 0
    
    # Command line features (IsoEx + Yoon 2025)
    features = add_command_features(features, df)
    
    # Behavior patterns (Chistyakov)
    features = add_behavior_patterns(features, df)
    
    # Event type features - KIỂM TRA CỘT EventID
    if 'EventID' in df.columns:
        features['event_id'] = pd.to_numeric(df['EventID'], errors='coerce').fillna(0)
    else:
        features['event_id'] = 0
    
    features['is_network_event'] = (features['event_id'] == 3).astype(int)
    features['is_file_event'] = (features['event_id'] == 11).astype(int)
    features['is_process_event'] = (features['event_id'] == 1).astype(int)
    
    print(f"   ✅ Đã trích xuất {features.shape[1]} features cho NHÓM 1")
    
    # ===== NHÓM 2: FILE/REGISTRY FEATURES =====
    print("\n[NHÓM 2] ĐANG TRÍCH XUẤT ĐẶC TRƯNG TỆP TIN & REGISTRY...")
    
    # KIỂM TRA CỘT TargetFilename
    if 'TargetFilename' in df.columns:
        target = df['TargetFilename'].astype(str).fillna('')
        
        # Path analysis (Yoon 2025)
        features['path_depth'] = target.str.count('\\\\') + target.str.count('/')
        features['path_entropy'] = target.apply(calculate_entropy)
        features['path_complexity'] = target.apply(calculate_complexity)
        
        # Double extension & Hex/Base64 (IsoEx)
        features['has_double_extension'] = target.apply(has_double_extension)
        features['has_hex_or_base64'] = target.apply(contains_hex_or_base64)
        
        # Web shell detection (IsoEx - Safe locations)
        features['is_webshell_file'] = target.str.contains(
            '\\.php|\\.aspx|\\.ashx|\\.jsp|\\.war|\\.cgi', case=False, na=False
        ).astype(int)
        features['file_in_web_dir'] = target.str.contains(
            'wwwroot|inetpub|htdocs|owa|ecp|exchange', case=False, na=False
        ).astype(int)
        
        # Tokenization (Chistyakov)
        path_hash = target.apply(lambda x: tokenize_and_hash(x, 20))
        path_hash_df = pd.DataFrame(path_hash.tolist(), index=features.index, 
                                     columns=[f'path_hash_{i}' for i in range(20)])
        features = pd.concat([features, path_hash_df], axis=1)
        
        print(f"   ✅ Đã trích xuất thêm {len(path_hash_df.columns) + 8} features cho NHÓM 2")
    else:
        print("   ⚠️ Không tìm thấy cột 'TargetFilename', bỏ qua NHÓM 2 features")
        features['path_depth'] = 0
        features['path_entropy'] = 0
        features['path_complexity'] = 0
        features['has_double_extension'] = 0
        features['has_hex_or_base64'] = 0
        features['is_webshell_file'] = 0
        features['file_in_web_dir'] = 0
        for i in range(20):
            features[f'path_hash_{i}'] = 0
    
    # ===== NHÓM 3: NETWORK FEATURES =====
    print("\n[NHÓM 3] ĐANG TRÍCH XUẤT ĐẶC TRƯNG MẠNG...")
    
    features = add_network_features(features, df)
    
    print(f"   ✅ Đã trích xuất thêm 9 features cho NHÓM 3")
    
    # ===== XỬ LÝ CUỐI =====
    features = features.fillna(0)
    
    # Sắp xếp cột
    info_cols = ['EventID', 'Image']
    other_cols = [c for c in features.columns if c not in info_cols]
    features = features[info_cols + other_cols]
    
    return features


# ============================================================================
# ============================================================================
# MAIN
# ============================================================================
# ============================================================================

def main():
    print("="*70)
    print("KỸ NGHỆ ĐẶC TRƯNG - 3 NHÓM THEO TÀI LIỆU")
    print("(Yoon 2025, IsoEx, Chistyakov, Lee & Lee 2021)")
    print("="*70)
    
    # Thư mục chứa file JSON
    folder_path = "script/proxylogon_ssrf_rce_poc/json_output"
    
    # Kiểm tra thư mục tồn tại
    if not os.path.exists(folder_path):
        print(f"\n❌ LỖI: Thư mục '{folder_path}' không tồn tại!")
        print(f"   Vui lòng tạo thư mục '{folder_path}' và copy file JSON vào đó.")
        return
    
    # Tìm tất cả file JSON trong thư mục
    json_files = glob.glob(os.path.join(folder_path, "*.json"))
    json_files.extend(glob.glob(os.path.join(folder_path, "*.JSON")))
    json_files = list(set(json_files))
    
    if not json_files:
        print(f"\n❌ KHÔNG TÌM THẤY FILE JSON NÀO trong thư mục: {folder_path}")
        return
    
    print(f"\n📁 THƯ MỤC: {folder_path}")
    print(f"📁 TÌM THẤY {len(json_files)} FILE JSON:")
    for f in json_files:
        print(f"   - {os.path.basename(f)}")
    
    # Tạo các thư mục output con
    output_base = os.path.join(folder_path, "extracted_features")
    timeline_dir = os.path.join(output_base, "temporal_timelines")
    tree_dir = os.path.join(output_base, "process_trees")
    feature_dir = os.path.join(output_base, "feature_matrices")
    
    for dir_path in [output_base, timeline_dir, tree_dir, feature_dir]:
        os.makedirs(dir_path, exist_ok=True)
    
    print(f"📁 THƯ MỤC OUTPUT:")
    print(f"   - Temporal timelines: {timeline_dir}")
    print(f"   - Process trees: {tree_dir}")
    print(f"   - Feature matrices: {feature_dir}")
    
    # Thống kê tổng thể
    success_count = 0
    fail_count = 0
    total_events = 0
    all_results = []
    
    # Lưu thông tin features của từng file để thống kê sau
    file_features_stats = []
    
    for idx, input_file in enumerate(json_files, 1):
        file_name = os.path.basename(input_file)
        print(f"\n{'='*70}")
        print(f"[{idx}/{len(json_files)}] 📄 ĐANG XỬ LÝ: {file_name}")
        print(f"{'='*70}")
        
        try:
            # Đọc file JSON
            data = load_json_file(input_file)
            df = pd.DataFrame(data)
            total_events += len(df)
            print(f"   📊 Số events: {len(df)}")
            
            # Tạo tên file output riêng
            base_name = os.path.splitext(file_name)[0]
            
            # FILE 1: Temporal Timeline - lưu vào thư mục temporal_timelines
            timeline_output = os.path.join(timeline_dir, f"{base_name}_temporal_timeline.csv")
            timeline = build_temporal_timeline(df, output_file=timeline_output)
            
            # FILE 2: Cây tiến trình - lưu vào thư mục process_trees
            tree_output = os.path.join(tree_dir, f"{base_name}_process_tree.txt")
            tree, process_info, parent_child, root_processes = build_process_tree(df, max_depth=10)
            write_process_tree_to_file(tree, process_info, parent_child, root_processes, tree_output)
            
            # FILE 3: Feature matrix - lưu vào thư mục feature_matrices
            features = extract_features(df)
            
            # Thêm siblings
            parent_map = {}
            for pid, node in tree.items():
                if node['parent']:
                    parent_map[pid] = node['parent']
            
            siblings_count = defaultdict(int)
            parent_children = defaultdict(list)
            for child, parent in parent_map.items():
                parent_children[parent].append(child)
            for parent, children in parent_children.items():
                for child in children:
                    siblings_count[child] = len(children) - 1
            
            features['num_siblings'] = df['ProcessGuid'].map(siblings_count).fillna(0).astype(int)
            features['has_parent'] = df['ProcessGuid'].isin(parent_map.keys()).astype(int)
            
            # Lưu feature matrix
            feature_output = os.path.join(feature_dir, f"{base_name}_extracted_features_full.csv")
            features.to_csv(feature_output, index=False, encoding='utf-8-sig')
            
            # ===== THỐNG KÊ FEATURES CHO FILE NÀY =====
            # Phân loại features theo nhóm
            feature_cols = list(features.columns)
            
            temporal_feats = [c for c in feature_cols if 'temporal' in c and c not in ['EventID', 'Image']]
            process_class_feats = [c for c in feature_cols if c in ['is_web_server', 'is_shell', 'is_system_process']]
            cmd_feats = [c for c in feature_cols if 'cmd_' in c]
            siblings_feats = [c for c in feature_cols if c in ['num_siblings', 'has_parent']]
            behavior_feats = [c for c in feature_cols if c == 'behavior_diversity']
            event_type_feats = [c for c in feature_cols if c in ['event_id', 'is_network_event', 'is_file_event', 'is_process_event']]
            
            path_feats = [c for c in feature_cols if c in ['path_depth', 'path_entropy', 'path_complexity']]
            double_hex_feats = [c for c in feature_cols if c in ['has_double_extension', 'has_hex_or_base64']]
            webshell_feats = [c for c in feature_cols if c in ['is_webshell_file', 'file_in_web_dir']]
            hash_feats = [c for c in feature_cols if 'hash_' in c]
            
            outbound_tcp_feats = [c for c in feature_cols if c in ['is_outbound', 'is_tcp']]
            port_feats = [c for c in feature_cols if c in ['dst_port_high', 'dst_port_suspicious']]
            octet_feats = [c for c in feature_cols if 'octet' in c]
            no_url_feats = [c for c in feature_cols if c == 'no_url_indicator']
            
            file_stats = {
                'file_name': file_name,
                'num_rows': features.shape[0],
                'num_features': features.shape[1],
                'group1_temporal': len(temporal_feats),
                'group1_process_class': len(process_class_feats),
                'group1_cmd': len(cmd_feats),
                'group1_siblings': len(siblings_feats),
                'group1_behavior': len(behavior_feats),
                'group1_event_type': len(event_type_feats),
                'group1_total': len(temporal_feats) + len(process_class_feats) + len(cmd_feats) + len(siblings_feats) + len(behavior_feats) + len(event_type_feats),
                'group2_path': len(path_feats),
                'group2_double_hex': len(double_hex_feats),
                'group2_webshell': len(webshell_feats),
                'group2_hash': len(hash_feats),
                'group2_total': len(path_feats) + len(double_hex_feats) + len(webshell_feats) + len(hash_feats),
                'group3_outbound_tcp': len(outbound_tcp_feats),
                'group3_port': len(port_feats),
                'group3_octet': len(octet_feats),
                'group3_no_url': len(no_url_feats),
                'group3_total': len(outbound_tcp_feats) + len(port_feats) + len(octet_feats) + len(no_url_feats),
                'timeline_file': timeline_output,
                'tree_file': tree_output,
                'feature_file': feature_output,
                'success': True
            }
            file_features_stats.append(file_stats)
            
            print(f"\n   ✅ THÀNH CÔNG!")
            print(f"   📊 Đã trích xuất {features.shape[1]} đặc trưng")
            print(f"   📊 Kích thước: {features.shape[0]} rows × {features.shape[1]} columns")
            print(f"   💾 Temporal timeline: {timeline_output}")
            print(f"   💾 Process tree: {tree_output}")
            print(f"   💾 Feature matrix: {feature_output}")
            success_count += 1
            
        except Exception as e:
            print(f"\n   ❌ LỖI khi xử lý file {file_name}: {str(e)}")
            import traceback
            traceback.print_exc()
            file_features_stats.append({
                'file_name': file_name,
                'error': str(e),
                'success': False
            })
            fail_count += 1
            continue
    
    # ========================================================================
    # HIỂN THỊ THỐNG KÊ CHI TIẾT TỪNG FILE
    # ========================================================================
    print("\n" + "="*70)
    print("📊 THỐNG KÊ CHI TIẾT THEO TỪNG FILE")
    print("="*70)
    
    # Bảng 1: Tổng quan từng file
    print("\n┌─────────────────────────────────────────────────────────────────────────────────────┐")
    print("│  📁 BẢNG 1: TỔNG QUAN KÍCH THƯỚC FEATURE MATRIX                                      │")
    print("├─────────────────────────────────────────────────────────────────────────────────────┤")
    print("│  {:<35} │ {:>12} │ {:>12} │".format("File name", "# Rows", "# Features"))
    print("├─────────────────────────────────────────────────────────────────────────────────────┤")
    
    for stat in file_features_stats:
        if stat.get('success', False):
            name = stat['file_name'][:33] + "..." if len(stat['file_name']) > 35 else stat['file_name']
            print("│  {:<35} │ {:>12,} │ {:>12,} │".format(name, stat['num_rows'], stat['num_features']))
        else:
            name = stat['file_name'][:33] + "..." if len(stat['file_name']) > 35 else stat['file_name']
            print("│  {:<35} │ {:>12} │ {:>12} │".format(name, "ERROR", stat.get('error', 'Unknown')[:12]))
    
    print("└─────────────────────────────────────────────────────────────────────────────────────┘")
    
    # Bảng 2: Phân bố features theo 3 nhóm cho từng file
    print("\n┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
    print("│  📊 BẢNG 2: PHÂN BỐ FEATURES THEO 3 NHÓM (TỪNG FILE)                                                           │")
    print("├────────────────────────────┬─────────────────────────────────┬─────────────────────────┬─────────────────────────┤")
    print("│  File name                  │  NHÓM 1 - PROCESS               │  NHÓM 2 - FILE          │  NHÓM 3 - NETWORK       │")
    print("├────────────────────────────┼─────────────────────────────────┼─────────────────────────┼─────────────────────────┤")
    
    for stat in file_features_stats:
        if stat.get('success', False):
            name = stat['file_name'][:26] + "..." if len(stat['file_name']) > 28 else stat['file_name']
            print("│  {:<26} │  {:>3} temporal + {:>3} class + {:>3} cmd = {:>3} │  {:>3} path + {:>3} shell = {:>3} │  {:>3} out + {:>3} port = {:>3} │".format(
                name,
                stat['group1_temporal'], stat['group1_process_class'], stat['group1_cmd'], stat['group1_total'],
                stat['group2_path'], stat['group2_webshell'], stat['group2_total'],
                stat['group3_outbound_tcp'], stat['group3_port'], stat['group3_total']
            ))
    
    print("└────────────────────────────┴─────────────────────────────────┴─────────────────────────┴─────────────────────────┘")
    
    # Bảng 3: Chi tiết đầy đủ từng nhóm
    print("\n┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
    print("│  📋 BẢNG 3: CHI TIẾT ĐẦY ĐỦ CÁC NHÓM FEATURES (TỪNG FILE)                                                       │")
    print("├────────────────────────────┬───────────────────────────────────────────────────────────────────────────────────┤")
    
    for stat in file_features_stats:
        if stat.get('success', False):
            name = stat['file_name'][:26] + "..." if len(stat['file_name']) > 28 else stat['file_name']
            print("│  {:<26} │  NHÓM 1: temporal={:2}, class={:2}, cmd={:2}, siblings={:2}, behavior={:2}, evtype={:2} = {:2} │".format(
                name,
                stat['group1_temporal'], stat['group1_process_class'], stat['group1_cmd'],
                stat['group1_siblings'], stat['group1_behavior'], stat['group1_event_type'],
                stat['group1_total']
            ))
            print("│  {:<26} │  NHÓM 2: path={:2}, double_hex={:2}, webshell={:2}, hash={:2} = {:2} │".format(
                "",
                stat['group2_path'], stat['group2_double_hex'], stat['group2_webshell'], stat['group2_hash'],
                stat['group2_total']
            ))
            print("│  {:<26} │  NHÓM 3: outbound_tcp={:2}, port={:2}, octet={:2}, no_url={:2} = {:2} │".format(
                "",
                stat['group3_outbound_tcp'], stat['group3_port'], stat['group3_octet'], stat['group3_no_url'],
                stat['group3_total']
            ))
            print("│  {:<26} │  ────────────────────────────────────────────────────────────────────────────── │".format(""))
    
    print("└────────────────────────────┴───────────────────────────────────────────────────────────────────────────────────┘")
    
    # TỔNG KẾT
    print("\n" + "="*70)
    print("📊 TỔNG KẾT XỬ LÝ")
    print("="*70)
    print(f"   ✅ Thành công: {success_count}/{len(json_files)} file")
    print(f"   ❌ Thất bại: {fail_count}/{len(json_files)} file")
    print(f"   📈 Tổng số events đã xử lý: {total_events}")
    print(f"   📁 Kết quả lưu tại: {output_base}")
    print(f"      - Temporal timelines: {timeline_dir}")
    print(f"      - Process trees: {tree_dir}")
    print(f"      - Feature matrices: {feature_dir}")
    
    # Thống kê features trung bình
    if success_count > 0:
        avg_rows = sum(s['num_rows'] for s in file_features_stats if s.get('success', False)) / success_count
        avg_features = sum(s['num_features'] for s in file_features_stats if s.get('success', False)) / success_count
        print(f"\n📈 TRUNG BÌNH MỖI FILE:")
        print(f"   - Số rows: {avg_rows:,.1f}")
        print(f"   - Số features: {avg_features:.1f}")
    
    print("\n✅ HOÀN THÀNH!")


if __name__ == "__main__":
    main()