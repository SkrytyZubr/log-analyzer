import re
import os

def log_parser(path):
    ### 172.16.254.1 - - [20/May/2026:16:22:25 +0000] "GET /wp-admin.php HTTP/1.1" 404 3455 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)
    log_pattern_1 = r'(\S+) (\S+) (\S+) \[([\w:/]+\s[+\-]\d{4})\] "(\S+) (\S+)\s*(\S+)" (\d{3}) (\d+) "(\S+)" "(.*)"'
    ### [2026-05-20 16:23:51] [INFO] [worker-pool-3] Task processed successfully in 16ms.
    log_pattern_2 = r'\[([\d\s:-]+)\]\s+\[(\w+)\]\s+\[([\w-]+)\]\s+(.*)'
    ### May 20 16:24:35 ip-10-0-0-1 sshd[2988]: Accepted publickey for deploy from 10.0.0.15 port 50352 ssh2
    log_pattern_3 = r'([A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\w+\[\d+\]):\s+(.*)'

    parsed_logs = {
        "nginx": [],
        "app": [],
        "auth": []
    }

    for root, dirs, files in os.walk(path):
        for file_name in files:
            if file_name.endswith(".log"):
                full_path = os.path.join(root, file_name)
                print(f"--> Processing file: {full_path}")

                try:
                    with open ('mixed_devops_logs.log', 'r', encoding='utf-8') as logs:
                        for log in logs:
                            match_1 = re.match(log_pattern_1, log.strip())
                            match_2 = re.match(log_pattern_2, log.strip())
                            match_3 = re.match(log_pattern_3, log.strip())

                            if match_1:
                                nginx_record = {
                                    "ip": match_1.group(1),
                                    "timestamp": match_1.group(4),
                                    "method": match_1.group(5),
                                    "endpoint": match_1.group(6),
                                    "status": int(match_1.group(8)),
                                    "bytes": int(match_1.group(9)),
                                    "user_agent": match_1.group(11)
                                }

                                parsed_logs["nginx"].append(nginx_record)

                            elif match_2:
                                app_record = {
                                    "timestamp": match_2.group(1),
                                    "level": match_2.group(2),
                                    "component": match_2.group(3),
                                    "message": match_2.group(4)
                                }
                                
                                parsed_logs["app"].append(app_record)

                            elif match_3:
                                auth_record = {
                                    "timestamp": match_3.group(1),
                                    "hostname": match_3.group(2),
                                    "process": match_3.group(3),
                                    "message": match_3.group(4)
                                }

                                parsed_logs["auth"].append(auth_record)
                except PermissionError:
                    print(f"[WARNING] Missing permissions to read file: {full_path} (Consider run with sudo)")
                except Exception as e:
                    print(f"[ERROR] Can't process {full_path}: {e}")
    return parsed_logs
