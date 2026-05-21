from parser import log_parser
from collections import Counter

parsed_logs = log_parser(path = ".")

def suspect_ip_addresses():
    bad_ips = [log["ip"] for log in parsed_logs["nginx"] if log["status"] in [401,404]]
    ip_counter = Counter(bad_ips)

    print("---------- Suspect IP addressess (TOP 3) ----------")
    for ip, count in ip_counter.most_common(3):
        if count < 5:
            print(f"IP: {ip} generate {count} wrong requests")
        else:
            print(f"IP: \033[91m{ip}\033[0m generate {count} wrong requests")

def error_budget():
    total_requests = len(parsed_logs["nginx"])
    server_errors = len([log for log in parsed_logs["nginx"] if log["status"] >= 500])

    if total_requests > 0:
        availability = ((total_requests - server_errors) / total_requests) * 100
        print(f"---------- Infrastructure availability ----------")
        print(f"Uptime HTTP: {availability:.2f}%")
        if availability < 99.9:
            print("\033[91m[ALERT]\033[0m Availability bellow 99.9%!")
    
    critical_events = [log for log in parsed_logs["app"] if log["level"] == "CRITICAL"]
    if critical_events:
        print(f"---------- !!! CRITICIAL ALERT !!! ({len(critical_events)}) ----------")
        for err in critical_events:
            print(f"  - [{err['timestamp']}] {err['component']}: {err['message']}")

print("---------- Raport ----------")
print(f"Parsed nginx logs: {len(parsed_logs['nginx'])}")
print(f"Parsed app logs: {len(parsed_logs['app'])}")
print(f"Parsed auth logs: {len(parsed_logs['auth'])}")

suspect_ip_addresses()
error_budget()

