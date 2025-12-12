log_entries = [
    "192.168.1.1 - 200",
    "10.0.0.5 - 404",
    "192.168.1.1 - 200",
    "10.0.0.5 - 500",
    "172.16.0.1 - 404",
    "10.0.0.5 - 404",
    "192.168.1.1 - 500",
    "10.0.0.5 - 404"
]

def analyze_logs(log_entries):
    error_dict = {}
    for i in log_entries:
        ip_address, status_code = i.split("-")
        ip_address = ip_address.strip()
        status_code = int(status_code.strip())
        if status_code == 404 or status_code == 500:
            error_caunt = 1
            if ip_address in error_dict:
                error_dict[ip_address] += error_caunt
            else:
                error_dict[ip_address] = error_caunt
    return error_dict
def flag_suspicious_ips(error_dec):
    print("Error Counts:")
    for error_ip, errors in error_dec.items():
        print(f"{error_ip}: {errors}")
        if errors >= 3:
            max_error_ip = error_ip
            max_errors = errors
    print("-" * 30)
    print(f"SECURITY ALERT: {max_error_ip} has {max_errors} errors.")

c = analyze_logs(log_entries)
flag_suspicious_ips(c)