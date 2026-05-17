import json
from colorama import Fore, Style, init
init()
class SecurityAnalyzer:
    def __init__(self, data):
        self.data = data
        
    def analyze_users(self):
        rating = {
        
    }
        for event in self.data:
            login = event["user"]
            status = event["status"]
            if login not in rating:
                rating[login] = {"success": 0, "failed": 0}
            if status == "success":
                rating[login]["success"] += 1
            if status == "failed":
                rating[login]["failed"] += 1
        return rating

    def analyze_ips(self):
        ip_stats = {

    }
        for event in self.data:
            ip = event["ip"]
            status = event["status"]
            if ip not in ip_stats:
                ip_stats[ip] = {"success": 0, "failed": 0}
            if status == "success":
                ip_stats[ip]["success"] += 1
            if status == "failed":
                ip_stats[ip]["failed"] += 1   
        return ip_stats

    def detect_bruteforce(self):
        bruteforce_users = []
        failed_streak = {

    }

        for event in self.data:
            login = event["user"]
            status = event["status"]
            if login not in failed_streak:
                failed_streak[login] = 0
            if status == "success":
                failed_streak[login] = 0
            if status == "failed":
                failed_streak[login] += 1
            if failed_streak[login] == 3:
                if login in bruteforce_users:
                    continue
                else:
                    bruteforce_users.append(login)
        return bruteforce_users
    
    def find_users_info(self, username):
        results = []
        for event in self.data:
            login = event["user"]
            ip = event["ip"]
            status = event["status"]
            time = event["time"]
            if login == username:
                results.append(f"""IP: {ip}
Status: {status}
Time: {time}
----------------------------------""")
        if not results:
            return ["User not found"]
        return results
        
    
    def find_ip_info(self, ip_needed):
        results = []
        for event in self.data:
            login = event["user"]
            ip = event["ip"]
            status = event["status"]
            time = event["time"]
            if ip == ip_needed:
                results.append(f"""User: {login}
Status: {status}
Time: {time}
----------------------------------""")
        if not results:
            return ["IP not found"]
        return results
    
    def dashboard(self):
        rating = {"success": 0, "failed": 0}
        IPs = []
        users = []
        for event in self.data:
            login = event["user"]
            status = event["status"]
            ip = event["ip"]

            if status == "success":
                rating["success"] += 1
            if status == "failed":
                rating["failed"] += 1
            if login not in users:
                users.append(login)
            if ip not in IPs:
                IPs.append(ip)
        print(Fore.MAGENTA + "Users" + Style.RESET_ALL)
        print("----------------------------------")
        for user in users:
            print(f"- {user}")
        print("----------------------------------")
        print(Fore.MAGENTA + "IPs" + Style.RESET_ALL)
        print("----------------------------------")
        for ip in IPs:
            print(f"- {ip}")
        print("----------------------------------")
        dashboard = Fore.GREEN + f"""Success: {Style.RESET_ALL}{rating['success']}
{Fore.RED}Failed: {Style.RESET_ALL}{rating['failed']}"""
        return dashboard

            


        
