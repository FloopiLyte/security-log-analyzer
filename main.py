import json
from colorama import Fore, Style, init
from analyzer import SecurityAnalyzer
from suspicious import Suspicious
from utils import write_json

init()

with open("logs.json", "r", encoding="utf-8")as file:
    data = json.load(file)

def build_report():
        report = {
        "Users": analyzer.analyze_users(),
        "IPs": analyzer.analyze_ips(),
        "Possible bruteforce": analyzer.detect_bruteforce(),
        "Suspicious users": suspicious_users.find_suspicious_user(),
        "Suspicious IPs": suspicious_users.find_suspicious_ip(),
        "Rapid attacker": suspicious_users.rapid_attack(),
        "Severity": suspicious_users.calculate_severity()
    }
        return report
analyzer = SecurityAnalyzer(data)

suspicious_users = Suspicious(data, analyzer)

while True:
    choice = input("""----------------------------------
|
|_____1. Analyze users
|
|_____2. Analyze IPs
|
|_____3. Detect bruteforce
|              
|_____4. Suspicious users               
|              
|_____5. Suspicious IPs
|
|_____6. Rapid attack                                                    
|
|_____7. Show severity
|
|_____8. Build report
|                  
|_____9. Save report in .json
|
|____10. Analyze user
|
|____11. Analyze IP
|
|____12. Show dashboard
|
|____13. Exit                 
                                 
Please enter your choice: """)
    print("----------------------------------")
    if choice == "1":
        print(json.dumps(analyzer.analyze_users(), indent=4))
    elif choice == "2":
        print(json.dumps(analyzer.analyze_ips(), indent=4))
    elif choice == "3":
        for user in analyzer.detect_bruteforce():
            print(f"- {user}")
    elif choice == "4":
        for user in suspicious_users.find_suspicious_user():
            print(f"- {user}")
    elif choice == "5":
        for ip in suspicious_users.find_suspicious_ip():
            print(f"- {ip}")
    elif choice == "6":
        for user in suspicious_users.rapid_attack():
            print(f"- {user}")
    elif choice == "7":
        severity = suspicious_users.calculate_severity()

        for user, info in severity.items():

            level = info["severity"]

            if level == "CRITICAL":
                color = Fore.RED

            elif level == "HIGH":
                color = Fore.YELLOW

            elif level == "MEDIUM":
                color = Fore.CYAN

            else:
                color = Fore.GREEN

            print(f"""User: {user}
Severity: {color + level + Style.RESET_ALL}
Reason: {info["reason"]}
----------------------------------
""")
        
    elif choice == "8":
        print(json.dumps(build_report(), indent=4))
    elif choice == "9":
        write_json(build_report())
        print("File was successfully saved.")
    elif choice == "10":
        username = input("Username: ")
        results = analyzer.find_users_info(username)
        print("----------------------------------")
        for event in analyzer.find_users_info(username):
            print(event)
        if "User wasn't founded" not in results:
            print(f"Infos found: {len(results)}")
    elif choice == "11":
        ip_needed = input("IP: ")
        results = analyzer.find_IPs_info(ip_needed)
        print("----------------------------------")
        for event in analyzer.find_IPs_info(ip_needed):
            print(event)
        if "IP not found" not in results:
            print(f"Infos found: {len(results)}")
    elif choice =="12":
        print(analyzer.dashboard())
    elif choice == "13":
        print("Thanks for using this app | made by FloopiLyte")
        break
    else:
        print("Invalid option. Please try again")