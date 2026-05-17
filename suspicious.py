from datetime import datetime


class Suspicious:
    def __init__(self, data, analyzer):
        self.data = data
        self.analyzer = analyzer

    def find_suspicious_user(self):
        rating = self.analyzer.analyze_users()

        suspicious_users = {}

        for event in self.data:
            login = event["user"]

            if rating[login]["failed"] >= 3:
                suspicious_users[login] = rating[login]["failed"]

        return suspicious_users

    def find_suspicious_ip(self):
        rating = self.analyzer.analyze_ips()

        suspicious_ips = {}

        for event in self.data:
            ip = event["ip"]

            if rating[ip]["failed"] >= 3:
                suspicious_ips[ip] = rating[ip]["failed"]

        return suspicious_ips

    def rapid_attack(self):
        failed_attempt_times = {}

        rapid_users = []

        for event in self.data:
            login = event["user"]
            status = event["status"]
            time = event["time"]

            time_obj = datetime.strptime(time, "%Y-%m-%d %H:%M:%S")

            if login not in failed_attempt_times:
                failed_attempt_times[login] = []

            if status == "failed":
                failed_attempt_times[login].append(time_obj)

            if len(failed_attempt_times[login]) >= 5:

                first = failed_attempt_times[login][0]
                last = failed_attempt_times[login][-1]

                time_difference = last - first

                if time_difference.seconds <= 10:

                    if login not in rapid_users:
                        rapid_users.append(login)

        return rapid_users

    def calculate_severity(self):

        failed_attempt_times = {}

        severity = {}

        for event in self.data:

            login = event["user"]
            status = event["status"]
            time = event["time"]

            time_obj = datetime.strptime(time, "%Y-%m-%d %H:%M:%S")

            if login not in failed_attempt_times:
                failed_attempt_times[login] = []

            if login not in severity:
                severity[login] = {
                    "severity": None,
                    "reason": None
                }

            if status == "failed":
                failed_attempt_times[login].append(time_obj)

            if len(failed_attempt_times[login]) >= 10:

                first = failed_attempt_times[login][0]
                last = failed_attempt_times[login][-1]

                time_difference = last - first
                seconds = time_difference.seconds

                if seconds <= 10:
                    severity[login]["severity"] = "CRITICAL"
                    severity[login]["reason"] = "WARNING: RAPID ATTACK"

                elif seconds <= 30:
                    severity[login]["severity"] = "HIGH"
                    severity[login]["reason"] = "WARNING: POSSIBLE RAPID ATTACK"

                elif seconds <= 60:
                    severity[login]["severity"] = "MEDIUM"
                    severity[login]["reason"] = "User may have forgotten the password"

                else:
                    severity[login]["severity"] = "LOW"
                    severity[login]["reason"] = "Failed login attempt"

            elif len(failed_attempt_times[login]) >= 5:

                first = failed_attempt_times[login][0]
                last = failed_attempt_times[login][-1]

                time_difference = last - first
                seconds = time_difference.seconds

                if seconds <= 5:
                    severity[login]["severity"] = "CRITICAL"
                    severity[login]["reason"] = "WARNING: RAPID ATTACK"

                elif seconds <= 25:
                    severity[login]["severity"] = "HIGH"
                    severity[login]["reason"] = "WARNING: POSSIBLE RAPID ATTACK"

                elif seconds <= 55:
                    severity[login]["severity"] = "MEDIUM"
                    severity[login]["reason"] = "User may have forgotten the password"

                else:
                    severity[login]["severity"] = "LOW"
                    severity[login]["reason"] = "Failed login attempt"

            elif len(failed_attempt_times[login]) >= 3:

                first = failed_attempt_times[login][0]
                last = failed_attempt_times[login][-1]

                time_difference = last - first
                seconds = time_difference.seconds

                if seconds <= 5:
                    severity[login]["severity"] = "CRITICAL"
                    severity[login]["reason"] = "WARNING: RAPID ATTACK"

                elif seconds <= 25:
                    severity[login]["severity"] = "HIGH"
                    severity[login]["reason"] = "WARNING: POSSIBLE RAPID ATTACK"

                elif seconds <= 55:
                    severity[login]["severity"] = "MEDIUM"
                    severity[login]["reason"] = "User may have forgotten the password"

                else:
                    severity[login]["severity"] = "LOW"
                    severity[login]["reason"] = "Failed login attempt"

            else:
                severity[login]["severity"] = "LOW"
                severity[login]["reason"] = "Failed login attempt"

        return severity