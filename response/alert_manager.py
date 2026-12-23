import time


class AlertManager:

    def __init__(self):

        self.last_alert_time = 0
        self.alert_cooldown = 3  # seconds

    def show_alert(self, threat):

        current_time = time.time()

        # Prevent alert spam
        if (
            current_time - self.last_alert_time
            < self.alert_cooldown
        ):
            return

        self.last_alert_time = current_time

        level = threat["level"]
        score = threat["score"]
        reasons = threat["reasons"]

        print("\n" + "=" * 60)

        if level == "CRITICAL":

            print("🚨 CRITICAL THREAT DETECTED 🚨")

        elif level == "HIGH":

            print("⚠ HIGH RISK ACTIVITY DETECTED ⚠")

        elif level == "MEDIUM":

            print("⚠ SUSPICIOUS ACTIVITY DETECTED")

        else:

            print("ℹ LOW RISK EVENT")

        print("-" * 60)

        print(f"Threat Level : {level}")
        print(f"Threat Score : {score}")

        if reasons:

            print("\nReasons:")

            for reason in reasons:

                print(f" • {reason}")

        print("=" * 60)

    def should_block(self, threat):

        return threat["score"] >= 80

    def should_log(self, threat):

        return threat["score"] >= 20

    def reset(self):

        self.last_alert_time = 0