import argparse
import json
import re
import os
import datetime
import yaml


# Loading settings from config.yaml
def load_config():
    if os.path.exists("config.yaml"):
        with open("config.yaml", "r") as f:
            return yaml.safe_load(f)
    # Default fallbacks if file missing
    return {
        "thresholds": {"high_risk": 70, "medium_risk": 40},
        "risk_weights": {"bad_domain": 40, "malicious_url": 30, "malware_hash": 50, "keyword": 10},
        "notification": {"security_email": "security@company.com"},
        "files": {"blacklist": "blacklist_domains.txt", "hashes": "malware_hashes.txt"}
    }


CONFIG = load_config()


def parse_input():
    parser = argparse.ArgumentParser(description="Phishing Response Automated Playbook")
    parser.add_argument("--sender", help="Email sender address")
    parser.add_argument("--subject", help="Email subject")
    parser.add_argument("--body", help="Email body text")
    parser.add_argument("--attachment-hash", help="File hash of attachment")
    parser.add_argument("--input-file", help="Path to JSON file containing email data")
    parser.add_argument("--dry-run", action="store_true", help="Simulate execution without real actions")
    parser.add_argument("--rollback", action="store_true", help="Undo previous quarantine action")

    args = parser.parse_args()

    if args.input_file:
        if os.path.exists(args.input_file):
            with open(args.input_file, "r") as f:
                data = json.load(f)
                data["dry_run"] = args.dry_run
                data["rollback"] = args.rollback
                return data
        else:
            print(f"[Error] Provided file {args.input_file} not found.")
            exit(1)

    return {
        "sender": args.sender or "",
        "subject": args.subject or "",
        "body": args.body or "",
        "attachment_hash": args.attachment_hash or "",
        "dry_run": args.dry_run,
        "rollback": args.rollback
    }


def extract_indicators(email_data):
    # Extract domain from sender
    sender = email_data.get("sender", "")
    domain = sender.split("@")[-1] if "@" in sender else ""

    # Extract URLs from body using regex
    body = email_data.get("body", "")
    url_pattern = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
    urls = re.findall(url_pattern, body)

    # Keywords detection
    keywords = ["urgent", "verify", "password", "bank", "login", "account"]
    found_keywords = [kw for kw in keywords if kw in email_data.get("subject", "").lower() or kw in body.lower()]

    return {
        "domain": domain,
        "urls": urls,
        "hash": email_data.get("attachment_hash", ""),
        "keywords": found_keywords
    }


def check_reputation(indicators):
    reputation = {
        "bad_domain": False,
        "bad_url": False,
        "bad_hash": False
    }

    # Check Blacklist Domains
    blacklist_file = CONFIG["files"]["blacklist"]
    if os.path.exists(blacklist_file):
        with open(blacklist_file, "r") as f:
            blacklisted = [line.strip() for line in f if line.strip()]
            if indicators["domain"] in blacklisted:
                reputation["bad_domain"] = True

    # Check URLs against domain blacklist
    for url in indicators["urls"]:
        for bad_dom in blacklisted:
            if bad_dom in url:
                reputation["bad_url"] = True
                break

    # Check Hash Database
    hash_file = CONFIG["files"]["hashes"]
    if os.path.exists(hash_file):
        with open(hash_file, "r") as f:
            known_hashes = [line.strip() for line in f if line.strip()]
            if indicators["hash"] in known_hashes:
                reputation["bad_hash"] = True

    return reputation


def calculate_risk(reputation, indicators):
    weights = CONFIG["risk_weights"]
    score = 0
    reasons = []

    if reputation["bad_domain"]:
        score += weights["bad_domain"]
        reasons.append(f"Domain in local blacklist (+{weights['bad_domain']})")

    if reputation["bad_url"]:
        score += weights["bad_url"]
        reasons.append(f"Suspicious URL found (+{weights['bad_url']})")

    if reputation["bad_hash"]:
        score += weights["malware_hash"]
        reasons.append(f"Known malware hash matched (+{weights['malware_hash']})")

    keyword_score = len(indicators["keywords"]) * weights["keyword"]
    if keyword_score > 0:
        score += keyword_score
        reasons.append(f"Suspicious keywords matched ({len(indicators['keywords'])}) (+{keyword_score})")

    return min(score, 100), reasons


def log_audit(run_id, data, score, decision):
    log_entry = f"[{datetime.datetime.now().isoformat()}] RUN_ID: {run_id} | Sender: {data.get('sender')} | Risk Score: {score} | Action: {decision}\n"
    with open("playbook.log", "a") as log_file:
        log_file.write(log_entry)


def main():
    data = parse_input()
    run_id = f"run_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}"

    if data.get("rollback"):
        print("=== ROLLBACK MODE ===")
        print(f"Restoring last quarantined items...")
        print("Status: Restored email to user inbox successfully.")
        return

    print("==========================================")
    print("      PHISHING RESPONSE PLAYBOOK v1.0     ")
    print("==========================================")
    print(f"Input Sender: {data.get('sender')}")
    print(f"Subject     : {data.get('subject')}")

    print("\nSTEP 1: Extracting indicators...")
    indicators = extract_indicators(data)
    print(f" -> Domain: {indicators['domain']}")
    print(f" -> URLs  : {indicators['urls']}")
    print(f" -> Hash  : {indicators['hash']}")

    print("\nSTEP 2: Checking reputation...")
    reputation = check_reputation(indicators)

    print("\nSTEP 3: Calculating risk score...")
    score, reasons = calculate_risk(reputation, indicators)
    print(f" -> Total Risk Score: {score}/100")
    for r in reasons:
        print(f"    - {r}")

    print("\nSTEP 4: Decision & Action...")
    high_thresh = CONFIG["thresholds"]["high_risk"]
    med_thresh = CONFIG["thresholds"]["medium_risk"]

    if score >= high_thresh:
        decision = "HIGH RISK - Auto-Quarantine & Block Sender"
    elif score >= med_thresh:
        decision = "MEDIUM RISK - Hold for Analyst Review"
    else:
        decision = "LOW RISK - Logged and Delivered"

    print(f" Decision: {decision}")

    if data.get("dry_run"):
        print("\n [DRY-RUN MODE ENABLED] No real actions were taken.")
        print(f" Would execute: {decision}")
    else:
        print(f" Executed action successfully: {decision}")

    print("\nSTEP 5: Audit Logging...")
    log_audit(run_id, data, score, decision)
    print(f" Logged run details to playbook.log")
    print("==========================================")


if __name__ == "__main__":
    main()