import argparse
import json
import os
import subprocess
import datetime

REGISTRY_FILE = "playbook_registry.json"
HISTORY_FILE = "executions.json"

def get_registry():
    if os.path.exists(REGISTRY_FILE):
        with open(REGISTRY_FILE, "r") as f:
            return json.load(f).get("playbooks", [])
    return []

def log_execution(playbook_id, status):
    history = []
    if os.path.exists(HISTORY_FILE):
        with open(HISTORY_FILE, "r") as f:
            try:
                history = json.load(f)
            except:
                history = []

    history.append({
        "playbook_id": playbook_id,
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status": status
    })

    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=2)

def list_all():
    playbooks = get_registry()
    print("\n==========================================")
    print("          PLAYBOOK MANAGER v1.0           ")
    print("==========================================")
    print("Available Playbooks:")
    for pb in playbooks:
        status = "ENABLED" if pb.get("enabled") else "DISABLED"
        print(f"- {pb.get('id'):<20} [{status}] : {pb.get('description')}")
    print("==========================================\n")

def run_playbook(playbook_id, input_file=None):
    playbooks = get_registry()
    target = next((p for p in playbooks if p["id"] == playbook_id), None)

    if not target:
        print(f"[Error] Playbook '{playbook_id}' not found.")
        return

    script = target.get("script_path")
    if not os.path.exists(script):
        print(f"[Error] Script file '{script}' missing.")
        return

    print(f"[+] Executing: {playbook_id}...")
    cmd = ["python", script]
    if input_file:
        cmd.extend(["--input-file", input_file])

    res = subprocess.run(cmd, capture_output=True, text=True)
    print(res.stdout)

    status = "SUCCESS" if res.returncode == 0 else "FAILED"
    log_execution(playbook_id, status)

def health_check():
    playbooks = get_registry()
    print("\n--- Playbook Health Check ---")
    for pb in playbooks:
        script = pb.get("script_path")
        if os.path.exists(script):
            print(f"[OK] {pb.get('id'):<20} : Healthy")
        else:
            print(f"[!] {pb.get('id'):<20} : Script Missing")
    print("-----------------------------\n")

def main():
    parser = argparse.ArgumentParser(description="SOAR Playbook Manager")
    parser.add_argument("--list", action="store_true", help="List playbooks")
    parser.add_argument("--run", help="Run a playbook by ID")
    parser.add_argument("--input", help="Input file for playbook")
    parser.add_argument("--health-check", action="store_true", help="Health check")

    args = parser.parse_args()

    if args.list:
        list_all()
    elif args.run:
        run_playbook(args.run, args.input)
    elif args.health_check:
        health_check()
    else:
        parser.print_help()

if __name__ == "__main__":
    main()