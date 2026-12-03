# try_block_flow.py
# Purpose: walk through the whole block / unblock flow against the RUNNING app.
#   1. Start the app in one window:   python app.py
#   2. Run this in another window:    python try_block_flow.py
# Optional:  python try_block_flow.py --pause
#   waits for Enter between the block and the unblock, so you can look at the firewall
#   in between (useful when ENFORCE is on).
# Note: the alert it uses ends up marked False Positive.

import json
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:5000"
problems = []


def call(method, path, body=None):
    """Send one request to the app. Returns (HTTP status code, JSON answer)."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(BASE + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:          # 400, 404, 409 ... still carry a JSON answer
        return error.code, json.loads(error.read().decode("utf-8"))
    except urllib.error.URLError as error:
        raise SystemExit(f"Could not reach {BASE}. Is 'python app.py' running? ({error.reason})")


def step(title, result, expected_code):
    """Print one step with PASS or FAIL, and return the JSON answer."""
    code, data = result
    ok = code == expected_code
    print(f"\n{'PASS' if ok else 'FAIL'}  {title}")
    print(f"      expected HTTP {expected_code}, got HTTP {code}")
    print("      " + json.dumps(data)[:400])
    if not ok:
        problems.append(title)
    return data


code, mode = call("GET", "/api/response/mode")
print("Response mode:", mode["mode"].upper(),
      "(commands are really run!)" if mode["enforce"] else "(nothing is run, commands are only recorded)")

code, alerts = call("GET", "/api/alerts")
candidates = [a for a in alerts
              if a["status"] == "New" and a["source_ip"] and a["attack_type"] != "Unknown"]
if not candidates:
    raise SystemExit("No New alert with an address was found. Run replay.py first "
                     "(and delete nids.db if you just updated the code).")
alert = candidates[0]
alert_id = alert["id"]
print(f"Using alert #{alert_id}: {alert['attack_type']}, {alert['severity']}, address {alert['source_ip']}")

step("Setting the status to 'Blocked' through the normal status route is refused",
     call("POST", f"/api/alerts/{alert_id}/status", {"status": "Blocked"}), 400)
step("Blocking WITHOUT analyst confirmation is refused",
     call("POST", f"/api/alerts/{alert_id}/block", {}), 400)

blocked = step("Blocking WITH analyst confirmation works",
               call("POST", f"/api/alerts/{alert_id}/block", {"confirm": True}), 200)
if blocked.get("alert"):
    print("      status       :", blocked["alert"]["status"])
    print("      mode         :", blocked["alert"]["block_mode"])
    print("      recorded cmd :", blocked["alert"]["block_command"])

if "--pause" in sys.argv:
    input("\nPaused. Look at your firewall now, then press Enter to continue... ")

step("Blocking the same alert again is refused",
     call("POST", f"/api/alerts/{alert_id}/block", {"confirm": True}), 409)
step("Acknowledging a blocked alert is refused",
     call("POST", f"/api/alerts/{alert_id}/status", {"status": "Acknowledged"}), 400)

released = step("Marking it False Positive removes the block",
                call("POST", f"/api/alerts/{alert_id}/status", {"status": "False Positive"}), 200)
if released.get("unblock_command"):
    print("      recorded unblock:", released["unblock_command"])

print("\n" + "=" * 60)
if problems:
    print("SOME STEPS DID NOT BEHAVE AS EXPECTED:")
    for title in problems:
        print("  -", title)
else:
    print("ALL STEPS BEHAVED AS EXPECTED")