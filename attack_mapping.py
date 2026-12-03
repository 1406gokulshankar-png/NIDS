# attack_mapping.py
# Purpose: one place that says which attack name belongs to which category.
# Other files (preprocessing, severity scoring) will import this.

# The 5 categories we will use throughout the project
CATEGORIES = ["Normal", "DoS", "Probe", "R2L", "U2R"]

# Dictionary:  attack name  ->  category
ATTACK_CATEGORY = {
    # --- Normal traffic ---
    "normal": "Normal",

    # --- DoS: flooding a server ---
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS",
    "smurf": "DoS", "teardrop": "DoS", "apache2": "DoS", "udpstorm": "DoS",
    "processtable": "DoS", "mailbomb": "DoS", "worm": "DoS",

    # --- Probe: scanning the network ---
    "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe",
    "satan": "Probe", "mscan": "Probe", "saint": "Probe",

    # --- R2L: outsider trying to get in ---
    "ftp_write": "R2L", "guess_passwd": "R2L", "imap": "R2L",
    "multihop": "R2L", "phf": "R2L", "spy": "R2L", "warezclient": "R2L",
    "warezmaster": "R2L", "sendmail": "R2L", "named": "R2L",
    "snmpgetattack": "R2L", "snmpguess": "R2L", "xlock": "R2L",
    "xsnoop": "R2L", "httptunnel": "R2L",

    # --- U2R: normal user trying to become admin ---
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R",
    "rootkit": "U2R", "ps": "U2R", "sqlattack": "U2R", "xterm": "U2R",
}


# ---------------- NEW (Feature 4): MITRE ATT&CK mapping ----------------
# A category-level, approximate mapping to the closest ATT&CK technique.
# NSL-KDD categories are broad, so this is the closest match, not an exact one.
MITRE_ATTACK = {
    "DoS": {
        "technique_id": "T1498", "technique": "Network Denial of Service",
        "tactic": "Impact", "tactic_id": "TA0040",
        "why": "Flooding a service with connections to make it slow or unavailable "
               "is Network Denial of Service.",
        "url": "https://attack.mitre.org/techniques/T1498/",
    },
    "Probe": {
        "technique_id": "T1046", "technique": "Network Service Discovery",
        "tactic": "Discovery", "tactic_id": "TA0007",
        "why": "Scanning hosts and ports to see which services are running "
               "is Network Service Discovery.",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "R2L": {
        "technique_id": "T1110", "technique": "Brute Force",
        "tactic": "Credential Access", "tactic_id": "TA0006",
        "why": "Repeatedly guessing passwords to get into a remote machine is Brute Force. "
               "Other R2L attacks can map to different techniques.",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "U2R": {
        "technique_id": "T1068", "technique": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation", "tactic_id": "TA0004",
        "why": "Exploiting a weakness to gain administrator rights "
               "is Exploitation for Privilege Escalation.",
        "url": "https://attack.mitre.org/techniques/T1068/",
    },
}


def get_mitre(category):
    """MITRE ATT&CK info for a category, or None for Normal / Unknown."""
    return MITRE_ATTACK.get(category)