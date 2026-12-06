# Lab recipe: testing the NIDS on your own traffic

> **Only run these attacks and captures on machines and networks you own.** Port scans, floods and
> password guessing against anyone else's system, or without written permission, are likely illegal.
> Use an **isolated** virtual network with no route to your home, college or office network or the internet.

## 1. The two virtual machines

| VM | Role | Software |
|---|---|---|
| **target** (for example 192.168.56.10) | runs the NIDS and the services under attack | Linux, this project, `tcpdump`, `openssh-server`, `nginx` or `apache2` |
| **attacker** (for example 192.168.56.20) | produces the test traffic | Linux (Kali or Ubuntu), `nmap`, `hping3`, `slowloris`, `hydra`, `curl` |

1. **Install everything while the VMs still have internet** (a temporary NAT adapter).
   * target: `sudo apt install tcpdump openssh-server nginx python3-venv`, then in the project folder
     `python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt`
   * attacker: `sudo apt install nmap hping3 hydra curl pipx && pipx install slowloris && pipx ensurepath`
     (open a new terminal afterwards)
2. Copy your trained `models/cic_*.joblib` files into `models/` on the target (or train there).
3. **Isolate:** remove the NAT adapter. Give each VM one adapter on the same VirtualBox **Internal
   Network** (set static addresses) or **Host-only** network. Host-only also reaches your own host
   computer; Internal Network does not.
4. Check: `ip -br addr` shows the interface name (below `enp0s3`, replace it with yours) and
   `ping -c 3 192.168.56.10` works from the attacker. `ping -c 3 8.8.8.8` should **fail**.
5. Clocks: run `date +%s` on both VMs. They should differ by no more than a second or two. The time
   labels below are taken on the **target**, because its clock stamps the capture.

On the target, make a throwaway account for the password test, and delete it afterwards:
`sudo adduser labuser` (afterwards `sudo deluser --remove-home labuser`).

## 2. Start the capture (target)

```bash
sudo tcpdump -i enp0s3 -s 0 -w lab.pcap 'ip and (tcp or udp)'
```

Leave it running. Optionally watch live too, in other terminals:

```bash
python app.py                                                    # dashboard
sudo venv/bin/python live_capture.py --source live --iface enp0s3
```

Running as root may leave `nids.db` owned by root: `sudo chown $USER nids.db*` afterwards.

## 3. Run the scenario and write down the times

For every window, run this on the **target** just before and just after, and paste the two times into
`lab_labels.csv` (copy `lab_labels_template.csv`):

```bash
date +%Y-%m-%dT%H:%M:%S%:z
```

Leave **at least 2 quiet minutes between windows**, so one test's flows do not spill into the next.

| Order | Window | Run on the attacker |
|---|---|---|
| 1 | benign, 10 min | `for i in $(seq 120); do curl -s http://192.168.56.10/ >/dev/null; sleep 5; done` and an ordinary SSH login or two |
| 2 | nmap (Probe) | `sudo nmap -sS -p 1-1000 192.168.56.10` |
| 3 | hping3 (DoS) | `sudo timeout 30 hping3 -S -p 80 -i u10000 192.168.56.10` (about 100 packets a second) |
| 4 | slowloris (DoS) | `timeout 90 slowloris 192.168.56.10 -p 80 -s 150` |
| 5 | hydra (brute force, R2L) | see below |
| 6 | benign, 10 min | same as window 1 |

```bash
printf '%s\n' 123456 password qwerty letmein admin welcome monkey dragon abc123 iloveyou > small.txt
timeout 180 hydra -l labuser -P small.txt -t 4 ssh://192.168.56.10
```

Make sure the benign traffic is really benign and looks a bit like normal use (web pages, a file copy
with `scp`, an SSH session). A very quiet or repetitive benign window makes false alarms look better
or worse than real use.

## 4. Stop and evaluate

Wait 2 minutes after the last window, stop `tcpdump` with Ctrl+C, then on the target:

```bash
python eval_pcap.py --pcap lab.pcap --labels lab_labels.csv --out lab_report.csv
```

* **DETECTED** means at least one flow from or to `attacker_ip` in that window raised an alert.
  One flagged flow out of thousands also counts, so read the flagged-flow numbers too.
* **Benign flows flagged** is your false alarm rate.
* **NO TRAFFIC** usually means a wrong time, time zone, address or interface.
* Large captures are slow, because flows are checked one at a time. Keep floods short.

Repeat the whole run at least three times, on different days if you can, before trusting a number.

## 5. Clean up

Delete the lab account, and keep `lab.pcap` private: captures can contain addresses and passwords sent
in clear text. Do not commit it to Git.
