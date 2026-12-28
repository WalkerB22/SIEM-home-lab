# SIEM-home-lab
A home SIEM built with Splunk to collect logs from multiple machines, detect suspicious activity, and alert on simulated attacks.

# Overview 

This project sets up Splunk as a SIEM in a three-VM lab. Logs from an Ubuntu Server and a Windows 10 endpoint are centralized into Splunk, searched with SPL, visualized on a monitoring dashboard, and used to trigger an alert on a simulated SSH brute-force attack from a Kali attacker machine.

# Lab Environment

- Hypervisor: VirtualBox on Windows
- Network: NAT Network (LabNet), 10.0.2.0/24
- SIEM: Splunk Enterprise 10.6.0 on Ubuntu Server

| Hostname    | OS            | Role                 | IP       |
|-------------|---------------|----------------------|----------|
| kali        | Kali Linux    | Attacker             | 10.0.2.5 |
| ubuntu-srvr | Ubuntu Server | Splunk SIEM + target | 10.0.2.3 |
| win-client  | Windows 10    | Endpoint / target    | 10.0.2.6 |

# Architecture

- Splunk runs on the Ubuntu server and receives logs on port 9997
- The Ubuntu server's own auth log is read with a local file monitor input
- The Windows endpoint runs a Splunk Universal Forwarder that ships its event logs to the server.
- Kali generates the attack traffic (failed SSH logins, connection attemps)


<img width="649" height="589" alt="home_lab_diagram" src="https://github.com/user-attachments/assets/929a0ec1-8d00-4243-9d8d-42f7a4493562" />

| Source machine | Data | How it's collected | Index | Sourcetype |
|----------------|------|--------------------|-------|------------|
| ubuntu-srvr | /var/log/auth.log | Local file monitor input | main | linux_secure |
| win-client | Security / System / Application event logs | Universal Forwarder → 9997 | windows_logs | WinEventLog:* |

# Ubuntu Server Input

rsyslog was installed so the auth.log is written then added in Splunk under Settings > Add Datta > Monitor. The splunk account was added to the adm group so it can read the log.

# Windows Forwarder Input

The Universal Forwarder was pointed at 10.0.2.3:9997, with an inputs.conf specifying which event logs to send:

[WinEventLog://Security]
disabled = 0
index = windows_logs

[WinEventLog://System]
disabled = 0
index = windows_logs

[WinEventLog://Application]
disabled = 0
index = windows_logs 

# Detection (SPL)

- Failed SSH logins by source IP
    index=main sourcetype=linux_secure "Failed password"| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"| stats count by src_ip, user| sort -count

- Failed SSH logins overtime
    index=main sourcetype=linux_secure "Failed password" | timechart count

- Connection attempts by source IP
    index=main sourcetype=linux_secure| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"| stats count by src_ip| sort -count

- Failed Windows logins
    index=windows_logs source="WinEventLog:Security" EventCode=4625| stats count by Account_Name, Source_Network_Address

<img width="1241" height="612" alt="Screenshot 2026-12-27 154029" src="https://github.com/user-attachments/assets/9c01b3e8-548e-4e89-ae97-70fb7b70aaee" />

<img width="1142" height="492" alt="Screenshot 2026-12-27 154047" src="https://github.com/user-attachments/assets/92feca8f-6241-4f87-98f6-c51e1394bdfb" />

<img width="1273" height="652" alt="Screenshot 2026-12-27 154106" src="https://github.com/user-attachments/assets/0ffeefa6-3858-41a5-a42f-24511c8d5d3f" />


# Alert: Brute-Force Detection

  Scheduled alert that flags any source IP with 5 or more failed SSH logins

  index=main sourcetype=linux_secure "Failed password"| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"| stats count by src_ip| where count >= 5

  Settings for the alert

  - Type: Scheduled every 15 minutes over the last 15 minutes
  - Trigger: Number of Results > 0
  - Severity: High
  - Action Add to Triggered Alerts

  This was tested on Kali by using a loop of failed logins to trip the set threshold, and the alert fired as intended.

  for i in $(seq 1 8); do ssh baduser@10.0.2.3; done

  <img width="1118" height="820" alt="triggered_alert" src="https://github.com/user-attachments/assets/8852a20a-45a2-4280-8a3d-c4a80c60d78a" />

  # Troubleshooting

  - Splunk wouldn't start as root, so it was configured to run under a dedicated Splunk service account
  - auth.log was missing, so rsyslog was installed to produce /var/log/auth.log
  - Forwarder wouldn't send data at first. First confirmed the receiving port was listening and confirmed it was configured to 10.0.2.3:9997. What fixed it in the end was getting inputs.conf set up correctly with the WinEventLog stanzas and making sure the forwarder loaded. This was confirmed by using splunk list inputstatus, then restarting the forwarder so it would pick up the inputs.

 # Skills Demonstrated

- SIEM deployment and log centralization
- Universal Forwarder configuration
- SPL search, field extraction, and dashboards
- Alerting on attacker behavio
- Linux administration and troubleshooting.

