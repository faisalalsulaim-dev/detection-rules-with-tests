# MITRE ATT&CK coverage

Enterprise ATT&CK 20.1. Each row shows one tested signal and its intended tactic mappings.
Counts refer to synthetic fixture expectations.

| Technique | Rule | Log source | Tactics | Match | No match |
| --- | --- | --- | --- | ---: | ---: |
| [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | [New Scheduled Task with an Action in the Public Profile](../rules/win_scheduled_task_public_profile.yml) | `windows/security` | Persistence | 2 | 4 |
| [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | [Successful AWS Root Console Sign-in](../rules/aws_root_console_login.yml) | `aws/cloudtrail` | Initial Access | 2 | 4 |
| [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | [Member Added to Built-in Local Administrators](../rules/win_local_admin_member_added.yml) | `windows/security` | Persistence, Privilege Escalation | 2 | 3 |
| [T1685.002](https://attack.mitre.org/techniques/T1685/002/) | [Successful CloudTrail StopLogging or DeleteTrail](../rules/aws_cloudtrail_logging_stopped.yml) | `aws/cloudtrail` | Defense Impairment | 2 | 4 |
| [T1685.005](https://attack.mitre.org/techniques/T1685/005/) | [Windows Security Audit Log Cleared](../rules/win_security_log_cleared.yml) | `windows/security` | Defense Impairment | 2 | 3 |
