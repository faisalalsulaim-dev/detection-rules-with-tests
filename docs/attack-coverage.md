# MITRE ATT&CK coverage

Enterprise ATT&CK 20.1. Each row shows one tested signal and its intended tactic mappings.
Counts refer to synthetic fixture expectations.

| Technique | Rule | Log source | Tactics | Match | No match |
| --- | --- | --- | --- | ---: | ---: |
| [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | [New Scheduled Task with an Action in the Public Profile](../rules/win_scheduled_task_public_profile.yml) | `windows/security` | Persistence | 6 | 7 |
| [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | [Successful AWS Root Console Sign-in](../rules/aws_root_console_login.yml) | `aws/cloudtrail` | Initial Access | 2 | 4 |
| [T1098.001](https://attack.mitre.org/techniques/T1098/001/) | [Successful IAM Access Key Creation](../rules/aws_iam_access_key_created.yml) | `aws/cloudtrail` | Persistence, Privilege Escalation | 2 | 3 |
| [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | [Member Added to Built-in Local Administrators](../rules/win_local_admin_member_added.yml) | `windows/security` | Persistence, Privilege Escalation | 2 | 3 |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | [Windows User Account Created](../rules/win_user_account_created.yml) | `windows/security` | Persistence | 2 | 3 |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | [Service Installed from a User-Writable Path](../rules/win_service_user_writable_path.yml) | `windows/security` | Persistence, Privilege Escalation | 4 | 4 |
| [T1685.001](https://attack.mitre.org/techniques/T1685/001/) | [Windows Audit Policy Success or Failure Auditing Removed](../rules/win_audit_policy_removed.yml) | `windows/security` | Defense Impairment | 3 | 2 |
| [T1685.002](https://attack.mitre.org/techniques/T1685/002/) | [Successful CloudTrail Configuration Change](../rules/aws_cloudtrail_configuration_changed.yml) | `aws/cloudtrail` | Defense Impairment | 2 | 3 |
| [T1685.002](https://attack.mitre.org/techniques/T1685/002/) | [Successful CloudTrail StopLogging or DeleteTrail](../rules/aws_cloudtrail_logging_stopped.yml) | `aws/cloudtrail` | Defense Impairment | 2 | 4 |
| [T1685.005](https://attack.mitre.org/techniques/T1685/005/) | [Windows Security Audit Log Cleared](../rules/win_security_log_cleared.yml) | `windows/security` | Defense Impairment | 2 | 3 |
