# Ansible role

```yaml
- hosts: all
  become: true
  roles:
    - role: hekim
      vars:
        hekim_action: notify          # the default; "patch" at your own risk
        hekim_email_to: [noc@example.com]
        hekim_cvenow_api_key: "{{ vault_cvenow_key }}"
        hekim_webhooks: ["{{ vault_slack_webhook }}"]
```

Copy `roles/hekim` into your roles path. The binary is checked against the
release's `SHA512SUMS` before it is installed. Keep keys and webhook URLs
in Ansible Vault.
