"""Setting audits (`validators.setting_audit`, off as shipped): reads of the own settings
of a cloud account, a cluster or a container engine, with an account the client supplies for
the engagement.

`contract` holds what an audit is, `calls` the one way to a provider's interface, `aws`,
`azure` and `gcp` the reads of each provider, `ways` what stands between an outside tool and
the provider, `prowler` that tool, `run` the engagement's one round of them.

Three rules hold for every provider. Nothing is asked that `engagement_terms.audit_targets`
does not name, and the account the login really belongs to is read back and compared first.
A login that can write is not used unless the operator allows it. And a finding is a setting
the harness read itself, twice, from the provider; what only a tool says stays a lead.
"""
