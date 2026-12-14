RULES=[
 {"rule_id":"SL-AUTH-001","name":"Repeated authentication failures","severity":"HIGH","data_sources":["Linux SSH/PAM","Windows Security 4625"],"false_positives":["NAT gateways","password managers","user error","authorized testing"]},
 {"rule_id":"SL-AUTH-002","name":"Successful authentication after failures","severity":"MEDIUM","data_sources":["Linux SSH","Windows Security 4624/4625"],"false_positives":["User correcting a password","shared egress IP","VPN concentrators"]},
 {"rule_id":"SL-PRIV-001","name":"Privileged activity observed","severity":"MEDIUM","data_sources":["Linux sudo","Windows Security 4672"],"false_positives":["Expected administration","scheduled maintenance"]},
 {"rule_id":"SL-USER-001","name":"User account created","severity":"HIGH","data_sources":["Windows Security 4720"],"false_positives":["Approved onboarding","service provisioning"]},
 {"rule_id":"SL-USER-002","name":"Privileged group membership changed","severity":"HIGH","data_sources":["Windows Security 4732"],"false_positives":["Approved access changes"]},
 {"rule_id":"SL-PROC-001","name":"Suspicious process indicator","severity":"HIGH","data_sources":["Windows Security 4688"],"false_positives":["Legitimate administration and software deployment"]},
 {"rule_id":"SL-SERVICE-001","name":"Service installation observed","severity":"HIGH","data_sources":["Windows Security 4697"],"false_positives":["Approved software installation"]},
 {"rule_id":"SL-LOG-001","name":"Security log cleared","severity":"HIGH","data_sources":["Windows Security 1102"],"false_positives":["Authorized log maintenance; investigate regardless"]},
]
