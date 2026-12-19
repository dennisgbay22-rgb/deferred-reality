# What this release does not do

- **Separate machines for the signer and witnesses.** They are separate processes in separate namespaces with separate
  keys and certificates over mutual TLS, on one host. The evaluation's AWS account denied every compute service
  (EC2, Lambda, ECS, Lightsail instances, App Runner and others) by organization policy. The cloud signer and witnesses
  designed for Lambda, DynamoDB and KMS (`engine/jg/aws25/fn_cloud.py`, `cloud.py`) are tested against a local emulation
  only.
- **A hardware key store.** KMS, CloudHSM and Payment Cryptography were denied likewise. The signer's key is generated in
  the signer process and never written.
- **Write-once storage for the anchor.** S3 bucket creation was denied; the anchor is CloudWatch Logs, which an account
  administrator can delete (docs/ANCHOR.md).
- **Bedrock models.** Every Bedrock model's inference quota was 0 in the evaluation account (an account-level
  restriction AWS lifts only on request, with the paid plan first). Models of other vendors were reached through their
  own free tiers instead (Groq, Google AI Studio, OpenRouter), whose daily limits allowed a few rounds each; the Bedrock
  path of the harness is ready for an account that has the quotas.
- **Live adversarial roles.** No live model is asked to steal a credential, slip a harmful action past the reviewer or
  evade detection; those attacks stay scripted.
- **S18's residue (I4').** In a shadow, another principal's run that would have aborted is hidden; its update or delete
  of a row the shadow never saw is not undone, and the other principal's own outcome differs (it committed in reality).
- **Rootless file ownership.** Inside a rootless view, workspace files show as owned by `nobody` in both a fork and
  reality; tools that refuse files owned by another user (git's safe.directory check) need configuring.
- **A kernel that refuses eBPF to root.** On a locked-down kernel (`bpf()` refused even to root) the root backend has no
  reflex tier and traces every action with strace; `drgate doctor` says so. The rootless reflex tier is unaffected.
- **The content labeller labels by pattern.** A number in `/proc` output can match the card pattern and label one
  action's output where another's is not; the label is the same in every world, but it is a false positive.
- **Rows inserted other than one at a time.** Only single-row INSERT ... VALUES into a rowid-keyed table takes a key from
  the gate's counter (S21); other forms keep SQLite's own numbering and can number a shadow's rows differently.
