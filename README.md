# terraform-plan-guard

[![test](https://github.com/Rohan243/terraform-plan-guard/actions/workflows/test.yml/badge.svg)](https://github.com/Rohan243/terraform-plan-guard/actions/workflows/test.yml)

Five must-fix questions for every Terraform plan on AWS. One "yes" blocks the change.

| | Question | Blocked, for example |
|---|---|---|
| 1 | Is a port open to the whole internet? | port 8080 for `0.0.0.0/0` |
| 2 | Can strangers read private files? | a bucket policy for everybody |
| 3 | Does a role have full admin rights? | `Action: "*"` on `Resource: "*"` |
| 4 | Can a role hand out new permissions without a limit? | `iam:PutRolePolicy` without a permissions boundary |
| 5 | Can a stranger assume a role? | a GitHub Actions role that doesn't name its repository |

## Try it
You need Python 3.10 or newer. No AWS account, nothing to install.
```bash
git clone https://github.com/Rohan243/terraform-plan-guard
cd terraform-plan-guard
python3 plan_guard.py examples/risky.json
```

## Why question 4 matters
`examples/risky` is a deploy role for GitHub Actions. No stored keys, one repository, one branch, one app role. It looks careful. What can a thief do with it?
```text
$ python3 attack_path.py examples/risky.json

  1. write "allow everything" on role shop-photos-app  allowed  iam:PutRolePolicy
  2. add myself to its trust policy                    allowed  iam:UpdateAssumeRolePolicy
  3. assume role shop-photos-app                       allowed  sts:AssumeRole

4 of 4 targets reached. The thief owns the account.
```
`examples/safe` closes this way with one permissions boundary: 0 of 4.

## Use it on your own plan
```bash
terraform plan -out=plan.bin
terraform show -json plan.bin > plan.json
python3 plan_guard.py plan.json
```
Exit code 1 stops the pipeline. A plan contains names and settings of your company, so don't share it.

## Limits
- Five questions, AWS only. Use it next to a scanner like Checkov, not instead of one.
- It reads the plan, not your account. If it can't read a policy before the apply, it doesn't approve it. A network address that is only known after the apply is not checked.
- `attack_path.py` is a small model of the IAM rules for learning, not AWS itself. It needs finished values, like the example files.

## Where it comes from
A lab from my course [AI-Assisted Platform Engineering for Terraform & K8s](https://www.udemy.com/course/ai-assisted-platform-engineering-for-terraform-k8s/). An AI assistant wrote the example Terraform, and the lab is about checking it. The scripts were also written with AI help (Claude). All company names and account numbers are made up.

## License
[MIT](LICENSE): you may use and change this code, also at work.
