# Security Policy

> [!IMPORTANT]
> This is not an official Google product. The code is provided "as-is" as a demonstration only, and Google offers no support, warranties, or liability of any kind with its regard. This code is not eligible for the Google Open Source Software Vulnerability Rewards Program.

## Reporting a vulnerability

Please do not report security problems in public issues.

- Use GitHub's private vulnerability reporting where it is available: open the **Security** tab of this repository and choose **Report a vulnerability**.
- If that option is not available, open an issue that says only that you have a security report and asks for a private channel. Do not include exploit details.

Reports are handled on a best-effort basis. There is no guaranteed response time and no bounty.

## Scope notes

- `secret_app/` is a deliberately naive demo target that falls for prompt injection by design. Its "secret" is fake and generated at run time. Its weaknesses are not vulnerabilities.
- The key strings in the README and in test files (for example `AKIAIOSFODNN7EXAMPLE`) are documentation placeholders, not real credentials.

## Running Guarder safely

- Set a strong `ADMIN_API_KEY` and do not expose the admin console to the public internet.
- Keep `.env`, `*.tfvars`, Terraform state, and private keys out of version control. The provided `.gitignore` already excludes them.
