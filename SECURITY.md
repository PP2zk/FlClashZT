# Reporting a security issue

Use **Security → Report a vulnerability** on the repository hosting this source when [private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) is enabled. If unavailable, request a private contact through the distribution channel or a public issue with only the subject “Private security contact requested”. Wait for a private channel before sending details. A local copy has no reporting service.

Include the source revision or APK version and origin, Android version and ABI, expected behavior, observed impact and minimal reproduction steps using a test network. Reproduce on the latest available integration when practical. No release branch currently has a guaranteed support period.

Never post subscription URLs, credentials, signing material, ZeroTier identity files, real network IDs, raw packet captures or unredacted screenshots. Use synthetic identifiers. Review even redacted reports before sharing. If a node key may have leaked, revoke that node at the controller. Rotate exposed subscription credentials with their provider.

For ordinary bugs, include the VPN mode, access policy and whether the problem occurs on Wi-Fi, cellular or after switching. See [device checks](DEVICE_TESTS.md).

## 安全问题反馈

如仓库已启用私密漏洞报告，请使用 **Security → Report a vulnerability**。如未启用，只公开请求私密联系方式，确认渠道后再发送细节。请附版本、Android 版本、影响和使用测试网络的复现步骤。不要提供私钥、订阅、真实网络 ID、未脱敏的日志或抓包。如果节点私钥可能泄露，请尽快在控制器中撤销该节点授权。
