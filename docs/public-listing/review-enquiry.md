# Specialized review enquiry — not sent

For the individual developer's approval. Use the official OpenAI developer support path (if no partner contact, start with the official Help Center support channel); do not request expedited review or send duplicate tickets.

**Subject:** Pre-submission eligibility guidance for AI Commander remote MCP plugin

Hello OpenAI Developer Support,

I am an independent developer of AI Commander, an open-source remote device-management project. I would like to publish it in the public ChatGPT and Codex plugin directory under my individual verified developer identity.

The service has an HTTPS Streamable HTTP MCP endpoint with OAuth authorization-code/PKCE and dynamic client registration. Users install and explicitly pair a native Linux or Windows agent. The current general-purpose integration supports file access, file transfer and terminal commands on devices the user owns or is expressly authorized to manage. Commands run with the OS account authorized during installation; an explicit Linux root installation can have machine-wide permissions. This is not a sandbox. Users can revoke device and OAuth access; device sharing is explicitly authorized. I am not claiming that the existing custom integration already satisfies public-directory requirements.

I have read the plugin guidelines and guidance regarding product-specific review for local execution and arbitrary filesystem access. Before preparing the final submission, could you clarify:

1. Is this kind of user-owned remote-device-management MCP eligible for the public directory? What is the specialized review path for an independent developer who does not have an OpenAI partner contact?
2. Can remote terminal/file operations be eligible when provided with concrete per-operation confirmation, access boundaries, sensitive-data controls and revocation? Is unrestricted OS-account or explicitly root-authorized access ineligible?
3. If broad access is not eligible, is an independently disclosed and technically restricted public integration acceptable? What boundaries for file content, structured operations, download delivery, authentication and user confirmation would be required?
4. Is support for OIDC discovery and verified-email UserInfo mandatory for a public OAuth remote integration, or specifically for enterprise workspace domain restrictions? What additional review evidence would you recommend?

Once the eligible scope is established, I can prepare a persistent isolated reviewer account and paired synthetic-data Linux/Windows devices, actual test cases, a recorded walkthrough and the exact public tool inventory. No private customer data or personal production credentials will be shared.

Project: https://github.com/hctty27/ai-commander  
Cloud: https://github.com/hctty27/ai-commander-cloud  
Current general-purpose custom MCP: https://ai-commander.hcsi.cc/mcp

Thank you for clarifying the right review path.

AI Commander developer

## 中文说明

如实披露当前通用 MCP 的文件访问、终端命令、普通账号与明确 root 安装权限，先询问个人开发者专项评审路径和受审功能边界；询问实际限制和安全要求，而不是隐藏能力。收到官方答复后才决定公开版本的准确工具范围。原通用 MCP 不因本草稿变更。此函尚未发送。
