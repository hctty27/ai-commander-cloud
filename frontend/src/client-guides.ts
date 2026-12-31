// Setup instructions are selected in the UI, never executed by the dashboard.
// Only the current deployment's canonical MCP endpoint is interpolated.
export type ClientKind =
  | 'chatgpt'
  | 'gemini'
  | 'claude-web'
  | 'gemini-cli'
  | 'claude'
  | 'opencode'
  | 'antigravity'
  | 'codex'
  | 'workbuddy'
  | 'other'
export const clients: { id: ClientKind; name: string; manual?: boolean }[] = [
  { id: 'chatgpt', name: 'ChatGPT', manual: true },
  { id: 'gemini', name: 'Gemini', manual: true },
  { id: 'claude-web', name: 'Claude', manual: true },
  { id: 'claude', name: 'Claude Code' },
  { id: 'opencode', name: 'OpenCode' },
  { id: 'antigravity', name: 'Google Antigravity' },
  { id: 'codex', name: 'Codex' },
  { id: 'gemini-cli', name: 'Gemini CLI' },
  { id: 'workbuddy', name: 'WorkBuddy' },
  { id: 'other', name: 'Other' }
]
type Guide = {
  command?: string
  steps: string[]
  docs: string
  ai?: boolean
  open?: string
  openLabel?: string
}
export function guide(kind: ClientKind, endpoint: string, zh: boolean): Guide {
  const shared = zh
    ? '完成后打开新的客户端会话，输入「列出我的设备」测试。'
    : 'Start a new client session and ask “List my devices” to test.'
  switch (kind) {
    case 'chatgpt':
      return {
        steps: zh
          ? [
              '打开 ChatGPT 的插件页面，选择「添加自定义 MCP 服务器」（旧版在设置 → 应用）。',
              '名称填 AI Commander，粘贴 MCP 地址，选择 OAuth，创建后在浏览器登录授权。',
              '在新会话中通过 @ 选择该插件，再输入「列出我的设备」。'
            ]
          : [
              'Open ChatGPT Plugins and select Add custom MCP server (legacy: Settings → Apps).',
              'Name it AI Commander, paste the MCP URL, select OAuth, create it and sign in.',
              'In a new chat, select the plugin with @ and ask “List my devices”.'
            ],
        docs: 'https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt',
        open: 'https://chatgpt.com/plugins',
        openLabel: 'Open ChatGPT Plugins'
      }
    case 'gemini':
      return {
        steps: zh
          ? [
              '打开 Gemini 网页版 → 设置 → Connected Apps → Custom apps。',
              '添加 MCP 地址，点击 Next，按提示登录并授权。',
              '自定义应用目前要求位于美国、年满 18 岁、个人 Google 账号、开启历史记录且使用英文界面。',
              shared
            ]
          : [
              'Open Gemini on the web → Settings → Connected Apps → Custom apps.',
              'Add the MCP URL, select Next, and follow the sign-in and authorization prompts.',
              'Custom apps currently require US availability, age 18+, a personal Google Account, History enabled and the English interface.',
              shared
            ],
        docs: 'https://support.google.com/gemini/answer/17209137',
        open: 'https://gemini.google.com/apps',
        openLabel: 'Open Gemini Apps'
      }
    case 'claude-web':
      return {
        steps: zh
          ? [
              '打开 Claude → 设置 → 连接器，添加自定义连接器。',
              '名称填 AI Commander，粘贴 MCP 地址；认证选 OAuth，客户端选自动注册（DCR）。',
              '点击连接，在浏览器登录 AI Commander 并授权。',
              shared
            ]
          : [
              'Open Claude → Settings → Connectors and add a custom connector.',
              'Name it AI Commander, paste the MCP URL, choose OAuth and automatic registration (DCR).',
              'Select Connect, then sign in and authorize AI Commander in your browser.',
              shared
            ],
        docs: 'https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp',
        open: 'https://claude.ai/settings/connectors',
        openLabel: 'Open Claude Connectors'
      }
    case 'gemini-cli':
      return {
        ai: true,
        command: `gemini mcp add --transport http --scope user ai-commander ${endpoint}`,
        steps: zh
          ? [
              '在 Gemini CLI 会话中运行 /mcp auth ai-commander，完成浏览器授权。',
              '如果当前版本已迁移至 Antigravity，请选择 Antigravity 的教程。',
              shared
            ]
          : [
              'In a Gemini CLI session, run /mcp auth ai-commander and complete browser authorization.',
              'If your version has moved to Antigravity, use the Antigravity guide.',
              shared
            ],
        docs: 'https://geminicli.com/docs/tools/mcp-server/'
      }
    case 'claude':
      return {
        ai: true,
        command: `claude mcp add --transport http --scope user ai-commander ${endpoint}`,
        steps: zh
          ? ['在 Claude Code 中输入 /mcp，选择 AI Commander 并完成浏览器授权。', shared]
          : ['In Claude Code, run /mcp, select AI Commander and sign in in your browser.', shared],
        docs: 'https://code.claude.com/docs/en/mcp'
      }
    case 'opencode':
      return {
        ai: true,
        command: `opencode mcp add ai-commander --url ${endpoint}\nopencode mcp auth ai-commander`,
        steps: zh
          ? [
              '旧版本可运行 opencode mcp add，选择 Remote 并输入地址。',
              '在 /mcps（旧版 /mcp）中检查连接状态。',
              shared
            ]
          : [
              'On older versions, use opencode mcp add, choose Remote and enter the URL.',
              'Check the connection in /mcps (older versions: /mcp).',
              shared
            ],
        docs: 'https://opencode.ai/docs/mcp-servers/'
      }
    case 'antigravity':
      return {
        ai: true,
        command: `agy mcp add --type http ai-commander ${endpoint}`,
        steps: zh
          ? [
              '在 Antigravity 的 Plugins → Installed → MCP Servers 中添加自定义远程服务器，OAuth 选 Automatic。',
              '点击 Authenticate 完成授权；CLI 中可使用 /mcp。',
              shared
            ]
          : [
              'In Antigravity, open Plugins → Installed → MCP Servers and add a custom remote server with Automatic OAuth.',
              'Select Authenticate; in the CLI use /mcp.',
              shared
            ],
        docs: 'https://antigravity.google/docs/mcp/'
      }
    case 'codex':
      return {
        ai: true,
        command: `codex mcp add ai-commander --url ${endpoint}`,
        steps: zh
          ? ['在 Codex 会话中运行 /mcp login ai-commander，完成浏览器授权。', shared]
          : [
              'In a Codex session, run /mcp login ai-commander and complete browser authorization.',
              shared
            ],
        docs: 'https://developers.openai.com/codex/mcp'
      }
    case 'workbuddy':
      return {
        ai: true,
        command: JSON.stringify(
          { mcpServers: { 'ai-commander': { type: 'streamableHttp', url: endpoint } } },
          null,
          2
        ),
        steps: zh
          ? [
              '在 WorkBuddy 中打开「连接器」→「自定义连接器」，添加远程 MCP 配置。',
              '如提示认证，请点击连接，在浏览器完成 OAuth 授权。',
              '连接失败时查看客户端的 OAuth 错误；实际兼容性尚待验证。',
              shared
            ]
          : [
              'Open WorkBuddy Connectors → Custom connector and add the remote MCP configuration.',
              'If authentication is requested, select Connect and complete OAuth in your browser.',
              'If connection fails, inspect the OAuth error; end-to-end compatibility is not yet verified.',
              shared
            ],
        docs: 'https://www.workbuddy.cn/docs/workbuddy/From-Beginner-to-Expert-Guide/Function-Description/Connector'
      }
    default:
      return {
        ai: true,
        steps: zh
          ? [
              '传输方式：Streamable HTTP',
              '认证：OAuth 2.0（自动动态客户端注册），范围 mcp:access。',
              '添加 MCP 地址，完成浏览器授权。',
              shared
            ]
          : [
              'Transport: Streamable HTTP',
              'Authentication: OAuth 2.0 (automatic dynamic client registration), scope mcp:access.',
              'Add the MCP URL and complete browser authorization.',
              shared
            ],
        docs: 'https://modelcontextprotocol.io/'
      }
  }
}
export function setupPrompt(kind: ClientKind, endpoint: string, zh: boolean): string {
  const client = clients.find((c) => c.id === kind)?.name || 'MCP client'
  const selected = guide(kind, endpoint, zh)
  const name = kind === 'other' ? (zh ? '当前 MCP 客户端' : 'my current MCP client') : client
  const command = selected.command
    ? zh
      ? `\n可参考命令或配置（先检查本机版本与现有配置）：\n${selected.command}\n`
      : `\nSuggested commands or configuration (first check the installed version and existing configuration):\n${selected.command}\n`
    : '\n'
  return zh
    ? `请帮我在${name}中接入 AI Commander（远程 MCP），名称 ai-commander，地址 ${endpoint}。使用 Streamable HTTP、OAuth 自动授权，scope mcp:access，无需 API Key。${command}优先使用用户级配置，先检查是否已存在同名连接，保留其他所有配置，不重复创建、不覆盖不同地址的连接。根据当前客户端版本添加并检查连接，浏览器登录和 OAuth 授权由我亲自完成，不索取密码或令牌。授权后仅调用 list_devices 进行只读验证，并告诉我连接结果。若无法直接配置，请给出准确的手动步骤。\n官方客户端文档：${selected.docs}`
    : `Connect AI Commander as a remote MCP server named ai-commander in ${name}, with URL ${endpoint}. Use Streamable HTTP, automatic OAuth authorization and scope mcp:access; no API key is needed.${command}Prefer user-level configuration. Check for an existing connection before adding it; preserve all other settings and do not overwrite a differently configured connection. Configure according to the installed client version, then let me complete browser login and OAuth consent myself. Do not request passwords or tokens. After authorization, verify with the read-only list_devices tool and report the connection status. If configuration is not possible, provide exact manual steps.\nOfficial client documentation: ${selected.docs}`
}
