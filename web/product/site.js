"use strict";
(() => {
  const nodes = [...document.querySelectorAll("[data-zh]")].map(node => ({
    node,
    en: node.textContent,
    zh: node.dataset.zh,
  }));
  const language = document.getElementById("language");
  const copy = document.getElementById("copy");
  const endpoint = document.getElementById("endpoint");
  const status = document.getElementById("copy-status");
  const description = document.querySelector('meta[name="description"]');
  let saved;
  try { saved = localStorage.getItem("aic-product-language"); } catch (_) {}
  let locale = saved === "zh-CN" || saved === "en" ? saved : (document.documentElement.dataset.regionalLanguage || (navigator.language.toLowerCase().startsWith("zh") ? "zh-CN" : "en"));
  function render() {
    const chinese = locale === "zh-CN";
    document.documentElement.lang = locale;
    for (const item of nodes) item.node.textContent = chinese ? item.zh : item.en;
    language.textContent = chinese ? "EN" : "中文";
    language.setAttribute("aria-label", chinese ? "切换至英文" : "Switch to Chinese");
    document.title = chinese ? "AI Commander — 让 AI 真正动手。" : "AI Commander — Your AI, on your devices.";
    description.content = chinese ? "将你常用的 AI 连接到 Windows 和 Linux 设备，执行命令、处理文件、协作管理设备。" : "Connect your AI to your Windows and Linux devices. Run commands, work with files and collaborate across your machines with AI Commander.";
    status.textContent = "";
  }
  render();
  language.addEventListener("click", () => {
    locale = locale === "en" ? "zh-CN" : "en";
    try { localStorage.setItem("aic-product-language", locale); } catch (_) {}
    render();
  });
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(endpoint.textContent);
      status.textContent = locale === "zh-CN" ? "已复制" : "Copied";
    } catch (_) {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(endpoint);
      selection.removeAllRanges();
      selection.addRange(range);
      status.textContent = locale === "zh-CN" ? "已选中地址，请手动复制" : "URL selected. Copy it manually.";
    }
  });
})();
