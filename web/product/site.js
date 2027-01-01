"use strict";
(() => {
  const nodes = [...document.querySelectorAll("[data-zh]")].map(node => ({
    node, en: node.textContent, zh: node.dataset.zh,
  }));
  const language = document.getElementById("language");
  const description = document.querySelector('meta[name="description"]');
  let saved;
  try { saved = localStorage.getItem("aic-product-language"); } catch (_) {}
  let locale = saved === "zh-CN" || saved === "en" ? saved :
    (document.documentElement.dataset.regionalLanguage || (navigator.language.toLowerCase().startsWith("zh") ? "zh-CN" : "en"));
  function render() {
    const chinese = locale === "zh-CN";
    document.documentElement.lang = locale;
    for (const item of nodes) item.node.textContent = chinese ? item.zh : item.en;
    language.textContent = chinese ? "EN" : "中文";
    language.setAttribute("aria-label", chinese ? "切换至英文" : "Switch to Chinese");
    document.title = chinese ? "AI Commander — 让 AI 操作你的设备。" : "AI Commander — Let AI work on your devices.";
    description.content = chinese ? "将你常用的 AI 连接到 Windows 和 Linux 设备，执行命令、处理文件、跨设备协作。" : "Connect your AI to Windows and Linux devices. Run commands, work with files and collaborate with AI Commander.";
  }
  render();
  language.addEventListener("click", () => {
    locale = locale === "en" ? "zh-CN" : "en";
    try { localStorage.setItem("aic-product-language", locale); } catch (_) {}
    render();
  });
})();
