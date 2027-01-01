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
  const examples = {
    server: { target: "prod-server", command: "systemctl is-active nginx", result: "active",
      en: ["Check whether nginx is running on the production server. Do not restart it.", "nginx is active. No service was restarted."],
      zh: ["查看生产服务器的 nginx 是否正在运行，不要重启。", "nginx 正在运行，未重启服务。"] },
    work: { target: "work-pc", command: "Get-ChildItem C:\\Reports -Filter *.pdf", result: "weekly-report.pdf",
      en: ["Find PDF reports on my work PC.", "The example report is weekly-report.pdf. No files were changed."],
      zh: ["找到工作电脑上的 PDF 报告。", "示例文件为 weekly-report.pdf，未修改任何文件。"] },
    dev: { target: "dev-machine", command: "git status --short", result: "M src/main.rs",
      en: ["Check which files are changed on my development machine.", "The example working tree has one modified file: src/main.rs."],
      zh: ["查看开发机当前修改了哪些文件。", "示例工作区有一个已修改文件：src/main.rs。"] }
  };
  const deviceButtons = [...document.querySelectorAll(".device-selector")];
  let selectedExample = "server";
  function renderExample() {
    const example = examples[selectedExample];
    const labels = locale === "zh-CN" ? example.zh : example.en;
    document.getElementById("example-request").textContent = labels[0];
    document.getElementById("example-summary").textContent = labels[1];
    document.getElementById("example-target").textContent = example.target;
    document.getElementById("example-command").textContent = example.command;
    document.getElementById("example-result").textContent = example.result;
    for (const button of deviceButtons) {
      const active = button.dataset.example === selectedExample;
      button.classList.toggle("active", active);
      button.setAttribute("aria-pressed", String(active));
    }
  }
  const showcase = document.querySelector(".showcase");
  for (const button of deviceButtons) button.addEventListener("click", () => {
    if (selectedExample === button.dataset.example) return;
    selectedExample = button.dataset.example;
    renderExample();
    // Replay a short, compositor-only sequence; no layout or network work.
    showcase.classList.remove("example-changing");
    requestAnimationFrame(() => requestAnimationFrame(() => showcase.classList.add("example-changing")));
  });
  if ("IntersectionObserver" in window && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
    const observer = new IntersectionObserver(entries => {
      for (const entry of entries) if (entry.isIntersecting) {
        entry.target.classList.add("entering");
        observer.unobserve(entry.target);
      }
    }, { threshold: 0.12 });
    document.querySelectorAll(".feature-row,.legacy-evidence,.section-heading").forEach(node => observer.observe(node));
  }
  function render() {
    const chinese = locale === "zh-CN";
    document.documentElement.lang = locale;
    for (const item of nodes) item.node.textContent = chinese ? item.zh : item.en;
    language.textContent = chinese ? "EN" : "中文";
    language.setAttribute("aria-label", chinese ? "切换至英文" : "Switch to Chinese");
    document.title = chinese ? "AI Commander — 让 AI 真正动手。" : "AI Commander — Your AI, on your devices.";
    description.content = chinese ? "将你常用的 AI 连接到 Windows 和 Linux 设备，执行命令、处理文件、协作管理设备。" : "Connect your AI to your Windows and Linux devices. Run commands, work with files and collaborate across your machines with AI Commander.";
    status.textContent = "";
    renderExample();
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
