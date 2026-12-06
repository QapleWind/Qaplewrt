"use strict";

// Curated, offline presets. Sources and coverage notes travel with the UI.
(() => {
  const checked = "2026-10-12";
  const categories = [
    { id: "common", name: "常用服务", help: "Google、YouTube 共用部分账号与资源，建议选择同一出口。" },
    { id: "games", name: "游戏", help: "覆盖常见官网、登录和下载域名，不能完整识别使用独立 IP / UDP 的对局。可先在“线路组”创建游戏线路，再在这里选择。" }
  ];
  const items = [
    {
      id: "google", category: "common", name: "Google",
      description: "搜索、账号和常见静态资源；未包含所有地区域名。",
      domains: ["google.com", "gstatic.com", "googleapis.com", "googleusercontent.com"],
      sources: [{ title: "Google 网络说明", url: "https://knowledge.workspace.google.com/admin/meet/prepare-your-network-for-meet-meetings-and-live-streams" }]
    },
    {
      id: "youtube", category: "common", name: "YouTube",
      description: "网站、短链接、视频和图片资源，含 Google 账号登录。",
      domains: ["youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com", "accounts.google.com"],
      sources: [
        { title: "视频资源说明", url: "https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClGzCAK&lang=en_US" },
        { title: "YouTube 嵌入说明", url: "https://support.google.com/youtube/answer/171780" }
      ]
    },
    {
      id: "chatgpt", category: "common", name: "ChatGPT / OpenAI",
      description: "聊天、API、文件和部分登录验证；语音及第三方功能可能需补充规则。",
      domains: ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "oaistatsig.com", "cdn.openaimerge.com", "challenges.cloudflare.com", "cdn.workos.com", "forwarder.workos.com", "frontend-apps-multi-region.workos.com", "images.workoscdn.com", "setup.workos.com", "workos.imgix.net"],
      sources: [{ title: "OpenAI 网络说明", url: "https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps" }]
    },
    {
      id: "github", category: "common", name: "GitHub",
      description: "代码仓库、API、下载和静态资源。",
      domains: ["github.com", "githubusercontent.com", "githubassets.com"],
      sources: [{ title: "GitHub 代理说明", url: "https://docs.github.com/en/enterprise-cloud%40latest/admin/configuring-settings/hardening-security-for-your-enterprise/restricting-access-to-githubcom-using-a-corporate-proxy" }]
    },
    {
      id: "steam", category: "games", name: "Steam",
      description: "商店、社区和常见下载资源；未纳入共享 CDN 的整个域名。",
      domains: ["steampowered.com", "steamcommunity.com", "steamgames.com", "steamusercontent.com", "steamcontent.com", "steamstatic.com"],
      sources: [{ title: "Steam 网络要求", url: "https://help.steampowered.com/en/faqs/view/2EA8-4D75-DA21-31EB" }]
    },
    {
      id: "epic", category: "games", name: "Epic Games",
      description: "商店、启动器、Unreal 和常见下载 / 验证服务。",
      domains: ["epicgames.com", "unrealengine.com", "epicgames-download1.akamaized.net", "js.hcaptcha.com"],
      sources: [{ title: "Epic 域名清单", url: "https://www.epicgames.com/help/c-36624475/c-35761596/which-domains-need-to-be-whitelisted-to-reach-the-epic-servers-a15422130?lang=en-US" }]
    },
    {
      id: "battlenet", category: "games", name: "Battle.net / 暴雪",
      description: "国际版官网和账号的基础域名；对局及其他下载域名需另行补充。",
      domains: ["battle.net", "blizzard.com"],
      sources: [{ title: "暴雪官方域名说明", url: "https://eu.support.blizzard.com/en/help/article/000009852" }]
    },
    {
      id: "riot", category: "games", name: "Riot · LoL / VALORANT",
      description: "国际版官网和账号的基础域名；未覆盖国服及所有对局服务器。",
      domains: ["riotgames.com", "leagueoflegends.com", "playvalorant.com"],
      sources: [{ title: "Riot 官方网站", url: "https://www.riotgames.com/en" }]
    }
  ];
  const domainKey = (values) => JSON.stringify([...new Set(values.map((v) => v.trim().toLowerCase().replace(/^\.+|\.+$/g, "")))].sort());

  // Append ordinary rules only; never change existing order, targets or values.
  function planRules(presets, existing, target, validTargets) {
    if (!target || !validTargets.includes(target)) throw new Error("请先选择有效的出口或线路组。");
    const rules = [...existing], added = [], skipped = [], conflicts = [];
    for (const preset of presets) {
      const key = domainKey(preset.domains);
      const match = rules.find((r) => r.kind === "domain_suffix" && domainKey(r.values) === key);
      if (match) {
        if (match.target === target) skipped.push(preset.name);
        else conflicts.push({ name: preset.name, target: match.target });
        continue;
      }
      rules.push({ name: preset.name, kind: "domain_suffix", values: [...preset.domains], target });
      added.push(preset.name);
    }
    if (rules.length > 2048) throw new Error("添加后超过 2048 条规则，请先精简现有规则。");
    return { rules, added, skipped, conflicts };
  }
  for (const item of items) {
    Object.freeze(item.domains);
    item.sources.forEach(Object.freeze);
    Object.freeze(item.sources);
    Object.freeze(item);
  }
  categories.forEach(Object.freeze);
  globalThis.SDWAN_POLICY_PRESETS = Object.freeze({ checked, categories: Object.freeze(categories), items: Object.freeze(items), planRules });
})();
