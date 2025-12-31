document.addEventListener("DOMContentLoaded", () => {
  chrome.storage.local.get("phishguard_url", (data) => {
    if (data.phishguard_url) {
      document.getElementById("urlInput").value = data.phishguard_url;
      chrome.storage.local.remove("phishguard_url");
      checkPhishing();
    }
  });
});

document.getElementById("checkBtn").addEventListener("click", checkPhishing);

function checkPhishing() {

  const resultBox = document.getElementById("result");
  const input = document.getElementById("urlInput").value.trim();

  // ===== EMPTY INPUT CHECK =====
  if (input === "") {
    resultBox.style.display = "block";
    resultBox.className = "result suspicious";
    resultBox.textContent = "Please enter a URL to check.";
    return;
  }

  let url = input.toLowerCase();
  let normalizedUrl = url.replace(/[-_]/g, " ");

  let score = 0;
  let strongSignals = 0;
  let weakSignals = 0;
  let reasons = [];

  // ===== DOMAIN EXTRACTION =====
  let domain = "";
  try {
    domain = new URL(url).hostname;
  } catch {
    domain = url;
  }

  // ===== KEYWORD LISTS =====
  const brands = ["google", "paypal", "amazon", "facebook", "microsoft", "instagram"];

  const scamKeywords = [
    "internship",
    "job offer",
    "offer letter",
    "registration fee",
    "pay fee",
    "urgent hiring",
    "work from home",
    "stipend",
    "earn"
  ];

  const genericRecruitmentWords = [
    "apply",
    "application",
    "portal",
    "candidates",
    "recruitment",
    "career"
  ];

  const sensitiveActions = [
    "login",
    "verify",
    "update",
    "confirm",
    "password",
    "signin",
    "account"
  ];

  const riskyTLDs = [".xyz", ".top", ".click", ".loan", ".support", ".site"];

  // ===== RULE 1: HTTPS =====
  if (!url.startsWith("https://")) {
    score += 20;
    strongSignals++;
    reasons.push("Does not use HTTPS");
  }

  // ===== RULE 2: URL LENGTH =====
  if (url.length > 60) {
    score += 15;
    weakSignals++;
    reasons.push("Unusually long URL");
  }

  // ===== RULE 3: @ SYMBOL =====
  if (url.includes("@")) {
    score += 25;
    strongSignals++;
    reasons.push("Contains '@' redirect trick");
  }

  // ===== RULE 4: IP ADDRESS =====
  const ipPattern = /https?:\/\/\d+\.\d+\.\d+\.\d+/;
  if (ipPattern.test(url)) {
    score += 30;
    strongSignals++;
    reasons.push("Uses IP address instead of domain");
  }

  // ===== RULE 5: BRAND ABUSE =====
  for (let brand of brands) {
    let fakeBrand = brand
      .replace("o", "0")
      .replace("l", "1")
      .replace("i", "1")
      .replace("e", "3");

    if (url.includes(fakeBrand)) {
      score += 40;
      strongSignals++;
      reasons.push("Fake brand spelling detected");
    }

    if (!domain.includes(brand) && url.includes(brand)) {
      score += 35;
      strongSignals++;
      reasons.push("Brand name used outside official domain");
    }
  }

  // ===== RULE 6: JOB / SCAM KEYWORDS =====
  for (let keyword of scamKeywords) {
    if (normalizedUrl.includes(keyword)) {
      score += 15;
      weakSignals++;
      reasons.push("Job / internship scam wording detected");
      break;
    }
  }

  // ===== RULE 7: GENERIC RECRUITMENT WORDS =====
  for (let word of genericRecruitmentWords) {
    if (normalizedUrl.includes(word)) {
      score += 10;
      weakSignals++;
      reasons.push("Generic recruitment wording detected");
      break;
    }
  }

  // ===== RULE 8: SENSITIVE ACTION WORDS =====
  for (let action of sensitiveActions) {
    if (normalizedUrl.includes(action)) {
      score += 25;
      strongSignals++;
      reasons.push("Sensitive action requested (" + action + ")");
      break;
    }
  }

  // ===== RULE 9: RISKY TLD =====
  for (let tld of riskyTLDs) {
    if (domain.endsWith(tld)) {
      score += 20;
      weakSignals++;
      reasons.push("Suspicious domain extension " + tld);
      break;
    }
  }

  // ===== RULE 10: EXCESSIVE HYPHENS =====
  const hyphenCount = (domain.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    score += 15;
    weakSignals++;
    reasons.push("Too many hyphens in domain");
  }

  // ===== FINAL DECISION =====
  let resultText = "";

  if (strongSignals >= 2) {
    resultText = "❌ Phishing";
  } else if (strongSignals === 1 || weakSignals >= 1) {
    resultText = "⚠️ Suspicious";
  } else {
    resultText = "✅ Legit";
  }

  // ===== OUTPUT =====
  resultBox.style.display = "block";
  resultBox.className = "result";

  if (resultText.includes("Legit")) {
    resultBox.classList.add("safe");
  } else if (resultText.includes("Suspicious")) {
    resultBox.classList.add("suspicious");
  } else {
    resultBox.classList.add("phishing");
  }

  resultBox.innerHTML =
    "<strong>" + resultText + "</strong><br>" +
    "Risk Score: " + score + "<br><br>" +
    reasons.join("<br>");
}
