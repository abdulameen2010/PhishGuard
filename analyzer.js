const form = document.getElementById("emailForm");
const resultsSection = document.getElementById("results");

const senderInput = document.getElementById("sender");
const replyToInput = document.getElementById("replyTo");
const subjectInput = document.getElementById("subject");
const urlsInput = document.getElementById("urls");
const authInput = document.getElementById("authResults");
const bodyInput = document.getElementById("bodyText");

const sampleBtn = document.getElementById("sampleBtn");
const clearBtn = document.getElementById("clearBtn");
const downloadBtn = document.getElementById("downloadBtn");

let latestReport = null;

const shorteners = [
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "is.gd",
  "buff.ly",
  "cutt.ly",
  "rebrand.ly",
  "shorturl.at",
  "rb.gy"
];

const urgentPhrases = [
  "urgent action required",
  "act immediately",
  "immediate action",
  "account will be suspended",
  "account suspended",
  "account has been locked",
  "verify your account",
  "verify immediately",
  "unusual activity",
  "limited time",
  "expires today",
  "final warning",
  "within 24 hours",
  "your account will be closed"
];

const sensitivePhrases = [
  "send your password",
  "confirm your password",
  "enter your password",
  "share your password",
  "credit card number",
  "bank account details",
  "send your banking details",
  "social security number",
  "one time password",
  "one-time password",
  "verification code",
  "gift card",
  "wire transfer",
  "payment details"
];

function getDomain(email) {
  const match = String(email).match(/@([a-z0-9.-]+\.[a-z]{2,})/i);
  return match ? match[1].toLowerCase() : "";
}

function addFinding(findings, title, description, points, severity = "warning") {
  findings.push({
    title,
    description,
    points,
    severity
  });
}

function extractUrls(text) {
  const matches = String(text).match(/https?:\/\/[^\s<>"')\]]+/gi) || [];
  return matches.map(url => url.replace(/[.,!?;:]+$/, ""));
}

function analyzeUrl(urlText, findings) {
  const urls = [...new Set(
    String(urlText)
      .split(/\s+/)
      .filter(Boolean)
      .flatMap(part => extractUrls(part).length ? extractUrls(part) : [part])
  )];

  urls.forEach(rawUrl => {
    let parsed;

    try {
      const candidate = /^https?:\/\//i.test(rawUrl)
        ? rawUrl
        : `https://${rawUrl}`;

      parsed = new URL(candidate);
    } catch {
      addFinding(
        findings,
        "Unrecognized link format",
        `The link "${rawUrl}" could not be checked as a normal web address.`,
        2,
        "neutral"
      );
      return;
    }

    const hostname = parsed.hostname.toLowerCase();

    if (parsed.protocol === "http:") {
      addFinding(
        findings,
        "Insecure HTTP link",
        `${rawUrl} uses HTTP instead of HTTPS. The connection is not encrypted.`,
        8
      );
    }

    if (shorteners.includes(hostname)) {
      addFinding(
        findings,
        "Shortened URL detected",
        `${rawUrl} uses a URL-shortening service, which hides the final destination.`,
        12
      );
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
      addFinding(
        findings,
        "IP address used as a link",
        `${rawUrl} uses an IP address instead of a recognizable domain name.`,
        15
      );
    }

    if (hostname.startsWith("xn--") || hostname.includes(".xn--")) {
      addFinding(
        findings,
        "Internationalized domain detected",
        `${rawUrl} contains a punycode domain. Check carefully for lookalike characters.`,
        12
      );
    }

    if (parsed.username || parsed.password) {
      addFinding(
        findings,
        "Unusual URL credentials",
        `${rawUrl} contains user information before the hostname, which can be used to disguise a destination.`,
        15
      );
    }
  });
}

function checkPhrases(text, phrases, title, description, points, findings) {
  const lowerText = String(text).toLowerCase();
  const matches = phrases.filter(phrase => lowerText.includes(phrase));

  if (matches.length > 0) {
    const shown = matches.slice(0, 4).map(item => `"${item}"`).join(", ");

    addFinding(
      findings,
      title,
      `${description} Detected wording: ${shown}.`,
      points
    );
  }
}

function analyzeAuthentication(header, findings) {
  const text = String(header).toLowerCase();

  const checks = [
    { name: "SPF", regex: /\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b/ },
    { name: "DKIM", regex: /\bdkim=(pass|fail|neutral|none|temperror|permerror)\b/ },
    { name: "DMARC", regex: /\bdmarc=(pass|fail|bestguesspass|none|temperror|permerror)\b/ }
  ];

  const results = checks.map(check => {
    const match = text.match(check.regex);

    return {
      name: check.name,
      status: match ? match[1] : "not provided"
    };
  });

  results.forEach(result => {
    if (result.status === "fail") {
      addFinding(
        findings,
        `${result.name} authentication failed`,
        `The supplied Authentication-Results header reports ${result.name} as failed.`,
        result.name === "DMARC" ? 20 : 15
      );
    } else if (result.status === "softfail") {
      addFinding(
        findings,
        "SPF softfail detected",
        "The supplied header reports an SPF softfail. This is a warning, not proof of phishing.",
        8
      );
    } else if (result.status === "pass") {
      // A pass is displayed in the authentication section.
    }
  });

  return results;
}

function calculateRisk(findings) {
  return Math.min(
    100,
    findings.reduce((total, finding) => total + finding.points, 0)
  );
}

function getRiskLevel(score) {
  if (score >= 60) {
    return {
      title: "High risk",
      description: "Several warning signs were detected. Treat this email as suspicious and verify it independently.",
      color: "var(--red)"
    };
  }

  if (score >= 25) {
    return {
      title: "Medium risk",
      description: "Some warning signs were detected. Be cautious and verify the sender and any requests.",
      color: "var(--yellow)"
    };
  }

  return {
    title: "Low detected risk",
    description: "Few warning signs were detected by these checks. This does not prove that the email is safe.",
    color: "var(--green)"
  };
}

function renderFindings(findings) {
  const container = document.getElementById("findingsList");
  container.replaceChildren();

  if (findings.length === 0) {
    const item = document.createElement("div");
    item.className = "finding neutral";

    const icon = document.createElement("span");
    icon.className = "finding-icon";
    icon.textContent = "i";

    const content = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = "No obvious warning signs detected";

    const description = document.createElement("p");
    description.textContent = "The checks did not identify any of the indicators included in this analyzer. This is not proof that the email is legitimate.";

    content.append(title, description);
    item.append(icon, content);
    container.append(item);
    return;
  }

  findings.forEach(finding => {
    const item = document.createElement("div");
    item.className = `finding ${finding.severity === "neutral" ? "neutral" : ""}`;

    const icon = document.createElement("span");
    icon.className = "finding-icon";
    icon.textContent = finding.severity === "neutral" ? "i" : "!";

    const content = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = finding.title;

    const description = document.createElement("p");
    description.textContent = finding.description;

    content.append(title, description);
    item.append(icon, content);
    container.append(item);
  });
}

function renderAuthentication(authResults) {
  const container = document.getElementById("authList");
  container.replaceChildren();

  authResults.forEach(result => {
    const item = document.createElement("div");
    item.className = "auth-item";

    const content = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = result.name;

    const description = document.createElement("p");

    if (result.status === "not provided") {
      description.textContent = "No result was found in the supplied header.";
    } else {
      description.textContent = `Reported result: ${result.status.toUpperCase()}.`;
    }

    content.append(title, description);

    const status = document.createElement("span");
    status.className = "auth-status";

    if (result.status === "pass") {
      status.classList.add("pass");
      status.textContent = "PASS";
    } else if (result.status === "fail" || result.status === "softfail") {
      status.classList.add("fail");
      status.textContent = result.status.toUpperCase();
    } else {
      status.textContent = result.status === "not provided"
        ? "UNKNOWN"
        : result.status.toUpperCase();
    }

    item.append(content, status);
    container.append(item);
  });
}

function analyzeEmail() {
  const sender = senderInput.value.trim();
  const replyTo = replyToInput.value.trim();
  const subject = subjectInput.value.trim();
  const urls = urlsInput.value.trim();
  const authHeader = authInput.value.trim();
  const body = bodyInput.value.trim();

  const findings = [];

  if (!sender && !subject && !urls && !authHeader && !body && !replyTo) {
    alert("Please enter some email information before analyzing.");
    return;
  }

  // Check whether the sender address is missing or malformed.
  if (sender && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(sender)) {
    addFinding(
      findings,
      "Unusual sender address",
      "The From field does not look like a standard email address. Check the original email headers.",
      8
    );
  }

  // Compare the sender and Reply-To domains.
  const senderDomain = getDomain(sender);
  const replyDomain = getDomain(replyTo);

  if (senderDomain && replyDomain && senderDomain !== replyDomain) {
    addFinding(
      findings,
      "Sender and Reply-To domains differ",
      `The sender uses ${senderDomain}, but replies go to ${replyDomain}. This can be suspicious and should be verified.`,
      20
    );
  }

  // Check the subject for pressure tactics.
  checkPhrases(
    subject,
    urgentPhrases,
    "Urgent language in subject",
    "The subject contains wording commonly used to pressure recipients",
    10,
    findings
  );

  // Check the email body for urgency and sensitive information requests.
  checkPhrases(
    body,
    urgentPhrases,
    "Urgent or threatening language",
    "The message contains wording that may pressure the recipient",
    10,
    findings
  );

  checkPhrases(
    body,
    sensitivePhrases,
    "Sensitive information or payment request",
    "The message contains wording related to passwords, financial information, verification codes or payments",
    18,
    findings
  );

  // Inspect URLs supplied by the user and URLs appearing in the message.
  const allUrlText = `${urls}\n${extractUrls(body).join("\n")}`;
  analyzeUrl(allUrlText, findings);

  // Read authentication results if supplied.
  const authResults = analyzeAuthentication(authHeader, findings);

  const score = calculateRisk(findings);
  const risk = getRiskLevel(score);

  document.getElementById("scoreNumber").textContent = score;
  document.getElementById("riskTitle").textContent = risk.title;
  document.getElementById("riskDescription").textContent = risk.description;
  document.getElementById("scoreCircle").style.borderColor = risk.color;
  document.getElementById("scoreCircle").style.color = risk.color;

  document.getElementById("findingCount").textContent =
    `${findings.length} indicator(s) found. Each indicator is a reason to investigate, not proof of malicious intent.`;

  renderFindings(findings);
  renderAuthentication(authResults);

  latestReport = {
    date: new Date().toLocaleString(),
    sender: sender || "Not provided",
    replyTo: replyTo || "Not provided",
    subject: subject || "Not provided",
    score,
    risk: risk.title,
    findings,
    authentication: authResults
  };

  resultsSection.hidden = false;
  resultsSection.scrollIntoView({ behavior: "smooth", block: "start" });
}

form.addEventListener("submit", event => {
  event.preventDefault();
  analyzeEmail();
});

sampleBtn.addEventListener("click", () => {
  senderInput.value = "security@example-company.com";
  replyToInput.value = "account.verify@example-mail.net";
  subjectInput.value = "URGENT: Your account will be suspended";
  urlsInput.value = "http://bit.ly/example-login";
  authInput.value = "spf=fail; dkim=fail; dmarc=fail";
  bodyInput.value =
    "Dear customer,\n\n" +
    "Urgent action required! Your account will be suspended within 24 hours.\n\n" +
    "Verify your account immediately and confirm your password and verification code.\n\n" +
    "Click the link above to avoid account closure.\n\n" +
    "Thank you,\nSecurity Team";

  resultsSection.hidden = true;
});

clearBtn.addEventListener("click", () => {
  form.reset();
  resultsSection.hidden = true;
  latestReport = null;
});

downloadBtn.addEventListener("click", () => {
  if (!latestReport) {
    alert("Analyze an email first.");
    return;
  }

  const report = [
    "PHISHGUARD ANALYSIS REPORT",
    "==========================",
    `Date: ${latestReport.date}`,
    "",
    `From: ${latestReport.sender}`,
    `Reply-To: ${latestReport.replyTo}`,
    `Subject: ${latestReport.subject}`,
    "",
    `Risk score: ${latestReport.score}/100`,
    `Risk level: ${latestReport.risk}`,
    "",
    "DETECTED INDICATORS",
    "-------------------",
    ...(latestReport.findings.length
      ? latestReport.findings.map((finding, index) =>
          `${index + 1}. ${finding.title}\n   ${finding.description}`
        )
      : ["No obvious warning signs detected by the available checks."]),
    "",
    "AUTHENTICATION RESULTS",
    "----------------------",
    ...latestReport.authentication.map(result =>
      `${result.name}: ${result.status}`
    ),
    "",
    "DISCLAIMER",
    "This report is generated by a basic browser-based heuristic analyzer.",
    "It does not guarantee that an email is safe or malicious."
  ].join("\n");

  const blob = new Blob([report], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");
  link.href = url;
  link.download = "phishguard-report.txt";

  document.body.appendChild(link);
  link.click();
  link.remove();

  URL.revokeObjectURL(url);
});
