"use strict";

const get = (id) => document.getElementById(id);

let latestReport = null;

const suspiciousPhrases = [
    "verify your account",
    "account suspended",
    "account has been suspended",
    "unusual activity",
    "immediate action",
    "act immediately",
    "urgent action required",
    "your account will be closed",
    "confirm your password",
    "reset your password",
    "click here immediately",
    "payment failed",
    "your account is locked",
    "limited time",
    "you have won",
    "claim your prize",
    "send your password"
];

const sensitivePhrases = [
    "password",
    "credit card",
    "bank account",
    "social security",
    "one-time password",
    "otp",
    "login credentials",
    "bank details"
];

const shorteners = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "ow.ly"
];

function addFinding(findings, message, points) {
    findings.push({
        message,
        points
    });
}

function extractDomain(email) {
    const value = email.trim().toLowerCase();
    const match = value.match(/^[^@\s]+@([^@\s]+)$/);

    return match ? match[1] : null;
}

function analyzeUrl(rawUrl, findings) {
    let url;

    try {
        const cleaned = rawUrl.trim();

        if (!cleaned) {
            return;
        }

        url = new URL(
            /^[a-z][a-z0-9+.-]*:\/\//i.test(cleaned)
                ? cleaned
                : `https://${cleaned}`
        );
    } catch {
        addFinding(
            findings,
            `A link could not be parsed: ${rawUrl}`,
            8
        );
        return;
    }

    const hostname = url.hostname.toLowerCase();

    if (url.protocol === "http:") {
        addFinding(
            `The link uses HTTP instead of HTTPS: ${hostname}`,
            8
        );
    }

    if (shorteners.includes(hostname)) {
        addFinding(
            `A URL shortening service was detected: ${hostname}. Its final destination is hidden.`,
            10
        );
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
        addFinding(
            `The link uses an IP address instead of a normal domain: ${hostname}`,
            15
        );
    }

    if (hostname.includes("xn--")) {
        addFinding(
            `The domain contains punycode, which can be used in lookalike domains: ${hostname}`,
            15
        );
    }

    if (url.username || url.password) {
        addFinding(
            `The URL contains username/password information before the host: ${hostname}`,
            15
        );
    }

    if (hostname.split(".").length > 5) {
        addFinding(
            `The link uses an unusually long subdomain structure: ${hostname}`,
            5
        );
    }
}

function analyzeAuthentication(authText, findings) {
    if (!authText.trim()) {
        return;
    }

    const checks = ["spf", "dkim", "dmarc"];

    checks.forEach((check) => {
        const expression = new RegExp(
            `\\b${check}\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror)`,
            "gi"
        );

        const matches = [...authText.matchAll(expression)];

        if (!matches.length) {
            return;
        }

        const results = matches.map((match) => match[1].toLowerCase());

        if (results.includes("fail")) {
            addFinding(
                `${check.toUpperCase()} authentication failure was reported in the supplied header.`,
                15
            );
        } else if (results.includes("softfail")) {
            addFinding(
                `${check.toUpperCase()} returned softfail in the supplied header.`,
                8
            );
        } else if (results.includes("pass")) {
            findings.push({
                message: `${check.toUpperCase()} reported pass in the supplied header.`,
                points: 0,
                safe: true
            });
        } else {
            addFinding(
                `${check.toUpperCase()} did not report a clear pass in the supplied header.`,
                4
            );
        }
    });
}

function getRiskLevel(score) {
    if (score >= 60) {
        return {
            title: "Potentially dangerous",
            badge: "DANGEROUS",
            description:
                "Multiple phishing indicators were detected. Avoid clicking links or providing personal information. Verify the message independently.",
            color: "var(--red)"
        };
    }

    if (score >= 25) {
        return {
            title: "Suspicious email",
            badge: "CAUTION",
            description:
                "Some warning signs were detected. Be careful and verify the sender before taking action.",
            color: "var(--yellow)"
        };
    }

    return {
        title: "No obvious danger detected",
        badge: "LOW RISK",
        description:
            "Few warning signs were detected. This does not prove the email is legitimate or safe.",
        color: "var(--green)"
    };
}

function analyzeEmail() {
    const sender = get("sender").value.trim();
    const replyTo = get("replyTo").value.trim();
    const subject = get("subject").value.trim();
    const urlsText = get("urls").value.trim();
    const authResults = get("authResults").value;
    const emailBody = get("emailBody").value;

    const findings = [];

    if (!sender && !subject && !urlsText && !emailBody.trim()) {
        alert("Please enter some email information before analyzing.");
        return;
    }

    // Sender and Reply-To comparison.
    const senderDomain = extractDomain(sender);
    const replyDomain = extractDomain(replyTo);

    if (sender && !senderDomain) {
        addFinding(
            findings,
            "The sender email address does not appear to be valid.",
            8
        );
    }

    if (replyTo && !replyDomain) {
        addFinding(
            findings,
            "The Reply-To address does not appear to be valid.",
            8
        );
    }

    if (
        senderDomain &&
        replyDomain &&
        senderDomain !== replyDomain
    ) {
        addFinding(
            findings,
            `Sender and Reply-To use different domains: ${senderDomain} and ${replyDomain}.`,
            20
        );
    }

    // Subject and email body.
    const combinedText = `${subject}\n${emailBody}`.toLowerCase();

    suspiciousPhrases.forEach((phrase) => {
        if (combinedText.includes(phrase)) {
            addFinding(
                `Potentially manipulative or urgent wording detected: "${phrase}".`,
                7
            );
        }
    });

    sensitivePhrases.forEach((phrase) => {
        if (combinedText.includes(phrase)) {
            addFinding(
                `The email mentions sensitive information: "${phrase}".`,
                5
            );
        }
    });

    // URL checks.
    const urls = urlsText
        .split(/\s+/)
        .map((url) => url.trim())
        .filter(Boolean);

    urls.forEach((url) => analyzeUrl(url, findings));

    // Authentication checks.
    analyzeAuthentication(authResults, findings);

    if (!sender) {
        addFinding(
            findings,
            "No sender address was supplied, so sender identity could not be assessed.",
            3
        );
    }

    if (!urls.length) {
        findings.push({
            message: "No links were supplied for URL inspection.",
            points: 0,
            safe: true
        });
    }

    if (!authResults.trim()) {
        findings.push({
            message: "No authentication results were supplied. SPF, DKIM and DMARC could not be assessed.",
            points: 0,
            safe: true
        });
    }

    const score = Math.min(
        100,
        findings.reduce((total, finding) => total + finding.points, 0)
    );

    const risk = getRiskLevel(score);

    latestReport = {
        date: new Date().toLocaleString(),
        sender,
        replyTo,
        subject,
        score,
        verdict: risk.badge,
        findings
    };

    displayResults(score, risk, findings);
}

function displayResults(score, risk, findings) {
    const results = get("results");
    const verdictBadge = get("verdictBadge");
    const findingsList = get("findingsList");

    get("riskTitle").textContent = risk.title;

    verdictBadge.textContent = risk.badge;
    verdictBadge.style.color = risk.color;
    verdictBadge.style.borderColor = risk.color;

    get("riskDescription").textContent = risk.description;
    get("riskScore").textContent = `${score}/100`;

    const fill = get("riskFill");
    fill.style.width = `${score}%`;
    fill.style.background = risk.color;

    findingsList.replaceChildren();

    findings.forEach((finding) => {
        const item = document.createElement("li");

        item.textContent = finding.message;

        if (finding.safe) {
            item.classList.add("safe-finding");
        }

        findingsList.appendChild(item);
    });

    results.hidden = false;

    results.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}

function loadSample() {
    get("sender").value = "security@company-example.com";
    get("replyTo").value = "support@unknown-example.net";

    get("subject").value = "URGENT: Verify your account immediately";

    get("urls").value =
        "http://192.0.2.10/login\nhttps://bit.ly/example";

    get("authResults").value =
        "spf=fail; dkim=fail; dmarc=fail";

    get("emailBody").value =
        "Dear Customer,\n\n" +
        "Your account has been suspended due to unusual activity.\n" +
        "Please verify your account immediately and confirm your password.\n" +
        "Your account will be closed if you do not act immediately.\n\n" +
        "Click the link above to continue.\n\n" +
        "Thank you.";

    get("results").hidden = true;
}

function clearFields() {
    get("emailForm").reset();

    get("results").hidden = true;

    get("findingsList").replaceChildren();

    get("riskTitle").textContent = "Waiting for analysis";
    get("verdictBadge").textContent = "WAITING";
    get("riskDescription").textContent = "";
    get("riskScore").textContent = "0/100";
    get("riskFill").style.width = "0%";

    latestReport = null;
}

function downloadReport() {
    if (!latestReport) {
        alert("Analyze an email before downloading a report.");
        return;
    }

    const reportText = [
        "PHISHGUARD ANALYSIS REPORT",
        "==========================",
        `Date: ${latestReport.date}`,
        `Sender: ${latestReport.sender || "Not supplied"}`,
        `Reply-To: ${latestReport.replyTo || "Not supplied"}`,
        `Subject: ${latestReport.subject || "Not supplied"}`,
        `Risk Score: ${latestReport.score}/100`,
        `Verdict: ${latestReport.verdict}`,
        "",
        "DETECTED INDICATORS",
        "-------------------",
        ...latestReport.findings.map(
            (finding) => `- ${finding.message} (+${finding.points} points)`
        ),
        "",
        "DISCLAIMER",
        "This report is generated using heuristic checks.",
        "It does not guarantee that an email is safe or malicious."
    ].join("\n");

    const blob = new Blob(
        [reportText],
        { type: "text/plain;charset=utf-8" }
    );

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "PhishGuard-Report.txt";

    document.body.appendChild(link);
    link.click();
    link.remove();

    URL.revokeObjectURL(url);
}

// Prevent the browser from refreshing or submitting the form.
get("emailForm").addEventListener("submit", (event) => {
    event.preventDefault();
    event.stopPropagation();

    analyzeEmail();
});

get("sampleButton").addEventListener("click", loadSample);
get("clearButton").addEventListener("click", clearFields);
get("downloadButton").addEventListener("click", downloadReport);
